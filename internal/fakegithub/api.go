package fakegithub

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

type obj = map[string]any

// call is one API request.
type call struct {
	s   *Server
	w   http.ResponseWriter
	r   *http.Request
	app *app   // set for a JWT
	tok *token // set for an installation or user token
}

type httpError struct {
	status  int
	message string
}

func fail(status int, format string, args ...any) {
	panic(httpError{status, fmt.Sprintf(format, args...)})
}

var notFound = httpError{http.StatusNotFound, "Not Found"}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) newToken(prefix string, t *token) string {
	v := prefix + randomHex(18)
	s.tokens[v] = t
	return v
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	for _, f := range s.failures {
		if f.Times > 0 && strings.Contains(r.URL.Path, f.Path) {
			f.Times--
			for k, v := range f.Header {
				w.Header()[http.CanonicalHeaderKey(k)] = v
			}
			w.WriteHeader(f.Status)
			_, _ = w.Write([]byte(f.Body))
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (s *Server) handle(pattern string, status int, h func(c *call) any) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				he, ok := e.(httpError)
				if !ok {
					panic(e)
				}
				reply(w, he.status, obj{"message": he.message, "documentation_url": "https://docs.github.com/rest", "status": strconv.Itoa(he.status)})
			}
		}()
		c := &call{s: s, w: w, r: r}
		c.auth()
		v := h(c)
		if v == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if raw, ok := v.([]byte); ok {
			w.WriteHeader(status)
			_, _ = w.Write(raw)
			return
		}
		reply(w, status, v)
	})
}

func (c *call) auth() {
	h := c.r.Header.Get("Authorization")
	v, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		if h != "" {
			fail(http.StatusUnauthorized, "Bad credentials")
		}
		return
	}
	if strings.Count(v, ".") == 2 {
		c.app = c.s.checkJWT(v)
		return
	}
	t := c.s.tokens[v]
	if t == nil || c.s.now().After(t.expires) {
		fail(http.StatusUnauthorized, "Bad credentials")
	}
	if t.inst != nil && t.inst.suspended != nil {
		fail(http.StatusForbidden, "This installation has been suspended")
	}
	c.tok = t
}

func (s *Server) checkJWT(v string) *app {
	parts := strings.Split(v, ".")
	dec := func(p string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			fail(http.StatusUnauthorized, "A JSON web token could not be decoded")
		}
		return b
	}
	var claims struct {
		Iss      string
		Iat, Exp int64
	}
	if json.Unmarshal(dec(parts[1]), &claims) != nil {
		fail(http.StatusUnauthorized, "A JSON web token could not be decoded")
	}
	a := s.apps[claims.Iss]
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if a == nil || rsa.VerifyPKCS1v15(a.key, crypto.SHA256, sum[:], dec(parts[2])) != nil {
		fail(http.StatusUnauthorized, "A JSON web token could not be decoded")
	}
	now := s.now().Unix()
	if claims.Exp < now || claims.Iat > now || claims.Exp-claims.Iat > 11*60 {
		fail(http.StatusUnauthorized, "'Expiration time' claim ('exp') is too far in the future")
	}
	return a
}

// need checks a permission of an installation token.
func (c *call) need(perm, level string) {
	if c.tok == nil || c.tok.inst == nil {
		return
	}
	have := c.tok.may(perm)
	if have != "write" && (have != "read" || level == "write") {
		fail(http.StatusForbidden, "Resource not accessible by integration")
	}
}

func (in *installation) covers(r *Repo) bool {
	return r.Owner.ID == in.account.ID && (in.repos == nil || in.repos[r.ID])
}

// repo finds the repo in the path and checks that the caller may do level.
func (c *call) repo(level Role) *Repo {
	for _, r := range c.s.repos {
		if strings.EqualFold(r.Owner.Login, c.r.PathValue("owner")) && strings.EqualFold(r.Name, c.r.PathValue("repo")) {
			return c.check(r, level)
		}
	}
	panic(notFound)
}

func (c *call) check(r *Repo, level Role) *Repo {
	switch {
	case c.tok == nil:
		if r.Private || level != Pull {
			panic(notFound)
		}
	case c.tok.inst != nil:
		if !c.tok.covers(r) && (r.Private || level != Pull) {
			panic(notFound)
		}
	default:
		have := c.s.role(c.tok.user.Login, r)
		if have == "" {
			panic(notFound)
		}
		if have.rank() < level.rank() {
			fail(http.StatusForbidden, "Must have push access to view this resource")
		}
	}
	return r
}

func (c *call) org() *Org {
	o := c.s.orgs[strings.ToLower(c.r.PathValue("org"))]
	if o == nil {
		panic(notFound)
	}
	if c.tok == nil || c.tok.inst != nil && c.tok.inst.account.ID != o.ID {
		panic(notFound)
	}
	return o
}

// page cuts one page out of a list and sets the Link header.
func page[T any](c *call, list []T) []T {
	q := c.r.URL.Query()
	size, _ := strconv.Atoi(q.Get("per_page"))
	if size <= 0 {
		size = 30
	}
	size = min(size, 100, c.s.pageSize)
	n, _ := strconv.Atoi(q.Get("page"))
	n = max(n, 1)
	link := func(p int, rel string) string {
		q.Set("page", strconv.Itoa(p))
		return fmt.Sprintf(`<http://%s%s?%s>; rel="%s"`, c.r.Host, c.r.URL.Path, q.Encode(), rel)
	}
	if last := (len(list) + size - 1) / size; n < last {
		c.w.Header().Set("Link", link(n+1, "next")+", "+link(last, "last"))
	}
	from := min((n-1)*size, len(list))
	return append([]T{}, list[from:min(from+size, len(list))]...)
}

func wrapped[T any](c *call, field string, list []T) any {
	return obj{"total_count": len(list), field: page(c, list)}
}

func (c *call) body(v any) {
	if err := json.NewDecoder(c.r.Body).Decode(v); err != nil {
		fail(http.StatusBadRequest, "Problems parsing JSON")
	}
}

func accountJSON(a *Account) obj {
	t := "User"
	if a.Org {
		t = "Organization"
	} else if strings.HasSuffix(a.Login, "[bot]") {
		t = "Bot"
	}
	return obj{"id": a.ID, "login": a.Login, "type": t}
}

func (s *Server) users(logins []string) []obj {
	out := []obj{}
	for _, l := range logins {
		out = append(out, accountJSON(s.account(l, false)))
	}
	return out
}

func perms(r Role) obj {
	n := r.rank()
	return obj{"pull": n >= 1, "triage": n >= 2, "push": n >= 2, "maintain": n >= 3, "admin": n >= 3}
}

func repoJSON(r *Repo, role Role) obj {
	return obj{
		"id": r.ID, "name": r.Name, "full_name": r.FullName(), "private": r.Private, "archived": r.Archived, "owner": accountJSON(r.Owner),
		"default_branch": r.DefaultBranch, "permissions": perms(role), "html_url": "https://github.test/" + r.FullName(),
	}
}

func (s *Server) sortedRepos(keep func(*Repo) bool) []*Repo {
	var out []*Repo
	for _, r := range s.repos {
		if keep(r) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) routes() {
	s.mux = http.NewServeMux()
	s.appRoutes()
	s.peopleRoutes()
	s.repoRoutes()
	s.gitRoutes()
	s.pullRoutes()
	s.oauthRoutes()
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusNotFound, obj{"message": "Not Found (the fake server has no " + r.Method + " " + r.URL.Path + ")"})
	})
}

func (s *Server) appRoutes() {
	s.handle("GET /app/installations", 200, func(c *call) any {
		if c.app == nil {
			fail(http.StatusUnauthorized, "A JSON web token could not be decoded")
		}
		list := []obj{}
		var ids []int64
		for id, in := range s.insts {
			if in.app == c.app {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			list = append(list, installationJSON(s.insts[id]))
		}
		return page(c, list)
	})
	s.handle("POST /app/installations/{id}/access_tokens", 201, func(c *call) any {
		id, _ := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
		in := s.insts[id]
		if c.app == nil {
			fail(http.StatusUnauthorized, "A JSON web token could not be decoded")
		}
		if in == nil || in.app != c.app {
			panic(notFound)
		}
		if in.suspended != nil {
			fail(http.StatusForbidden, "This installation has been suspended")
		}
		var scope struct {
			RepositoryIDs []int64 `json:"repository_ids"`
			Permissions   map[string]string
		}
		if c.r.ContentLength > 0 {
			c.body(&scope)
		}
		tok := &token{inst: in, expires: s.now().Add(time.Hour), permissions: scope.Permissions}
		for k, v := range scope.Permissions {
			if have := in.app.permissions[k]; have != "write" && have != v {
				fail(http.StatusUnprocessableEntity, "The permissions requested are not granted to this installation.")
			}
		}
		for _, id := range scope.RepositoryIDs {
			if r := s.repos[id]; r == nil || !in.covers(r) {
				fail(http.StatusUnprocessableEntity, "There is at least one repository that does not exist or is not accessible to the parent installation.")
			}
			if tok.repos == nil {
				tok.repos = map[int64]bool{}
			}
			tok.repos[id] = true
		}
		return obj{"token": s.newToken("ghs_", tok), "expires_at": tok.expires.UTC().Format(time.RFC3339), "permissions": in.app.permissions}
	})
	s.handle("GET /orgs/{org}/installation", 200, func(c *call) any {
		if c.app == nil {
			fail(http.StatusUnauthorized, "A JSON web token could not be decoded")
		}
		for _, in := range s.insts {
			if in.app == c.app && strings.EqualFold(in.account.Login, c.r.PathValue("org")) {
				return installationJSON(in)
			}
		}
		panic(notFound)
	})
	s.handle("GET /installation/repositories", 200, func(c *call) any {
		if c.tok == nil || c.tok.inst == nil {
			fail(http.StatusForbidden, "You must authenticate with an installation access token")
		}
		list := []obj{}
		for _, r := range s.sortedRepos(c.tok.inst.covers) {
			list = append(list, repoJSON(r, Pull))
		}
		return wrapped(c, "repositories", list)
	})
}

func installationJSON(in *installation) obj {
	return obj{"id": in.id, "account": accountJSON(in.account), "suspended_at": in.suspended, "app_id": in.app.id, "permissions": in.app.permissions}
}

func (s *Server) peopleRoutes() {
	s.handle("GET /orgs/{org}/members", 200, func(c *call) any {
		o := c.org()
		c.need("members", "read")
		switch c.r.URL.Query().Get("role") {
		case "admin":
			return page(c, s.users(o.Owners))
		case "member":
			return page(c, s.users(o.Members))
		}
		return page(c, s.users(append(append([]string{}, o.Owners...), o.Members...)))
	})
	team := func(c *call) (*Org, *Team) {
		o := c.org()
		c.need("members", "read")
		t := o.team(c.r.PathValue("slug"))
		if t == nil {
			panic(notFound)
		}
		return o, t
	}
	teamJSON := func(o *Org, t *Team) obj {
		j := obj{"id": t.ID, "slug": t.Slug, "name": t.Slug, "parent": nil}
		if p := o.team(t.Parent); p != nil {
			j["parent"] = obj{"id": p.ID, "slug": p.Slug, "name": p.Slug}
		}
		return j
	}
	s.handle("GET /orgs/{org}/teams", 200, func(c *call) any {
		o := c.org()
		c.need("members", "read")
		list := []obj{}
		for _, t := range o.Teams {
			list = append(list, teamJSON(o, t))
		}
		return page(c, list)
	})
	s.handle("GET /orgs/{org}/teams/{slug}/members", 200, func(c *call) any {
		o, t := team(c)
		return page(c, s.users(s.teamMembers(o, t)))
	})
	s.handle("GET /orgs/{org}/teams/{slug}/repos", 200, func(c *call) any {
		o, t := team(c)
		list := []obj{}
		for _, r := range s.sortedRepos(func(r *Repo) bool { return r.Owner.ID == o.ID }) {
			best := Role("")
			for x := t; x != nil; x = o.team(x.Parent) {
				if x.Repos[r.Name].rank() > best.rank() {
					best = x.Repos[r.Name]
				}
			}
			if best != "" && (c.tok.inst == nil || c.tok.inst.covers(r)) {
				list = append(list, repoJSON(r, best))
			}
		}
		return page(c, list)
	})
}

func (s *Server) repoRoutes() {
	callerRole := func(c *call, r *Repo) Role {
		if c.tok != nil && c.tok.user != nil {
			return s.role(c.tok.user.Login, r)
		}
		return Pull
	}
	s.handle("GET /repos/{owner}/{repo}", 200, func(c *call) any {
		r := c.repo(Pull)
		return repoJSON(r, callerRole(c, r))
	})
	s.handle("GET /repositories/{id}", 200, func(c *call) any {
		id, _ := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
		r := s.repos[id]
		if r == nil {
			panic(notFound)
		}
		c.check(r, Pull)
		return repoJSON(r, callerRole(c, r))
	})
	names := func(list []string) []obj {
		out := []obj{}
		for _, n := range list {
			out = append(out, obj{"name": n, "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"})
		}
		return out
	}
	s.handle("GET /repos/{owner}/{repo}/actions/secrets", 200, func(c *call) any {
		r := c.repo(Push)
		c.need("secrets", "read")
		return wrapped(c, "secrets", names(r.Secrets))
	})
	s.handle("GET /repos/{owner}/{repo}/actions/organization-secrets", 200, func(c *call) any {
		r := c.repo(Push)
		c.need("secrets", "read")
		var list []string
		if o := s.orgs[strings.ToLower(r.Owner.Login)]; o != nil {
			for n, repos := range o.Secrets {
				if repos == nil || contains(repos, r.Name) {
					list = append(list, n)
				}
			}
		}
		sort.Strings(list)
		return wrapped(c, "secrets", names(list))
	})
	s.handle("GET /repos/{owner}/{repo}/environments", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("actions", "read")
		list := []obj{}
		var keys []string
		for n := range r.Envs {
			keys = append(keys, n)
		}
		sort.Strings(keys)
		for _, n := range keys {
			rules := []obj{}
			if r.Envs[n].Reviewers {
				rules = append(rules, obj{"id": 1, "type": "required_reviewers"})
			}
			list = append(list, obj{"name": n, "protection_rules": rules})
		}
		return wrapped(c, "environments", list)
	})
	s.handle("GET /repos/{owner}/{repo}/environments/{env}/secrets", 200, func(c *call) any {
		r := c.repo(Push)
		c.need("environments", "read")
		e := r.Envs[c.r.PathValue("env")]
		if e == nil {
			panic(notFound)
		}
		return wrapped(c, "secrets", names(e.Secrets))
	})
	s.handle("GET /repos/{owner}/{repo}/collaborators", 200, func(c *call) any {
		r := c.repo(Push)
		c.need("metadata", "read")
		list := []obj{}
		var logins []string
		for _, a := range s.accounts {
			if !a.Org {
				logins = append(logins, a.Login)
			}
		}
		sort.Strings(logins)
		for _, l := range logins {
			role := s.role(l, r)
			if role == "" || role == Pull && !r.Private && !contains(sortedKeys(r.Collaborators), l) {
				continue // reading a public repo does not make a collaborator
			}
			j := accountJSON(s.accounts[strings.ToLower(l)])
			j["permissions"], j["role_name"] = perms(role), string(role)
			list = append(list, j)
		}
		return page(c, list)
	})
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) gitRoutes() {
	resolve := func(r *Repo, ref string) string {
		if len(r.git.commits) == 0 {
			fail(http.StatusConflict, "Git Repository is empty.")
		}
		sha, ok := r.git.resolve(ref, r.DefaultBranch)
		if !ok {
			fail(http.StatusUnprocessableEntity, "No commit found for SHA: %s", ref)
		}
		return sha
	}
	s.handle("GET /repos/{owner}/{repo}/commits/{ref...}", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		ref := c.r.PathValue("ref")
		if x, ok := strings.CutSuffix(ref, "/check-runs"); ok {
			c.need("checks", "read")
			list := []obj{}
			for _, k := range r.Checks[resolve(r, x)] {
				j := obj{"name": k.Name, "status": k.Status, "conclusion": nil}
				if k.Conclusion != "" {
					j["conclusion"] = k.Conclusion
				}
				list = append(list, j)
			}
			return wrapped(c, "check_runs", list)
		}
		if x, ok := strings.CutSuffix(ref, "/status"); ok {
			c.need("statuses", "read")
			sha, list := resolve(r, x), []obj{}
			for _, k := range r.Statuses[sha] {
				list = append(list, obj{"context": k.Context, "state": k.State})
			}
			return obj{"sha": sha, "state": "pending", "statuses": page(c, list), "total_count": len(list)}
		}
		sha := resolve(r, ref)
		if c.r.Header.Get("Accept") == "application/vnd.github.sha" {
			return []byte(sha)
		}
		k := r.git.commits[sha]
		return obj{"sha": sha, "commit": obj{"message": k.Message, "tree": obj{"sha": k.Tree}}, "author": obj{"login": k.Author}}
	})
	s.handle("GET /repos/{owner}/{repo}/git/trees/{sha}", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		id := c.r.PathValue("sha")
		if k := r.git.commits[id]; k != nil {
			id = k.Tree
		}
		t, ok := r.git.trees[id]
		if !ok {
			panic(notFound)
		}
		list := []obj{}
		for _, p := range sortedKeys(t) {
			list = append(list, obj{"path": p, "mode": t[p].Mode, "type": "blob", "sha": t[p].SHA, "size": len(r.git.blobs[t[p].SHA])})
		}
		return obj{"sha": id, "tree": list, "truncated": false}
	})
	s.handle("GET /repos/{owner}/{repo}/git/blobs/{sha}", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		b, ok := r.git.blobs[c.r.PathValue("sha")]
		if !ok {
			panic(notFound)
		}
		if c.r.Header.Get("Accept") == "application/vnd.github.raw" {
			return b
		}
		return obj{"sha": c.r.PathValue("sha"), "encoding": "base64", "content": base64.StdEncoding.EncodeToString(b), "size": len(b)}
	})
	s.handle("GET /repos/{owner}/{repo}/contents/{path...}", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		sha, ok := r.git.resolve(c.r.URL.Query().Get("ref"), r.DefaultBranch)
		if !ok {
			fail(http.StatusNotFound, "No commit found for the ref %s", c.r.URL.Query().Get("ref"))
		}
		e, ok := r.git.files(sha)[path.Clean(c.r.PathValue("path"))]
		if !ok {
			panic(notFound)
		}
		return r.git.blobs[e.SHA]
	})
	s.handle("GET /repos/{owner}/{repo}/git/commits/{sha}", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		k := r.git.commits[c.r.PathValue("sha")]
		if k == nil {
			panic(notFound)
		}
		parents := []obj{}
		for _, p := range k.Parents {
			parents = append(parents, obj{"sha": p})
		}
		return obj{"sha": c.r.PathValue("sha"), "message": k.Message, "tree": obj{"sha": k.Tree}, "parents": parents}
	})
	s.handle("GET /repos/{owner}/{repo}/git/ref/{ref...}", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		sha, ok := r.git.refs["refs/"+c.r.PathValue("ref")]
		if !ok {
			panic(notFound)
		}
		return obj{"ref": "refs/" + c.r.PathValue("ref"), "object": obj{"type": "commit", "sha": sha}}
	})
	s.handle("GET /repos/{owner}/{repo}/tags", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("contents", "read")
		list := []obj{}
		for _, k := range sortedKeys(r.git.refs) {
			if n, ok := strings.CutPrefix(k, "refs/tags/"); ok {
				list = append(list, obj{"name": n, "commit": obj{"sha": r.git.refs[k]}})
			}
		}
		return page(c, list)
	})

	s.handle("POST /repos/{owner}/{repo}/git/blobs", 201, func(c *call) any {
		r := c.repo(Push)
		c.need("contents", "write")
		var in struct{ Content, Encoding string }
		c.body(&in)
		data := []byte(in.Content)
		if in.Encoding == "base64" {
			var err error
			if data, err = base64.StdEncoding.DecodeString(in.Content); err != nil {
				fail(http.StatusUnprocessableEntity, "content is not valid Base64")
			}
		}
		return obj{"sha": r.git.blob(data)}
	})
	s.handle("POST /repos/{owner}/{repo}/git/trees", 201, func(c *call) any {
		r := c.repo(Push)
		c.need("contents", "write")
		var in struct {
			BaseTree string `json:"base_tree"`
			Tree     []struct {
				Path, Mode, Type string
				SHA              *string
				Content          *string
			}
		}
		c.body(&in)
		t := tree{}
		if in.BaseTree != "" {
			base, ok := r.git.trees[in.BaseTree]
			if !ok {
				fail(http.StatusUnprocessableEntity, "base_tree is not a valid tree")
			}
			for k, v := range base {
				t[k] = v
			}
		}
		for _, e := range in.Tree {
			switch {
			case e.Content != nil:
				t[e.Path] = entry{e.Mode, r.git.blob([]byte(*e.Content))}
			case e.SHA == nil:
				delete(t, e.Path)
			default:
				if _, ok := r.git.blobs[*e.SHA]; !ok {
					fail(http.StatusUnprocessableEntity, "tree.sha %s is not a valid blob", *e.SHA)
				}
				t[e.Path] = entry{e.Mode, *e.SHA}
			}
		}
		return obj{"sha": r.git.tree(t)}
	})
	s.handle("POST /repos/{owner}/{repo}/git/commits", 201, func(c *call) any {
		r := c.repo(Push)
		c.need("contents", "write")
		var in struct {
			Message, Tree string
			Parents       []string
		}
		c.body(&in)
		if _, ok := r.git.trees[in.Tree]; !ok || in.Message == "" {
			fail(http.StatusUnprocessableEntity, "Tree SHA does not exist")
		}
		return obj{"sha": r.git.commit(in.Tree, in.Message, c.actor(), in.Parents, s.now())}
	})
	// Changing a workflow file needs a permission of its own.
	workflows := func(c *call, r *Repo, before, after string) {
		pick := func(sha string) tree {
			out := tree{}
			for p, e := range r.git.files(sha) {
				if strings.HasPrefix(p, ".github/workflows/") {
					out[p] = e
				}
			}
			return out
		}
		if reflect.DeepEqual(pick(before), pick(after)) || c.tok == nil || c.tok.inst == nil {
			return
		}
		if c.tok.may("workflows") != "write" {
			fail(http.StatusForbidden, "refusing to allow a GitHub App to create or update workflow without `workflows` permission")
		}
	}
	s.handle("POST /repos/{owner}/{repo}/git/refs", 201, func(c *call) any {
		r := c.repo(Push)
		c.need("contents", "write")
		var in struct{ Ref, SHA string }
		c.body(&in)
		k := r.git.commits[in.SHA]
		if !strings.HasPrefix(in.Ref, "refs/") || k == nil {
			fail(http.StatusUnprocessableEntity, "Object does not exist")
		}
		if _, ok := r.git.refs[in.Ref]; ok {
			fail(http.StatusUnprocessableEntity, "Reference already exists")
		}
		if len(k.Parents) > 0 {
			workflows(c, r, k.Parents[0], in.SHA)
		}
		r.git.refs[in.Ref] = in.SHA
		return obj{"ref": in.Ref, "object": obj{"sha": in.SHA}}
	})
	s.handle("PATCH /repos/{owner}/{repo}/git/refs/{ref...}", 200, func(c *call) any {
		r := c.repo(Push)
		c.need("contents", "write")
		var in struct {
			SHA   string
			Force bool
		}
		c.body(&in)
		ref := "refs/" + c.r.PathValue("ref")
		old, ok := r.git.refs[ref]
		if !ok || r.git.commits[in.SHA] == nil {
			fail(http.StatusUnprocessableEntity, "Reference does not exist")
		}
		if !in.Force && !r.git.isAncestor(old, in.SHA) {
			fail(http.StatusUnprocessableEntity, "Update is not a fast forward")
		}
		workflows(c, r, old, in.SHA)
		r.git.refs[ref] = in.SHA
		return obj{"ref": ref, "object": obj{"sha": in.SHA}}
	})
}

func (c *call) actor() string {
	switch {
	case c.tok != nil && c.tok.user != nil:
		return c.tok.user.Login
	case c.tok != nil && c.tok.inst != nil:
		return c.tok.inst.app.id + "[bot]"
	}
	return "unknown"
}

// Files returns the files of a ref.
func (s *Server) Files(r *Repo, ref string) map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	if sha, ok := r.git.resolve(ref, r.DefaultBranch); ok {
		for name, e := range r.git.files(sha) {
			out[name] = r.git.blobs[e.SHA]
		}
	}
	return out
}

// Read returns a file at a ref, for assertions in tests.
func (s *Server) Read(r *Repo, ref, file string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sha, ok := r.git.resolve(ref, r.DefaultBranch)
	if !ok {
		return ""
	}
	return string(r.git.blobs[r.git.files(sha)[file].SHA])
}

// Ref returns the commit of a ref, or an empty string.
func (s *Server) Ref(r *Repo, ref string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.git.refs[ref]
}

func query(u *url.URL, k string) string { return u.Query().Get(k) }

// Refs returns all branches and tags of a repo.
func (s *Server) Refs(r *Repo) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(r.git.refs)
}
