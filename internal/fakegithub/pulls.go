package fakegithub

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) pullRoutes() {
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	side := func(r *Repo, ref string) obj {
		j := obj{"ref": ref, "sha": r.git.refs["refs/heads/"+ref], "repo": nil, "user": accountJSON(r.Owner)}
		if s.repos[r.ID] != nil { // null when the fork was deleted
			j["repo"] = obj{"id": r.ID, "full_name": r.FullName(), "fork": false, "private": r.Private, "default_branch": r.DefaultBranch}
		}
		return j
	}
	teams := func(slugs []string) []obj {
		out := []obj{}
		for _, t := range slugs {
			out = append(out, obj{"slug": t, "name": t})
		}
		return out
	}
	pullJSON := func(r *Repo, p *PullRequest) obj {
		return obj{
			"number": p.Number, "title": p.Title, "body": p.Body, "state": p.State, "draft": p.Draft, "user": accountJSON(s.account(p.Author, false)),
			"head": side(p.HeadRepo, p.HeadRef), "base": side(r, p.BaseRef), "created_at": stamp(p.CreatedAt), "updated_at": stamp(p.Updated),
			"requested_reviewers": s.users(p.Requested), "requested_teams": teams(p.RequestedTeams), "html_url": "https://github.test/" + r.FullName() + "/pull/" + strconv.Itoa(p.Number),
		}
	}
	pull := func(c *call) (*Repo, *PullRequest) {
		r := c.repo(Pull)
		c.need("pull_requests", "read")
		n, _ := strconv.Atoi(c.r.PathValue("number"))
		if n < 1 || n > len(r.Pulls) {
			panic(notFound)
		}
		return r, r.Pulls[n-1]
	}
	s.handle("GET /repos/{owner}/{repo}/pulls", 200, func(c *call) any {
		r := c.repo(Pull)
		c.need("pull_requests", "read")
		state, head := query(c.r.URL, "state"), query(c.r.URL, "head")
		list := []obj{}
		for i := len(r.Pulls) - 1; i >= 0; i-- { // newest first
			p := r.Pulls[i]
			if state != "all" && p.State != "open" && state != p.State || state == "closed" && p.State == "open" {
				continue
			}
			if head != "" && head != p.HeadRepo.Owner.Login+":"+p.HeadRef {
				continue
			}
			list = append(list, pullJSON(r, p))
		}
		if query(c.r.URL, "sort") == "updated" { // stamps sort like times
			sort.SliceStable(list, func(i, j int) bool { return list[i]["updated_at"].(string) > list[j]["updated_at"].(string) })
		}
		return page(c, list)
	})
	s.handle("GET /repos/{owner}/{repo}/pulls/{number}", 200, func(c *call) any {
		r, p := pull(c)
		j := pullJSON(r, p)
		j["mergeable"] = !p.Conflict
		return j
	})
	s.handle("GET /repos/{owner}/{repo}/pulls/{number}/files", 200, func(c *call) any {
		r, p := pull(c)
		head := p.HeadSHA()
		base := r.git.mergeBase(head, r.git.refs["refs/heads/"+p.BaseRef])
		before, after := r.git.files(base), p.HeadRepo.git.files(head)
		paths := map[string]string{}
		for k, e := range after {
			if old, ok := before[k]; !ok {
				paths[k] = "added"
			} else if old.SHA != e.SHA {
				paths[k] = "modified"
			}
		}
		for k := range before {
			if _, ok := after[k]; !ok {
				paths[k] = "removed"
			}
		}
		list := []obj{}
		for _, k := range sortedKeys(paths) {
			list = append(list, obj{"filename": k, "status": paths[k], "sha": after[k].SHA})
		}
		return page(c, list)
	})
	s.handle("GET /repos/{owner}/{repo}/pulls/{number}/reviews", 200, func(c *call) any {
		_, p := pull(c)
		list := []obj{}
		for _, v := range p.Reviews {
			list = append(list, obj{"user": accountJSON(s.account(v.User, false)), "state": v.State, "commit_id": v.Commit, "submitted_at": stamp(v.At)})
		}
		return page(c, list)
	})
	s.handle("POST /repos/{owner}/{repo}/pulls", 201, func(c *call) any {
		r := c.repo(Pull)
		c.need("pull_requests", "write")
		var in struct {
			Title, Head, Base, Body string
			Draft                   bool
		}
		c.body(&in)
		if _, ok := r.git.refs["refs/heads/"+in.Head]; !ok || in.Title == "" {
			fail(http.StatusUnprocessableEntity, "Validation Failed")
		}
		if r.git.refs["refs/heads/"+in.Head] == r.git.refs["refs/heads/"+in.Base] {
			fail(http.StatusUnprocessableEntity, "No commits between %s and %s", in.Base, in.Head)
		}
		for _, p := range r.Pulls {
			if p.State == "open" && p.HeadRepo == r && p.HeadRef == in.Head && p.BaseRef == in.Base {
				fail(http.StatusUnprocessableEntity, "A pull request already exists for %s:%s.", r.Owner.Login, in.Head)
			}
		}
		p := s.openPull(r, r, in.Head, in.Base, in.Title, in.Body, c.actor())
		p.Draft = in.Draft
		s.emit("pull_request", "opened", r.Owner, r, obj{"pull_request": obj{"number": p.Number}})
		return pullJSON(r, p)
	})
}

// Pulls lists the open pull requests of a repo, for assertions in tests.
func (s *Server) Pulls(r *Repo) []PullRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []PullRequest{}
	for _, p := range r.Pulls {
		if p.State == "open" {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out
}

type code struct {
	challenge string // PKCE
	app       *app
	user      *Account
	redirect  string
	expires   time.Time
}

func (s *Server) oauthRoutes() {
	// The login page of github.com. The demo shows one button per user.
	s.mux.HandleFunc("GET /login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		a, back := s.apps[query(r.URL, "client_id")], query(r.URL, "redirect_uri")
		if a == nil || !strings.HasPrefix(back, "http://") && !strings.HasPrefix(back, "https://") {
			http.Error(w, "unknown client or bad redirect_uri", http.StatusBadRequest)
			return
		}
		sep := "?"
		if strings.Contains(back, "?") {
			sep = "&"
		}
		state := "&iss=" + escape("http://"+r.Host+"/login/oauth") + "&state=" + escape(query(r.URL, "state"))
		if query(r.URL, "cancel") != "" {
			denied := "error=access_denied&error_description=The+user+has+denied+your+application+access.&error_uri=" +
				escape("https://docs.github.com/apps/managing-oauth-apps/troubleshooting-authorization-request-errors/#access-denied")
			http.Redirect(w, r, back+sep+denied+state, http.StatusFound) //nolint:gosec // as below
			return
		}
		login := query(r.URL, "login")
		if login == "" {
			loginPage(w, r, s)
			return
		}
		u := s.accounts[strings.ToLower(login)]
		if u == nil || u.Org {
			http.Error(w, "no such user", http.StatusBadRequest)
			return
		}
		k := randomHex(10)
		s.codes[k] = code{query(r.URL, "code_challenge"), a, u, back, s.now().Add(10 * time.Minute)}
		http.Redirect(w, r, back+sep+"code="+k+state, http.StatusFound) //nolint:gosec // test server; real GitHub compares it with the registered address
	})
	s.mux.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("grant_type") == "refresh_token" {
			t := s.tokens[r.PostForm.Get("refresh_token")]
			a := s.apps[r.PostForm.Get("client_id")]
			if t == nil || a == nil || a.clientSecret != r.PostForm.Get("client_secret") {
				reply(w, 200, obj{"error": "bad_refresh_token"})
				return
			}
			delete(s.tokens, r.PostForm.Get("refresh_token"))
			reply(w, 200, s.userTokens(t.user))
			return
		}
		k, ok := s.codes[r.PostForm.Get("code")]
		delete(s.codes, r.PostForm.Get("code"))
		if !ok || s.now().After(k.expires) || k.app.id != r.PostForm.Get("client_id") || k.redirect != r.PostForm.Get("redirect_uri") {
			reply(w, 200, obj{"error": "bad_verification_code"})
			return
		}
		if sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier"))); k.challenge != "" && k.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
			reply(w, 200, obj{"error": "bad_verification_code"})
			return
		}
		if k.app.clientSecret != r.PostForm.Get("client_secret") {
			reply(w, 200, obj{"error": "incorrect_client_credentials"})
			return
		}
		reply(w, 200, s.userTokens(k.user))
	})
	user := func(c *call) *Account {
		if c.tok == nil || c.tok.user == nil {
			fail(http.StatusUnauthorized, "Requires authentication")
		}
		return c.tok.user
	}
	s.handle("GET /user", 200, func(c *call) any {
		j := accountJSON(user(c))
		j["avatar_url"] = ""
		return j
	})
	sees := func(u *Account, in *installation) []*Repo {
		return s.sortedRepos(func(r *Repo) bool { return in.covers(r) && s.explicit(u.Login, r) })
	}
	s.handle("GET /user/installations", 200, func(c *call) any {
		u := user(c)
		list := []obj{}
		var ids []int64
		for id := range s.insts {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			if in := s.insts[id]; len(sees(u, in)) > 0 {
				list = append(list, installationJSON(in))
			}
		}
		return wrapped(c, "installations", list)
	})
	s.handle("GET /user/installations/{id}/repositories", 200, func(c *call) any {
		u := user(c)
		id, _ := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
		in := s.insts[id]
		if in == nil || len(sees(u, in)) == 0 {
			panic(notFound)
		}
		list := []obj{}
		for _, r := range sees(u, in) {
			list = append(list, repoJSON(r, s.role(u.Login, r)))
		}
		return wrapped(c, "repositories", list)
	})
	s.handle("GET /user/memberships/orgs/{org}", 200, func(c *call) any {
		u := user(c)
		o := s.orgs[strings.ToLower(c.r.PathValue("org"))]
		switch {
		case o != nil && contains(o.Owners, u.Login):
			return obj{"state": "active", "role": "admin"}
		case o != nil && contains(o.Members, u.Login):
			return obj{"state": "active", "role": "member"}
		}
		panic(notFound)
	})
}

// explicit reports access that GitHub counts for /user/installations: more than
// being able to read a public repo.
func (s *Server) explicit(login string, r *Repo) bool {
	role := s.role(login, r)
	if role == "" {
		return false
	}
	if r.Private || role != Pull {
		return true
	}
	o := s.orgs[strings.ToLower(r.Owner.Login)]
	return r.Collaborators[login] != "" || o != nil && (contains(o.Members, login) || contains(o.Owners, login))
}

func (s *Server) userTokens(u *Account) obj {
	return obj{
		"access_token": s.newToken("ghu_", &token{user: u, expires: s.now().Add(8 * time.Hour)}), "expires_in": 28800, "token_type": "bearer", "scope": "",
		"refresh_token": s.newToken("ghr_", &token{user: u, expires: s.now().Add(180 * 24 * time.Hour)}), "refresh_token_expires_in": 15897600,
	}
}
