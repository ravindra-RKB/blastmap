package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/auth"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/ignore"
	"blastmap/internal/playground"
	"blastmap/internal/report"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

// apiError is an error whose text is meant for the user.
type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func bad(msg string) error { return &apiError{http.StatusBadRequest, msg} }

// A person who may not see an org gets the same answer as for one that does
// not exist.
var errNotFound = &apiError{http.StatusNotFound, "not found, or you do not have access on GitHub"}

// request is what every org route gets: a signed-in person and an org they
// may see. There is no way to a handler without passing the check in org().
type request struct {
	*http.Request
	session *auth.Session
	org     auth.Org
}

const maxBody = 128 << 10

func (s *server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/me", s.signedIn(s.me))
	mux.HandleFunc("GET /api/rules", s.signedIn(s.listRules))
	for pattern, h := range map[string]func(*request) (any, error){
		"GET /api/orgs/{org}/findings":        s.findings,
		"GET /api/orgs/{org}/repos":           s.repos,
		"GET /api/orgs/{org}/nodes":           s.nodes,
		"GET /api/orgs/{org}/reach":           s.reach,
		"GET /api/orgs/{org}/who":             s.who,
		"GET /api/orgs/{org}/path":            s.path,
		"POST /api/orgs/{org}/ignores":        s.addIgnore,
		"DELETE /api/orgs/{org}/ignores/{id}": s.removeIgnore,
		"POST /api/orgs/{org}/playground":     s.playground,
		"GET /api/orgs/{org}/pulls":           s.queue,
		"GET /api/orgs/{org}/fixes":           s.listFixes,
		"POST /api/orgs/{org}/fixes/preview":  s.previewFix,
		"POST /api/orgs/{org}/fixes":          s.openFix,
	} {
		mux.HandleFunc(pattern, s.inOrg(h))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { s.answer(w, r, nil, errNotFound) })
}

func (s *server) signedIn(h func(*http.Request, *auth.Session) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		sess, err := s.auth.Session(r)
		if err != nil {
			s.answer(w, r, nil, err)
			return
		}
		v, err := h(r, sess)
		s.answer(w, r, v, err)
	}
}

func (s *server) inOrg(h func(*request) (any, error)) http.HandlerFunc {
	return s.signedIn(func(r *http.Request, sess *auth.Session) (any, error) {
		o, ok, err := s.auth.Org(r.Context(), sess, r.PathValue("org"))
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errNotFound
		}
		// The access list may be a few minutes old, the graph version may not.
		if o.Org, err = s.Store.OrgByID(r.Context(), o.ID); err != nil {
			return nil, err
		}
		if o.InstallationID == nil || o.Suspended {
			return nil, errNotFound
		}
		return h(&request{r, sess, o})
	})
}

func (s *server) answer(w http.ResponseWriter, r *http.Request, v any, err error) {
	status := http.StatusOK
	if err != nil {
		var known *apiError
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &known):
			status = known.status
		case errors.Is(err, auth.ErrNoSession):
			status, err = http.StatusUnauthorized, errors.New("please sign in")
		case errors.Is(err, graph.ErrNoNode), errors.Is(err, pgx.ErrNoRows):
			status, err = http.StatusNotFound, errors.New("no such node, or you do not have access to it")
		case errors.Is(err, store.ErrTimeout), errors.Is(err, store.ErrTooBig):
			status = http.StatusUnprocessableEntity
		case errors.Is(err, playground.ErrBusy):
			status = http.StatusTooManyRequests
		case errors.As(err, &tooBig):
			status, err = http.StatusRequestEntityTooLarge, errors.New("the request is too large")
		case r.Context().Err() != nil:
			return // the browser is gone
		default:
			s.Log.Error("request", "path", r.URL.Path, "error", err)
			status, err = http.StatusInternalServerError, errors.New("something went wrong; the server log has the details")
		}
		v = map[string]string{"error": err.Error()}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.Log.Debug("write response", "error", err)
	}
}

type orgInfo struct {
	Login    string     `json:"login"`
	Role     string     `json:"role"`
	Repos    int        `json:"repos"`
	SyncedAt *time.Time `json:"synced_at"`
}

func (s *server) me(r *http.Request, sess *auth.Session) (any, error) {
	orgs, err := s.auth.Orgs(r.Context(), sess)
	if err != nil {
		return nil, err
	}
	list := []orgInfo{}
	for _, o := range orgs {
		list = append(list, orgInfo{o.Login, o.Role(), len(o.Viewer.Read), o.SyncedAt})
	}
	return map[string]any{"login": sess.Login, "orgs": list, "github": s.Config.WebURL}, nil
}

func (s *server) listRules(*http.Request, *auth.Session) (any, error) {
	type rule struct {
		ID          string `json:"id"`
		Title       string `json:"title"`
		Description string `json:"description"`
		Source      string `json:"source"`
	}
	out := []rule{}
	for _, r := range s.engine.Rules() {
		out = append(out, rule{r.ID, r.Title, r.Description, r.Source})
	}
	return out, nil
}

func (s *server) repos(r *request) (any, error) {
	rows, err := s.Store.VisibleRepos(r.Context(), db.VisibleReposParams{OrgID: r.org.ID, ReadIds: r.org.Viewer.Read})
	if err != nil {
		return nil, err
	}
	type repo struct {
		Name     string          `json:"name"`
		Private  bool            `json:"private"`
		Archived bool            `json:"archived"`
		Commit   string          `json:"commit"`
		SyncedAt *time.Time      `json:"synced_at"`
		Stats    json.RawMessage `json:"stats"`
		Gaps     json.RawMessage `json:"gaps"`
	}
	list := []repo{}
	for _, x := range rows {
		list = append(list, repo{x.Name, x.Private, x.Archived, x.CommitSha, x.SyncedAt, x.Stats, x.Gaps})
	}
	out := map[string]any{"repos": list, "synced_at": r.org.SyncedAt, "gaps": json.RawMessage("[]")}
	if r.org.Viewer.Member {
		out["gaps"] = r.org.Gaps
	}
	return out, nil
}

func (s *server) nodes(r *request) (any, error) {
	q := r.URL.Query()
	if len(q.Get("q")) > 200 {
		return nil, bad("the search text is too long")
	}
	v := r.org.Viewer
	rows, err := s.Store.SearchNodes(r.Context(), db.SearchNodesParams{
		OrgID: v.OrgID, ReadIds: v.Read, WriteIds: v.Write, IsMember: v.Member, IsOwner: v.Owner, Kind: q.Get("kind"), Search: q.Get("q"), MaxRows: 50,
	})
	if err != nil {
		return nil, err
	}
	out := []graph.Node{}
	for _, n := range rows {
		out = append(out, graph.Node{Key: n.Key, Kind: graph.Kind(n.Kind), Name: n.Name, Repo: n.Repo})
	}
	return out, nil
}

func (r *request) nodeAndDepth(name string) (string, int, error) {
	q := r.URL.Query()
	key, depth := q.Get(name), graph.DefaultDepth
	if key == "" || len(key) > 1000 {
		return "", 0, bad(name + " is missing")
	}
	if d := q.Get("depth"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > graph.MaxDepth {
			return "", 0, bad("depth must be between 1 and " + strconv.Itoa(graph.MaxDepth))
		}
		depth = n
	}
	return key, depth, nil
}

// maxPicture is how many nodes the browser gets to draw. The nearest ones win.
const maxPicture = 250

type picture struct {
	Nodes []graph.Node  `json:"nodes"`
	Edges []*graph.Edge `json:"edges"`
	// Total counts all nodes of the answer, also those that are not drawn.
	Total int `json:"total"`
}

func draw(g *graph.Graph, keys []string) picture {
	p := picture{Nodes: []graph.Node{}, Edges: []*graph.Edge{}, Total: len(keys)}
	if len(keys) > maxPicture {
		keys = keys[:maxPicture]
	}
	in := map[string]bool{}
	for _, k := range keys {
		in[k] = true
		n := *g.Node(k)
		n.Props = nil
		p.Nodes = append(p.Nodes, n)
	}
	for _, e := range g.Edges() {
		if in[e.Src] && in[e.Dst] && g.IsStep(e) {
			p.Edges = append(p.Edges, e)
		}
	}
	return p
}

func (s *server) reach(r *request) (any, error) {
	key, depth, err := r.nodeAndDepth("node")
	if err != nil {
		return nil, err
	}
	res, err := s.Store.Reach(r.Context(), r.org.Viewer, key, depth)
	if err != nil {
		return nil, err
	}
	rep := report.NewReach(res.Graph, res.Result)
	keys := []string{key}
	for _, x := range rep.Reached {
		keys = append(keys, x.Key)
	}
	return struct {
		report.Reach
		Limit   string  `json:"limit"`
		Picture picture `json:"picture"`
	}{rep, report.Limit(rep.Truncated), draw(res.Graph, keys)}, nil
}

func (s *server) who(r *request) (any, error) {
	key, depth, err := r.nodeAndDepth("node")
	if err != nil {
		return nil, err
	}
	res, err := s.Store.WhoCanReach(r.Context(), r.org.Viewer, key, depth)
	if err != nil {
		return nil, err
	}
	keys := []string{key}
	for _, x := range res.By {
		keys = append(keys, x.Key)
	}
	n := res.Graph.Node(key)
	return map[string]any{
		"target": finding.NodeRef{Key: n.Key, Kind: n.Kind, Name: n.Name}, "by": res.By, "limit": report.Limit(res.Truncated), "picture": draw(res.Graph, keys),
	}, nil
}

// path returns the shortest path between two nodes.
func (s *server) path(r *request) (any, error) {
	from, depth, err := r.nodeAndDepth("from")
	if err != nil {
		return nil, err
	}
	res, err := s.Store.Reach(r.Context(), r.org.Viewer, from, depth)
	if err != nil {
		return nil, err
	}
	rep := report.NewReach(res.Graph, res.Result)
	for _, x := range rep.Reached {
		if x.Key == r.URL.Query().Get("to") {
			return map[string]any{"start": rep.Start, "path": x}, nil
		}
	}
	return nil, &apiError{http.StatusNotFound, "there is no path between these nodes that you can see"}
}

func (r *request) decode(v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return bad("the request is not valid JSON")
	}
	return nil
}

func (s *server) playground(r *request) (any, error) {
	var in struct {
		Source string `json:"source"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	g, err := s.Store.Load(r.Context(), r.org.Viewer)
	if err != nil {
		return nil, err
	}
	return s.play.Run(r.Context(), in.Source, g)
}

func (s *server) addIgnore(r *request) (any, error) {
	var in struct {
		Finding string `json:"finding"`
		Reason  string `json:"reason"`
		Expires string `json:"expires"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	rule := ignore.Rule{ID: in.Finding, Reason: in.Reason, Expires: in.Expires}
	if err := rule.Validate(time.Now()); err != nil {
		return nil, bad("the ignore " + err.Error())
	}
	day, _ := time.Parse(time.DateOnly, in.Expires) // checked by Validate
	if !day.After(time.Now().Add(-24 * time.Hour)) {
		return nil, bad("the expiry date is in the past")
	}
	if len(in.Reason) > 500 {
		return nil, bad("the reason is longer than 500 characters")
	}
	set, err := s.evaluate(r.Context(), r.org)
	if err != nil {
		return nil, err
	}
	for _, f := range set {
		if f.ID != in.Finding {
			continue
		}
		repo, ok, err := s.repoOf(r.Context(), r.org, f.Repo)
		if err != nil {
			return nil, err
		}
		if !ok || !r.org.Viewer.CanWrite(repo.ID) {
			return nil, &apiError{http.StatusForbidden, "only people who can push to the repository can ignore its findings"}
		}
		row, err := s.Store.UpsertIgnore(r.Context(), db.UpsertIgnoreParams{
			OrgID: r.org.ID, RepoID: repo.ID, FindingID: f.ID, Reason: in.Reason, Expires: day, CreatedBy: r.session.Login,
		})
		if err != nil {
			return nil, err
		}
		s.Log.Info("finding ignored", "org", r.org.Login, "finding", f.ID, "by", r.session.Login, "expires", in.Expires)
		return map[string]any{"id": row.ID}, nil
	}
	return nil, &apiError{http.StatusNotFound, "no such finding"}
}

func (s *server) removeIgnore(r *request) (any, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, errNotFound
	}
	n, err := s.Store.DeleteIgnore(r.Context(), db.DeleteIgnoreParams{OrgID: r.org.ID, ID: id, WriteIds: r.org.Viewer.Write})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errNotFound
	}
	s.Log.Info("ignore removed", "org", r.org.Login, "id", id, "by", r.session.Login)
	return map[string]any{}, nil
}

func (s *server) repoOf(ctx context.Context, o auth.Org, name string) (db.Repo, bool, error) {
	repos, err := s.Store.VisibleRepos(ctx, db.VisibleReposParams{OrgID: o.ID, ReadIds: o.Viewer.Read})
	if err != nil {
		return db.Repo{}, false, err
	}
	for _, x := range repos {
		if x.Name == name {
			return x, true, nil
		}
	}
	return db.Repo{}, false, nil
}
