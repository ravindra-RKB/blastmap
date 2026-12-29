// Package fakegithub is a small in-memory GitHub for tests and demos.
//
// It is test code. It follows GitHub's REST documentation for the endpoints
// that BlastMap uses: pagination, permissions, error codes, git objects, OAuth
// and signed webhooks. All data in it is made up. The blastmap binary never
// links this package; a test checks that.
package fakegithub

import (
	"crypto/rsa"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Role is what a person or team can do in a repo.
type Role string

// Roles.
const (
	Pull  Role = "pull"
	Push  Role = "push"
	Admin Role = "admin"
)

func (r Role) rank() int { return map[Role]int{Pull: 1, Push: 2, Admin: 3}[r] }

// Account is a user or an org.
type Account struct {
	ID    int64
	Login string
	Org   bool
}

// Team is a team in an org.
type Team struct {
	ID      int64
	Slug    string
	Parent  string
	Members []string
	Repos   map[string]Role // by repo name without the owner
}

// Org is an organization.
type Org struct {
	Account
	Owners  []string
	Members []string
	Teams   []*Team
	Secrets map[string][]string // name to repo names; nil means all repos
	Base    Role                // access that every member has
}

// Env is a deployment environment.
type Env struct {
	Secrets   []string
	Reviewers bool
}

// Check is a check run on a commit.
type Check struct{ Name, Status, Conclusion string }

// Review is a pull request review.
type Review struct {
	User, State, Commit string
	At                  time.Time
}

// PullRequest is a pull request.
type PullRequest struct {
	Number             int
	Title, Body        string
	Author             string
	HeadRepo           *Repo
	HeadRef, BaseRef   string
	State              string
	Draft              bool
	Conflict           bool
	Requested          []string
	RequestedTeams     []string
	Reviews            []Review
	CreatedAt, Updated time.Time
}

// Status is the older form of a check.
type Status struct{ Context, State string }

// Repo is a repository.
type Repo struct {
	ID            int64
	Owner         *Account
	Name          string
	Private       bool
	Archived      bool
	DefaultBranch string
	Collaborators map[string]Role
	Secrets       []string
	Envs          map[string]*Env
	Checks        map[string][]Check // by commit
	Statuses      map[string][]Status
	Pulls         []*PullRequest
	git           *gitStore
}

// FullName is owner/name.
func (r *Repo) FullName() string { return r.Owner.Login + "/" + r.Name }

type app struct {
	id           string // also accepted as the client id
	clientSecret string
	key          *rsa.PublicKey
	permissions  map[string]string
}

type installation struct {
	id        int64
	app       *app
	account   *Account
	repos     map[int64]bool // nil means all
	suspended *time.Time
}

type token struct {
	user    *Account
	inst    *installation
	expires time.Time
	// A token can be limited to some repos and permissions.
	repos       map[int64]bool
	permissions map[string]string
}

func (t *token) may(perm string) string {
	if t.permissions != nil {
		return t.permissions[perm]
	}
	return t.inst.app.permissions[perm]
}

func (t *token) covers(r *Repo) bool {
	return t.inst.covers(r) && (t.repos == nil || t.repos[r.ID])
}

// Failure makes the next requests to a path fail.
type Failure struct {
	Path   string // substring of the path
	Status int
	Header http.Header
	Body   string
	Times  int
}

// Server is the fake. Its exported methods are safe for concurrent use.
type Server struct {
	mu       sync.Mutex
	nextID   int64
	accounts map[string]*Account
	orgs     map[string]*Org
	repos    map[int64]*Repo
	apps     map[string]*app
	insts    map[int64]*installation
	tokens   map[string]*token
	codes    map[string]code
	failures []*Failure
	requests []string
	mux      *http.ServeMux
	now      func() time.Time
	pageSize int

	hookURL, hookSecret string
	hookErr             func(error)
	hooks               sync.WaitGroup
	deliveries          int
}

// New returns an empty GitHub.
func New() *Server {
	s := &Server{
		nextID: 1000, accounts: map[string]*Account{}, orgs: map[string]*Org{}, repos: map[int64]*Repo{}, apps: map[string]*app{},
		insts: map[int64]*installation{}, tokens: map[string]*token{}, codes: map[string]code{}, now: time.Now, pageSize: 100,
	}
	s.routes()
	return s
}

func (s *Server) id() int64 {
	s.nextID++
	return s.nextID
}

// MaxPage lowers the page size, so that small data sets need several pages.
func (s *Server) MaxPage(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pageSize = n
}

// Fail makes matching requests fail.
func (s *Server) Fail(f Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, &f)
}

// Requests returns "METHOD path" for every request so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.requests...)
}

// Update runs f while no request is served, to change data in place.
func (s *Server) Update(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// AddUser creates a user.
func (s *Server) AddUser(login string) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.account(login, false)
}

func (s *Server) account(login string, org bool) *Account {
	k := strings.ToLower(login)
	if a := s.accounts[k]; a != nil {
		return a
	}
	a := &Account{ID: s.id(), Login: login, Org: org}
	s.accounts[k] = a
	return a
}

// AddOrg creates an org with owners and members. Missing users are created.
func (s *Server) AddOrg(login string, owners, members []string) *Org {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := &Org{Account: *s.account(login, true), Owners: owners, Members: members, Secrets: map[string][]string{}}
	s.accounts[strings.ToLower(login)] = &o.Account
	s.orgs[strings.ToLower(login)] = o
	for _, u := range append(append([]string{}, owners...), members...) {
		s.account(u, false)
	}
	return o
}

// AddTeam creates a team.
func (s *Server) AddTeam(o *Org, slug, parent string, members []string, repos map[string]Role) *Team {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := &Team{ID: s.id(), Slug: slug, Parent: parent, Members: members, Repos: repos}
	for _, u := range members {
		s.account(u, false)
	}
	o.Teams = append(o.Teams, t)
	return t
}

// AddRepo creates a repo with one commit. Without files it stays empty.
func (s *Server) AddRepo(owner, name string, private bool, files map[string]string) *Repo {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := &Repo{
		ID: s.id(), Owner: s.account(owner, false), Name: name, Private: private, DefaultBranch: "main", Collaborators: map[string]Role{},
		Envs: map[string]*Env{}, Checks: map[string][]Check{}, git: newGitStore(),
	}
	s.repos[r.ID] = r
	if len(files) > 0 {
		r.commit("main", "Initial commit", owner, files, s.now())
	}
	return r
}

func (r *Repo) commit(branch, msg, author string, files map[string]string, when time.Time) string {
	t := tree{}
	var parents []string
	if p, ok := r.git.refs["refs/heads/"+branch]; ok {
		parents = []string{p}
		for k, v := range r.git.files(p) {
			t[k] = v
		}
	}
	for p, c := range files {
		if c == "" {
			delete(t, p)
			continue
		}
		t[p] = entry{"100644", r.git.blob([]byte(c))}
	}
	sha := r.git.commit(r.git.tree(t), msg, author, parents, when)
	r.git.refs["refs/heads/"+branch] = sha
	return sha
}

// Commit adds a commit to a branch. An empty content deletes a file.
func (s *Server) Commit(r *Repo, branch, msg, author string, files map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.commit(branch, msg, author, files, s.now())
}

// Branch creates a branch or tag ("refs/heads/x", "refs/tags/v1") from a ref.
func (s *Server) Branch(r *Repo, ref, from string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sha, ok := r.git.resolve(from, r.DefaultBranch)
	if !ok {
		panic("fakegithub: no ref " + from)
	}
	r.git.refs[ref] = sha
	return sha
}

// Fork copies a repo to another owner, with shared history.
func (s *Server) Fork(r *Repo, owner string) *Repo {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := &Repo{
		ID: s.id(), Owner: s.account(owner, false), Name: r.Name, Private: r.Private, DefaultBranch: r.DefaultBranch,
		Collaborators: map[string]Role{}, Envs: map[string]*Env{}, Checks: map[string][]Check{}, git: newGitStore(),
	}
	f.git.blobs, f.git.trees, f.git.commits = r.git.blobs, r.git.trees, r.git.commits // GitHub shares objects too
	for k, v := range r.git.refs {
		f.git.refs[k] = v
	}
	s.repos[f.ID] = f
	return f
}

// OpenPull opens a pull request. head may be a fork.
func (s *Server) OpenPull(r, head *Repo, headRef, title, author string) *PullRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.openPull(r, head, headRef, r.DefaultBranch, title, "", author)
}

func (s *Server) openPull(r, head *Repo, headRef, base, title, body, author string) *PullRequest {
	p := &PullRequest{
		Number: len(r.Pulls) + 1, Title: title, Body: body, Author: author, HeadRepo: head, HeadRef: headRef, BaseRef: base, State: "open",
		CreatedAt: s.now(), Updated: s.now(),
	}
	s.account(author, false)
	r.Pulls = append(r.Pulls, p)
	return p
}

// HeadSHA is the commit at the head of a pull request.
func (p *PullRequest) HeadSHA() string { return p.HeadRepo.git.refs["refs/heads/"+p.HeadRef] }

// AddApp registers a GitHub App. permissions uses the names of the API, such as
// "contents": "read".
func (s *Server) AddApp(id, clientSecret string, key *rsa.PublicKey, permissions map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[id] = &app{id: id, clientSecret: clientSecret, key: key, permissions: permissions}
}

// Install installs an app on an account. Without repos it covers all of them.
func (s *Server) Install(appID, login string, repos ...*Repo) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[strings.ToLower(login)]
	if s.apps[appID] == nil || a == nil {
		panic(fmt.Sprintf("fakegithub: cannot install %s on %s", appID, login))
	}
	in := &installation{id: s.id(), app: s.apps[appID], account: a}
	if len(repos) > 0 {
		in.repos = map[int64]bool{}
		for _, r := range repos {
			in.repos[r.ID] = true
		}
	}
	s.insts[in.id] = in
	return in.id
}

// Uninstall removes an installation and its tokens.
func (s *Server) Uninstall(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.insts, id)
	for k, t := range s.tokens {
		if t.inst != nil && t.inst.id == id {
			delete(s.tokens, k)
		}
	}
}

// Suspend suspends an installation or activates it again.
func (s *Server) Suspend(id int64, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.insts[id].suspended = nil
	if on {
		now := s.now()
		s.insts[id].suspended = &now
	}
}

// DeleteRepo removes a repo.
func (s *Server) DeleteRepo(r *Repo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.repos, r.ID)
}

// UserToken returns a token for a user, as if they had logged in.
func (s *Server) UserToken(login string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newToken("ghu_", &token{user: s.account(login, false), expires: s.now().Add(8 * time.Hour)})
}

// role is the access of a user to a repo, from every source GitHub knows.
func (s *Server) role(login string, r *Repo) Role {
	best := Role("")
	up := func(x Role) {
		if x.rank() > best.rank() {
			best = x
		}
	}
	if strings.EqualFold(login, r.Owner.Login) {
		return Admin
	}
	if !r.Private {
		up(Pull)
	}
	up(r.Collaborators[login])
	if o := s.orgs[strings.ToLower(r.Owner.Login)]; o != nil {
		if contains(o.Owners, login) {
			return Admin
		}
		if contains(o.Members, login) {
			up(o.Base)
		}
		for _, t := range o.Teams {
			if !contains(s.teamMembers(o, t), login) {
				continue
			}
			for x := t; x != nil; x = o.team(x.Parent) {
				up(x.Repos[r.Name])
			}
		}
	}
	return best
}

func (o *Org) team(slug string) *Team {
	for _, t := range o.Teams {
		if t.Slug == slug && slug != "" {
			return t
		}
	}
	return nil
}

// teamMembers includes members of child teams, as GitHub's list does.
func (s *Server) teamMembers(o *Org, t *Team) []string {
	out := append([]string{}, t.Members...)
	for _, c := range o.Teams {
		if c.Parent == t.Slug {
			for _, m := range s.teamMembers(o, c) {
				if !contains(out, m) {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func contains(list []string, x string) bool {
	for _, v := range list {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
