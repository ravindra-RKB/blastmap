package store_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"blastmap/internal/graph"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
	"blastmap/internal/testdb"
)

func org(t *testing.T, s *store.Store, id int64, login string) db.Org {
	t.Helper()
	inst := id * 10
	o, err := s.UpsertOrg(context.Background(), db.UpsertOrgParams{GithubID: id, Login: login, InstallationID: &inst})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func repo(t *testing.T, s *store.Store, o db.Org, id int64, name string) db.Repo {
	t.Helper()
	r, err := s.UpsertRepo(context.Background(), db.UpsertRepoParams{OrgID: o.ID, GithubID: id, Name: name, DefaultBranch: "main", Private: true})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func system(t *testing.T, s *store.Store, o db.Org) store.Viewer {
	t.Helper()
	v, err := s.System(context.Background(), o.ID)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var ev = []graph.Evidence{{File: "x.yml", Line: 1}}

// pipeline is action -> job -> secret, and job -> repo, for one repo.
func pipeline(name string) *graph.Graph {
	g := graph.New()
	r, w, j, sec := "repo:"+name, "workflow:"+name+"/ci.yml", "job:"+name+"/ci.yml#a", "secret:repo:"+name+"/TOKEN"
	g.AddNode(graph.Node{Key: r, Kind: graph.Repo, Name: name, Repo: name})
	g.AddNode(graph.Node{Key: w, Kind: graph.Workflow, Name: "ci.yml", Repo: name})
	g.AddNode(graph.Node{Key: j, Kind: graph.Job, Name: "a", Repo: name})
	g.AddNode(graph.Node{Key: sec, Kind: graph.Secret, Name: "TOKEN", Repo: name})
	g.AddNode(graph.Node{Key: "action:x/y@v1", Kind: graph.Action, Name: "x/y@v1", Props: graph.Props{"repo": "x/y"}})
	add := func(k graph.EdgeKind, a, b string, l graph.Level, p graph.Props) {
		g.AddEdge(graph.Edge{Kind: k, Src: a, Dst: b, Grants: l, Evidence: ev, Props: p})
	}
	add(graph.Contains, r, w, graph.Control, nil)
	add(graph.RunsJob, w, j, graph.Control, nil)
	add(graph.UsesAction, j, "action:x/y@v1", graph.Control, nil)
	add(graph.ReadsSecret, j, sec, graph.Read, nil)
	add(graph.HasPermission, j, r, graph.Write, nil)
	return g
}

func write(t *testing.T, s *store.Store, o db.Org, r *db.Repo, g *graph.Graph) {
	t.Helper()
	if err := s.WriteGraph(context.Background(), store.Scope{OrgID: o.ID, Repo: r}, g, nil); err != nil {
		t.Fatal(err)
	}
}

func keys(r *store.Reached) string {
	var out []string
	for st := range r.Reached {
		out = append(out, st.Node)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestSyncKeepsHistory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	o := org(t, s, 1, "acme")
	r := repo(t, s, o, 100, "acme/api")
	write(t, s, o, &r, pipeline("acme/api"))
	v := system(t, s, o)
	first, err := s.Load(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(first.Edges()); n != 5 {
		t.Fatalf("%d edges, want 5", n)
	}
	uses := func(g *graph.Graph) *graph.Edge { return g.Out("job:acme/api/ci.yml#a")[0] }
	t0 := *uses(first).FirstSeen

	time.Sleep(5 * time.Millisecond)
	write(t, s, o, &r, pipeline("acme/api"))
	again, _ := s.Load(ctx, v)
	if e := uses(again); !e.FirstSeen.Equal(t0) || !e.LastSeen.After(t0) {
		t.Errorf("first seen moved or last seen did not: %v %v, was %v", e.FirstSeen, e.LastSeen, t0)
	}

	// The workflow is gone. Only the repo is left, and history stays in the table.
	empty := graph.New()
	empty.AddNode(graph.Node{Key: "repo:acme/api", Kind: graph.Repo, Name: "acme/api", Repo: "acme/api"})
	write(t, s, o, &r, empty)
	gone, _ := s.Load(ctx, v)
	if len(gone.Edges()) != 0 || len(gone.Nodes()) != 1 {
		t.Errorf("%d edges and %d nodes left", len(gone.Edges()), len(gone.Nodes()))
	}
	var kept int
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM edges WHERE deleted_at IS NOT NULL").Scan(&kept); err != nil || kept != 5 {
		t.Errorf("%d retired edges, want 5 (%v)", kept, err)
	}

	// It comes back: this is a new sighting.
	time.Sleep(5 * time.Millisecond)
	write(t, s, o, &r, pipeline("acme/api"))
	back, _ := s.Load(ctx, v)
	if e := uses(back); !e.FirstSeen.After(t0) {
		t.Error("a fact that returned must get a new first seen time")
	}
	got, err := s.OrgByID(ctx, o.ID)
	if err != nil || got.Version != 4 {
		t.Errorf("version %d, want 4 (%v)", got.Version, err)
	}
}

// Workers on two computers never have exactly the same time.
func TestSyncAfterAWorkerWithAFastClock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	o := org(t, s, 1, "acme")
	r := repo(t, s, o, 100, "acme/api")
	write(t, s, o, &r, pipeline("acme/api"))
	if _, err := s.Pool.Exec(ctx, "UPDATE edges SET first_seen = now() + interval '1 hour', last_seen = now() + interval '1 hour'"); err != nil {
		t.Fatal(err)
	}
	empty := graph.New()
	empty.AddNode(graph.Node{Key: "repo:acme/api", Kind: graph.Repo, Name: "acme/api", Repo: "acme/api"})
	write(t, s, o, &r, empty)
	g, err := s.Load(ctx, system(t, s, o))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(g.Edges()); n != 0 {
		t.Errorf("%d edges stayed although the workflow is gone", n)
	}
}

func TestRenameAndDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	o := org(t, s, 1, "acme")
	r := repo(t, s, o, 100, "acme/old")
	other := repo(t, s, o, 101, "acme/other")
	write(t, s, o, &r, pipeline("acme/old"))
	write(t, s, o, &other, pipeline("acme/other"))
	renamed := repo(t, s, o, 100, "acme/New")
	if renamed.ID != r.ID {
		t.Fatal("a rename must keep the row")
	}
	write(t, s, o, &renamed, pipeline("acme/new"))
	g, err := s.Load(ctx, system(t, s, o))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range g.Nodes() {
		if strings.Contains(n.Key, "old") {
			t.Errorf("old name is still there: %s", n.Key)
		}
	}
	if err := s.DropRepo(ctx, renamed); err != nil {
		t.Fatal(err)
	}
	g, _ = s.Load(ctx, system(t, s, o))
	if g.Node("repo:acme/new") != nil || g.Node("job:acme/new/ci.yml#a") != nil {
		t.Error("a deleted repo is still visible")
	}
	if g.Node("job:acme/other/ci.yml#a") == nil || g.Node("action:x/y@v1") == nil {
		t.Error("the other repo must not be touched")
	}
}

func TestLinkActionsAcrossRepos(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	o := org(t, s, 1, "acme")
	tools := repo(t, s, o, 100, "acme/Tools")
	api := repo(t, s, o, 101, "acme/api")
	g := pipeline("acme/api")
	g.AddNode(graph.Node{Key: "action:acme/tools@v1", Kind: graph.Action, Name: "acme/tools@v1", Props: graph.Props{"repo": "acme/tools"}})
	g.AddEdge(graph.Edge{Kind: graph.UsesAction, Src: "job:acme/api/ci.yml#a", Dst: "action:acme/tools@v1", Grants: graph.Control, Evidence: ev})
	write(t, s, o, &api, g)
	write(t, s, o, &tools, pipeline("acme/tools"))
	res, err := s.Reach(ctx, system(t, s, o), "repo:acme/tools", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(keys(res), "secret:repo:acme/api/TOKEN") {
		t.Errorf("no path across repos: %s", keys(res))
	}
	// The path drops out when the action is no longer used.
	write(t, s, o, &api, pipeline("acme/api"))
	res, err = s.Reach(ctx, system(t, s, o), "repo:acme/tools", 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(keys(res), "acme/api") {
		t.Errorf("stale link: %s", keys(res))
	}
}

func TestViewersSeeOnlyTheirRepos(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	o := org(t, s, 1, "acme")
	pub, priv := repo(t, s, o, 100, "acme/pub"), repo(t, s, o, 101, "acme/priv")
	write(t, s, o, &pub, pipeline("acme/pub"))
	g := pipeline("acme/priv")
	g.AddNode(graph.Node{Key: "action:hidden/tool@v1", Kind: graph.Action, Name: "hidden/tool@v1"})
	g.AddEdge(graph.Edge{Kind: graph.UsesAction, Src: "job:acme/priv/ci.yml#a", Dst: "action:hidden/tool@v1", Grants: graph.Control, Evidence: ev})
	g.AddNode(graph.Node{Key: "secret:repo:acme/priv/SETTINGS", Kind: graph.Secret, Name: "SETTINGS", Repo: "acme/priv"})
	g.AddEdge(graph.Edge{Kind: graph.Contains, Src: "repo:acme/priv", Dst: "secret:repo:acme/priv/SETTINGS", Grants: graph.Read, Evidence: ev, Props: graph.Props{store.Audience: store.AudienceWrite}})
	write(t, s, o, &priv, g)
	people := graph.New()
	people.AddNode(graph.Node{Key: "user:eve", Kind: graph.User, Name: "eve"})
	people.AddNode(graph.Node{Key: "repo:acme/pub", Kind: graph.Repo, Name: "acme/pub", Repo: "acme/pub"})
	people.AddNode(graph.Node{Key: "org:acme", Kind: graph.Org, Name: "acme"})
	people.AddEdge(graph.Edge{Kind: graph.CanWrite, Src: "user:eve", Dst: "repo:acme/pub", Grants: graph.Control, Evidence: ev, Props: graph.Props{store.Audience: store.AudienceMember}})
	people.AddEdge(graph.Edge{Kind: graph.CanAdmin, Src: "user:eve", Dst: "org:acme", Grants: graph.Control, Evidence: ev, Props: graph.Props{store.Audience: store.AudienceOwner}})
	write(t, s, o, nil, people)

	tests := []struct {
		name         string
		v            store.Viewer
		sees, cannot []string
	}{
		{"outsider", store.Viewer{}, nil, []string{"repo:acme/pub", "action:x/y@v1", "user:eve", "org:acme"}},
		{"reader of one repo", store.Viewer{Read: []int64{pub.ID}}, []string{"job:acme/pub/ci.yml#a", "action:x/y@v1"},
			[]string{"repo:acme/priv", "action:hidden/tool@v1", "secret:repo:acme/priv/TOKEN", "user:eve"}},
		{"member", store.Viewer{Read: []int64{pub.ID}, Member: true}, []string{"user:eve"}, []string{"org:acme", "repo:acme/priv"}},
		{"reader of both", store.Viewer{Read: []int64{pub.ID, priv.ID}}, []string{"secret:repo:acme/priv/TOKEN"}, []string{"secret:repo:acme/priv/SETTINGS"}},
		{"writer", store.Viewer{Read: []int64{pub.ID, priv.ID}, Write: []int64{priv.ID}}, []string{"secret:repo:acme/priv/SETTINGS"}, []string{"user:eve"}},
		{"owner", store.Viewer{Read: []int64{pub.ID, priv.ID}, Member: true, Owner: true}, []string{"org:acme"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.v.OrgID = o.ID
			if tt.v.Read == nil {
				tt.v.Read = []int64{}
			}
			if tt.v.Write == nil {
				tt.v.Write = []int64{}
			}
			g, err := s.Load(ctx, tt.v)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range tt.sees {
				if g.Node(k) == nil {
					t.Errorf("cannot see %s", k)
				}
				if _, err := s.Reach(ctx, tt.v, k, 0); err != nil {
					t.Errorf("reach from %s: %v", k, err)
				}
			}
			for _, k := range tt.cannot {
				if g.Node(k) != nil {
					t.Errorf("sees %s", k)
				}
				if _, err := s.Reach(ctx, tt.v, k, 0); !errors.Is(err, graph.ErrNoNode) {
					t.Errorf("reach from hidden %s: %v", k, err)
				}
				if _, err := s.WhoCanReach(ctx, tt.v, k, 0); !errors.Is(err, graph.ErrNoNode) {
					t.Errorf("who can reach hidden %s: %v", k, err)
				}
			}
			// Nothing hidden may show up as a result either.
			res, err := s.Reach(ctx, tt.v, "action:x/y@v1", 0)
			if err == nil {
				for st := range res.Reached {
					if g.Node(st.Node) == nil {
						t.Errorf("reach leaks %s", st.Node)
					}
				}
			}
		})
	}
}

// The same repo name and the same node keys in two orgs must stay apart.
func TestOrgsAreSeparate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	a, b := org(t, s, 1, "a"), org(t, s, 2, "b")
	ra, rb := repo(t, s, a, 100, "a/x"), repo(t, s, b, 200, "b/x")
	write(t, s, a, &ra, pipeline("a/x"))
	write(t, s, b, &rb, pipeline("b/x"))
	// A viewer of org a who claims to read a repo of org b gets nothing from b.
	v := store.Viewer{OrgID: a.ID, Read: []int64{ra.ID, rb.ID}, Write: []int64{rb.ID}, Member: true, Owner: true}
	res, err := s.Reach(ctx, v, "action:x/y@v1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(keys(res), "b/x") {
		t.Errorf("org a sees org b: %s", keys(res))
	}
	if _, err := s.Reach(ctx, v, "repo:b/x", 0); !errors.Is(err, graph.ErrNoNode) {
		t.Errorf("got %v", err)
	}
	// The database itself refuses an edge between two orgs.
	_, err = s.Pool.Exec(ctx, `INSERT INTO edges (org_id, scope, audience, key, kind, src_id, dst_id, grants, confidence, evidence, first_seen, last_seen)
		SELECT $1, 'org', 'read', 'k', 'contains', (SELECT min(id) FROM nodes WHERE org_id = $1), (SELECT min(id) FROM nodes WHERE org_id = $2), 'control', 'confirmed', '[]', now(), now()`, a.ID, b.ID)
	if err == nil || !strings.Contains(err.Error(), "foreign key") {
		t.Errorf("cross-org edge: %v", err)
	}
}

// SQL and Go must give the same answers on random graphs, with cycles.
func TestSQLMatchesMemory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	for i := range 25 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			compareEngines(ctx, t, s, i)
		})
	}
}

func compareEngines(ctx context.Context, t *testing.T, s *store.Store, i int) {
	rng := rand.New(rand.NewPCG(1, uint64(i)))
	o := org(t, s, int64(i+1), fmt.Sprintf("o%d", i))
	g := randomGraph(rng)
	write(t, s, o, nil, g)
	v := store.Viewer{OrgID: o.ID, Read: []int64{}, Write: []int64{}, Member: true, Owner: true}
	back, err := s.Load(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Edges()) != len(g.Edges()) {
		t.Fatalf("graph %d: stored %d edges, loaded %d", i, len(g.Edges()), len(back.Edges()))
	}
	for _, n := range back.Nodes() {
		for _, d := range []int{2, 12} {
			want, err := g.Reach(ctx, n.Key, graph.Limits{MaxDepth: d})
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Reach(ctx, v, n.Key, d)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Reached, want.Reached) || got.Truncated != want.Truncated {
				t.Fatalf("graph %d, reach(%s, %d):\nSQL    %v\nmemory %v", i, n.Key, d, got.Reached, want.Reached)
			}
		}
		if i%5 != 0 {
			continue
		}
		want, _, err := g.WhoCanReach(ctx, n.Key, graph.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		list, err := s.WhoCanReach(ctx, v, n.Key, 0)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, x := range list.By {
			got[x.Key] = x.Distance
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("graph %d, who can reach %s:\nSQL    %v\nmemory %v", i, n.Key, got, want)
		}
	}
}

func randomGraph(rng *rand.Rand) *graph.Graph {
	g := graph.New()
	var list []graph.Node
	for i := range 4 + rng.IntN(20) {
		k := graph.StartKinds[rng.IntN(len(graph.StartKinds))]
		n := graph.Node{Key: fmt.Sprintf("%s:%d", k, i), Kind: k, Name: fmt.Sprint(i)}
		g.AddNode(n)
		list = append(list, n)
	}
	levels := []graph.Level{graph.Control, graph.Write, graph.Read, graph.Poisoned, graph.Affected, graph.None}
	for range 60 {
		// Pick a row of the attack table, so that most edges can be used.
		tr := graph.Transitions[rng.IntN(len(graph.Transitions))]
		a, b := list[rng.IntN(len(list))], list[rng.IntN(len(list))]
		if rng.IntN(4) > 0 {
			for range 30 {
				if a.Kind == tr.At && b.Kind == tr.To {
					break
				}
				a, b = list[rng.IntN(len(list))], list[rng.IntN(len(list))]
			}
		}
		if tr.Dir == graph.Backward {
			a, b = b, a
		}
		g.AddEdge(graph.Edge{Kind: tr.Edge, Src: a.Key, Dst: b.Key, Grants: levels[rng.IntN(len(levels))], Evidence: ev})
	}
	return g
}

// A dense graph where the number of simple paths is astronomical.
func TestDenseGraphStaysFast(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	o := org(t, s, 1, "acme")
	g := graph.New()
	const layers, width = 10, 30
	key := func(l, i int) string { return fmt.Sprintf("team:%d-%d", l, i) }
	for l := range layers {
		for i := range width {
			g.AddNode(graph.Node{Key: key(l, i), Kind: graph.Team, Name: key(l, i)})
		}
	}
	for l := range layers {
		for i := range width {
			for j := range width {
				g.AddEdge(graph.Edge{Kind: graph.MemberOf, Src: key(l, i), Dst: key((l+1)%layers, j), Grants: graph.Control, Evidence: ev})
			}
		}
	}
	write(t, s, o, nil, g)
	v := store.Viewer{OrgID: o.ID, Read: []int64{}, Write: []int64{}, Member: true}
	start := time.Now()
	res, err := s.Reach(ctx, v, key(0, 0), graph.MaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reached) != layers*width {
		t.Errorf("reached %d of %d", len(res.Reached), layers*width)
	}
	t.Logf("9000 edges, depth %d: %v", graph.MaxDepth, time.Since(start))
}
