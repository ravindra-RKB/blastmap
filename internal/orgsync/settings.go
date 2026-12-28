package orgsync

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"blastmap/internal/analyze"
	"blastmap/internal/ghapi"
	"blastmap/internal/graph"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

// settings are facts that are not in the repository's files.
type settings struct {
	org           db.Org
	repo          string
	secrets       map[string]graph.Node // repo secrets by upper-case name
	orgSecrets    map[string]graph.Node // org secrets this repo can use
	envs          []ghapi.Environment
	envSecrets    map[string]map[string]graph.Node // by lower-case environment, then name
	collaborators []ghapi.Collaborator
	complete      bool // every list of secrets could be read
	gaps          gaps
}

func readSettings(ctx context.Context, c *ghapi.Client, o db.Org, r ghapi.Repository) (*settings, error) {
	s := &settings{org: o, repo: r.FullName, envSecrets: map[string]map[string]graph.Node{}, complete: true}
	node := func(key, name string) graph.Node { return graph.Node{Key: key, Kind: graph.Secret, Name: name} }
	read := func(what, path string, key func(name string) string, ofRepo bool) (map[string]graph.Node, error) {
		list, ok, err := optional[ghapi.SecretName](ctx, c, &s.gaps, what, path, "secrets")
		if err != nil {
			return nil, err
		}
		s.complete = s.complete && ok
		out := map[string]graph.Node{}
		for _, x := range list {
			n := node(key(x.Name), x.Name)
			if ofRepo {
				n.Repo = r.FullName
			}
			out[strings.ToUpper(x.Name)] = n
		}
		return out, nil
	}
	var err error
	if s.secrets, err = read("names of repository secrets", s.path("actions/secrets"), func(n string) string { return analyze.SecretKey(s.repo, n) }, true); err != nil {
		return nil, err
	}
	if !o.IsUser {
		key := func(n string) string { return "secret:org:" + strings.ToLower(o.Login) + "/" + strings.ToUpper(n) }
		if s.orgSecrets, err = read("names of organization secrets", s.path("actions/organization-secrets"), key, false); err != nil {
			return nil, err
		}
	}
	if s.envs, _, err = optional[ghapi.Environment](ctx, c, &s.gaps, "environments", s.path("environments"), "environments"); err != nil {
		return nil, err
	}
	for _, e := range s.envs {
		key := func(n string) string { return envSecretKey(s.repo, e.Name, n) }
		m, err := read(fmt.Sprintf("names of secrets in environment %q", e.Name), s.envPath(e.Name), key, true)
		if err != nil {
			return nil, err
		}
		s.envSecrets[strings.ToLower(e.Name)] = m
	}
	if s.collaborators, _, err = optional[ghapi.Collaborator](ctx, c, &s.gaps, "collaborators", s.path("collaborators"), ""); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *settings) path(rest string) string { return "repos/" + s.repo + "/" + rest }

func (s *settings) envPath(env string) string {
	return s.path("environments/" + url.PathEscape(env) + "/secrets")
}

func envSecretKey(repo, env, name string) string {
	return "secret:env:" + strings.ToLower(repo) + "/" + strings.ToLower(env) + "/" + strings.ToUpper(name)
}

// lookup finds the secret that GitHub would use. An environment wins over the
// repo, and the repo wins over the org.
// https://docs.github.com/en/actions/concepts/security/secrets
func (s *settings) lookup(name, env string) (graph.Node, analyze.SecretStatus) {
	name = strings.ToUpper(name)
	for _, m := range []map[string]graph.Node{s.envSecrets[strings.ToLower(env)], s.secrets, s.orgSecrets} {
		if n, ok := m[name]; ok {
			return n, analyze.SecretFound
		}
	}
	if s.complete && !strings.Contains(env, "${{") {
		return graph.Node{}, analyze.SecretMissing
	}
	return graph.Node{}, analyze.SecretUnknown
}

// addTo adds settings to the graph that came from the files.
func (s *settings) addTo(g *graph.Graph) {
	repo := analyze.RepoKey(s.repo)
	writers := func() graph.Props { return graph.Props{store.Audience: store.AudienceWrite} }
	add := func(from string, m map[string]graph.Node, path, reason string) {
		for _, n := range m {
			g.AddNode(n)
			g.AddEdge(graph.Edge{
				Kind: graph.Contains, Src: from, Dst: n.Key, Grants: graph.Read, Confidence: graph.Inferred, Reason: reason,
				Evidence: api("%s", path), Props: writers(),
			})
		}
	}
	const push = "whoever can push to the repository can add a workflow that reads the secret, unless a rule we cannot see prevents it"
	add(repo, s.secrets, s.path("actions/secrets"), push)
	add(repo, s.orgSecrets, s.path("actions/organization-secrets"), push)
	if len(s.orgSecrets) > 0 {
		org := "org:" + strings.ToLower(s.org.Login)
		g.AddNode(graph.Node{Key: org, Kind: graph.Org, Name: s.org.Login})
		for _, n := range s.orgSecrets {
			g.AddEdge(graph.Edge{
				Kind: graph.Contains, Src: org, Dst: n.Key, Grants: graph.Read, Evidence: api("%s", s.path("actions/organization-secrets")), Props: writers(),
			})
		}
	}
	s.expandWildcard(g)
	for _, e := range s.envs {
		key := analyze.EnvironmentKey(s.repo, e.Name)
		g.AddNode(graph.Node{Key: key, Kind: graph.Environment, Name: e.Name, Repo: s.repo})
		edge := graph.Edge{
			Kind: graph.Contains, Src: repo, Dst: key, Grants: graph.Control, Confidence: graph.Inferred, Evidence: api("%s", s.path("environments")),
			Reason: "a workflow in the repository can deploy to the environment",
		}
		for _, p := range e.ProtectionRules {
			switch p.Type {
			case "required_reviewers":
				edge.Grants, edge.Reason = graph.None, "a reviewer has to approve every deployment"
			case "branch_policy":
				if edge.Grants != graph.None {
					edge.Reason = "a workflow on an allowed branch can deploy to the environment"
				}
			}
		}
		g.AddEdge(edge)
		add(key, s.envSecrets[strings.ToLower(e.Name)], s.envPath(e.Name), "a job that deploys to the environment can read it")
	}
	for _, p := range s.collaborators {
		// GitHub reports the effective role here: direct, team, org or owner.
		access(g, userNode(g, p.Account), repo, p.Permissions, api("%s", s.path("collaborators")))
	}
}

// expandWildcard names the secrets behind "secrets: inherit" and
// toJSON(secrets), which a workflow file cannot tell.
func (s *settings) expandWildcard(g *graph.Graph) {
	all := g.Node(analyze.SecretKey(s.repo, "*"))
	if all == nil {
		return
	}
	for _, e := range g.In(all.Key) {
		if e.Kind != graph.ReadsSecret {
			continue
		}
		for _, m := range []map[string]graph.Node{s.secrets, s.orgSecrets} {
			for _, n := range m {
				g.AddNode(n)
				g.AddEdge(graph.Edge{
					Kind: graph.ReadsSecret, Src: e.Src, Dst: n.Key, Grants: graph.Read, Confidence: e.Confidence, Reason: e.Reason,
					Evidence: e.Evidence, Props: graph.Props{store.Audience: store.AudienceWrite},
				})
			}
		}
	}
}
