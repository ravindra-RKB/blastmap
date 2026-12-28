package fakegithub

import (
	"crypto/sha1" //nolint:gosec // git object ids are SHA-1
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// object ids are computed exactly as git does, so they behave like real ones.
func objectID(kind string, data []byte) string {
	h := sha1.New() //nolint:gosec // see above
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

type entry struct {
	Mode string
	SHA  string
}

type tree map[string]entry // flat: full path to blob

type commit struct {
	SHA, Tree, Message, Author string
	Parents                    []string
	When                       time.Time
}

type gitStore struct {
	blobs   map[string][]byte
	trees   map[string]tree
	commits map[string]*commit
	refs    map[string]string // refs/heads/main to a commit id
}

func newGitStore() *gitStore {
	return &gitStore{blobs: map[string][]byte{}, trees: map[string]tree{}, commits: map[string]*commit{}, refs: map[string]string{}}
}

func (g *gitStore) blob(data []byte) string {
	id := objectID("blob", data)
	g.blobs[id] = data
	return id
}

// tree stores a flat file list and returns the id of the nested git tree.
func (g *gitStore) tree(t tree) string {
	id := treeID(t)
	g.trees[id] = t
	return id
}

func treeID(t tree) string {
	type item struct{ mode, name, sha string }
	var items []item
	dirs := map[string]tree{}
	for p, e := range t {
		if dir, rest, ok := strings.Cut(p, "/"); ok {
			if dirs[dir] == nil {
				dirs[dir] = tree{}
			}
			dirs[dir][rest] = e
			continue
		}
		items = append(items, item{e.Mode, p, e.SHA})
	}
	for d, sub := range dirs {
		items = append(items, item{"40000", d, treeID(sub)})
	}
	// git sorts folders as if their name ended with a slash.
	key := func(i item) string {
		if i.mode == "40000" {
			return i.name + "/"
		}
		return i.name
	}
	sort.Slice(items, func(a, b int) bool { return key(items[a]) < key(items[b]) })
	var b strings.Builder
	for _, i := range items {
		raw, err := hex.DecodeString(i.sha)
		if err != nil {
			panic(err)
		}
		b.WriteString(i.mode + " " + i.name + "\x00" + string(raw))
	}
	return objectID("tree", []byte(b.String()))
}

func (g *gitStore) commit(treeSHA, message, author string, parents []string, when time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tree %s\n", treeSHA)
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	who := fmt.Sprintf("%s <%s@example.test> %d +0000", author, author, when.Unix())
	fmt.Fprintf(&b, "author %s\ncommitter %s\n\n%s", who, who, message)
	id := objectID("commit", []byte(b.String()))
	g.commits[id] = &commit{SHA: id, Tree: treeSHA, Message: message, Author: author, Parents: parents, When: when}
	return id
}

// resolve finds the commit of a branch, tag or commit id.
func (g *gitStore) resolve(ref, defaultBranch string) (string, bool) {
	if ref == "HEAD" || ref == "" {
		ref = defaultBranch
	}
	for _, full := range []string{ref, "refs/" + ref, "refs/heads/" + ref, "refs/tags/" + ref} {
		if sha, ok := g.refs[full]; ok {
			return sha, true
		}
	}
	if c, ok := g.commits[ref]; ok {
		return c.SHA, true
	}
	return "", false
}

func (g *gitStore) isAncestor(old, sha string) bool {
	seen := map[string]bool{}
	todo := []string{sha}
	for len(todo) > 0 {
		x := todo[0]
		todo = todo[1:]
		if x == old {
			return true
		}
		if c := g.commits[x]; c != nil && !seen[x] {
			seen[x] = true
			todo = append(todo, c.Parents...)
		}
	}
	return false
}

// mergeBase is the newest commit of a's first-parent line that b contains.
func (g *gitStore) mergeBase(a, b string) string {
	for c := g.commits[a]; c != nil; {
		if g.isAncestor(c.SHA, b) {
			return c.SHA
		}
		if len(c.Parents) == 0 {
			break
		}
		c = g.commits[c.Parents[0]]
	}
	return ""
}

func (g *gitStore) files(commitSHA string) tree {
	c := g.commits[commitSHA]
	if c == nil {
		return tree{}
	}
	return g.trees[c.Tree]
}
