package fakegithub

import "testing"

const wantNested = "abc7f9cd91a72575712c2f7b59e71c7f3ddb2597"

// The expected ids come from git itself (git hash-object, git mktree).
func TestObjectIDs(t *testing.T) {
	if got := objectID("blob", []byte("hello\n")); got != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Errorf("blob id = %s", got)
	}
	if got := treeID(tree{}); got != "4b825dc642cb6eb9a060e54bf8d69288fbee4904" {
		t.Errorf("id of the empty tree = %s", got)
	}
	hello := objectID("blob", []byte("hello\n"))
	if got := treeID(tree{"b/c.txt": {"100644", hello}, "a.txt": {"100644", hello}, "b.txt": {"100755", hello}}); got != wantNested {
		t.Errorf("id of a nested tree = %s", got)
	}
}
