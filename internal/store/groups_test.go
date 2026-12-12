package store

import "testing"

func TestHasGroupCycle(t *testing.T) {
	tree := map[string][]string{
		"a": {"b", "c"},
		"b": {"d"},
		"c": {"d"},
	}
	if !HasGroupCycle(tree, "a", "a") {
		t.Fatal("expected self-loop to be detected")
	}
	if !HasGroupCycle(tree, "d", "a") {
		t.Fatal("expected transitive cycle d->a (when a already reaches d) to be detected")
	}
	if !HasGroupCycle(tree, "d", "b") {
		t.Fatal("expected direct reverse edge d->b (when b already reaches d) to be detected")
	}
	if HasGroupCycle(tree, "e", "a") {
		t.Fatal("did not expect cycle when adding child a under root e")
	}
	if HasGroupCycle(tree, "b", "c") {
		t.Fatal("did not expect cycle on diamond DAG edge b->c")
	}
}
