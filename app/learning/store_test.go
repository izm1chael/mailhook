package learning

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// distinctModel returns a valid artifact with a unique checksum per variant.
func distinctModel(t *testing.T, variant float64) *Model {
	t.Helper()
	model := minimalModel(t)
	model.Bias = variant
	sum, err := model.ComputeChecksum()
	if err != nil {
		t.Fatalf("checksum: %v", err)
	}
	model.Checksum = sum
	if err := model.Validate(); err != nil {
		t.Fatalf("variant %v invalid: %v", variant, err)
	}
	return model
}

func TestStorePromoteRollback(t *testing.T) {
	store := NewStore(t.TempDir())
	store.Now = func() time.Time { return testNow }

	first := distinctModel(t, 0)
	firstName, err := store.Save(first)
	if err != nil {
		t.Fatalf("save first: %v", err)
	}
	if _, err := store.Promote(firstName); err != nil {
		t.Fatalf("promote first: %v", err)
	}
	second := distinctModel(t, 1)
	secondName, err := store.Save(second)
	if err != nil {
		t.Fatalf("save second: %v", err)
	}
	pointer, err := store.Promote(secondName)
	if err != nil {
		t.Fatalf("promote second: %v", err)
	}
	if pointer.Active != secondName || pointer.Previous != firstName {
		t.Fatalf("pointer = %+v, want active %s previous %s", pointer, secondName, firstName)
	}
	active, name, err := store.ActiveModel()
	if err != nil {
		t.Fatalf("active model: %v", err)
	}
	if name != secondName || active.Bias != 1 {
		t.Fatalf("active = %s bias %v, want %s bias 1", name, active.Bias, secondName)
	}

	rolled, err := store.Rollback()
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if rolled.Active != firstName || rolled.Previous != secondName {
		t.Fatalf("rollback pointer = %+v", rolled)
	}
	// A second rollback swaps back: both artifacts stay usable.
	swapped, err := store.Rollback()
	if err != nil {
		t.Fatalf("second rollback: %v", err)
	}
	if swapped.Active != secondName || swapped.Previous != firstName {
		t.Fatalf("second rollback pointer = %+v", swapped)
	}
}

func TestStoreRollbackWithoutPrevious(t *testing.T) {
	store := NewStore(t.TempDir())
	store.Now = func() time.Time { return testNow }
	name, err := store.Save(distinctModel(t, 0))
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := store.Promote(name); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if _, err := store.Rollback(); err == nil {
		t.Fatal("rollback without a previous artifact succeeded")
	}
}

func TestStoreRejectsBrokenAndTraversal(t *testing.T) {
	store := NewStore(t.TempDir())
	store.Now = func() time.Time { return testNow }
	if err := store.EnsureDir(); err != nil {
		t.Fatalf("ensure dir: %v", err)
	}
	broken := filepath.Join(store.Dir, "model-broken.json")
	if err := os.WriteFile(broken, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write broken: %v", err)
	}
	if _, err := store.Promote("model-broken.json"); err == nil {
		t.Fatal("broken artifact was promoted")
	}
	if _, err := store.Promote("../escape.json"); err == nil {
		t.Fatal("path traversal was accepted")
	}
	if _, err := store.Promote("active.json"); err == nil {
		t.Fatal("pointer document was accepted as an artifact")
	}
}

func TestStorePruneKeepsRecentAndActive(t *testing.T) {
	store := NewStore(t.TempDir())
	store.Now = func() time.Time { return testNow }
	var names []string
	// Save and promote in order, like an operator promoting each trained model.
	for i := 0; i < 9; i++ {
		name, err := store.Save(distinctModel(t, float64(i)))
		if err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
		names = append(names, name)
		if _, err := store.Promote(name); err != nil {
			t.Fatalf("promote %s: %v", name, err)
		}
	}
	pointer, err := store.Pointer()
	if err != nil {
		t.Fatalf("pointer: %v", err)
	}
	listed, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(listed) > ArtifactKeep+2 {
		t.Fatalf("artifacts = %d, want at most %d (+active/previous)", len(listed), ArtifactKeep)
	}
	found := map[string]bool{}
	for _, name := range listed {
		found[name] = true
	}
	if !found[pointer.Active] {
		t.Fatalf("active artifact %s was pruned", pointer.Active)
	}
	// The oldest artifact must be gone: pruning keeps the newest ones.
	if found[names[0]] {
		t.Fatalf("oldest artifact %s survived pruning", names[0])
	}
}

func TestStorePointerMissingIsEmpty(t *testing.T) {
	store := NewStore(t.TempDir())
	pointer, err := store.Pointer()
	if err != nil {
		t.Fatalf("pointer: %v", err)
	}
	if pointer.Active != "" {
		t.Fatalf("pointer = %+v, want empty", pointer)
	}
	if _, _, err := store.ActiveModel(); err == nil {
		t.Fatal("active model without a pointer succeeded")
	}
}
