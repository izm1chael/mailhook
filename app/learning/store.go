package learning

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Artifact store layout under DataDir/learning/models:
//
//	model-<checksum16>.json   immutable artifacts
//	active.json               atomic pointer {active, previous, updated_at}
const (
	// ArtifactKeep is how many artifacts a promote keeps on disk.
	ArtifactKeep = 5
	// ActivePointerFile is the pointer document name.
	ActivePointerFile = "active.json"
)

// ActivePointer is the content of active.json. Previous makes rollback a pure
// pointer swap, and UpdatedAt records when the swap happened for the audit.
type ActivePointer struct {
	Active    string    `json:"active"`
	Previous  string    `json:"previous,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Store manages the artifact directory. Now is injectable for deterministic
// pointer documents in tests.
type Store struct {
	Dir string
	Now func() time.Time
}

// NewStore returns the artifact store for a MailHook data directory.
func NewStore(dataDir string) *Store {
	return &Store{Dir: filepath.Join(dataDir, "learning", "models"), Now: func() time.Time { return time.Now().UTC() }}
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// EnsureDir creates the artifact directory with owner-only permissions.
func (s *Store) EnsureDir() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("learning: create model directory: %w", err)
	}
	return nil
}

// path validates a bare artifact name and returns its full path. Names come
// from the pointer document, so a crafted "../" must never escape the store.
func (s *Store) path(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("learning: invalid artifact name %q", name)
	}
	if !strings.HasSuffix(name, ".json") || name == ActivePointerFile {
		return "", fmt.Errorf("learning: invalid artifact name %q", name)
	}
	return filepath.Join(s.Dir, name), nil
}

// Save writes one validated artifact under its checksum-derived name. The
// write is atomic (temp file, fsync, rename) so a crash never leaves a
// half-written model that a pointer could reference.
func (s *Store) Save(model *Model) (string, error) {
	if err := s.EnsureDir(); err != nil {
		return "", err
	}
	raw, err := model.Marshal()
	if err != nil {
		return "", err
	}
	if len(model.Checksum) < 16 {
		return "", fmt.Errorf("learning: model has no checksum")
	}
	name := "model-" + model.Checksum[:16] + ".json"
	path, err := s.path(name)
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(path, raw); err != nil {
		return "", err
	}
	return name, nil
}

// Pointer reads active.json. A missing pointer is not an error: it means no
// model has been promoted yet.
func (s *Store) Pointer() (ActivePointer, error) {
	var pointer ActivePointer
	raw, err := os.ReadFile(filepath.Join(s.Dir, ActivePointerFile)) // #nosec G304 -- fixed name under DataDir
	if err != nil {
		if os.IsNotExist(err) {
			return ActivePointer{}, nil
		}
		return ActivePointer{}, fmt.Errorf("learning: read active pointer: %w", err)
	}
	if err := jsonUnmarshalStrict(raw, &pointer); err != nil {
		return ActivePointer{}, fmt.Errorf("learning: decode active pointer: %w", err)
	}
	return pointer, nil
}

// ActiveModel loads the artifact the pointer names.
func (s *Store) ActiveModel() (*Model, string, error) {
	pointer, err := s.Pointer()
	if err != nil {
		return nil, "", err
	}
	if pointer.Active == "" {
		return nil, "", fmt.Errorf("learning: no active model in %s", s.Dir)
	}
	path, err := s.path(pointer.Active)
	if err != nil {
		return nil, "", err
	}
	model, err := Load(path)
	return model, pointer.Active, err
}

// Promote points active.json at name and records the previous artifact for
// rollback. The artifact must load first: a broken model is never promoted.
func (s *Store) Promote(name string) (ActivePointer, error) {
	path, err := s.path(name)
	if err != nil {
		return ActivePointer{}, err
	}
	if _, err := Load(path); err != nil {
		return ActivePointer{}, fmt.Errorf("learning: refusing to promote %q: %w", name, err)
	}
	current, err := s.Pointer()
	if err != nil {
		return ActivePointer{}, err
	}
	next := ActivePointer{Active: name, Previous: current.Active, UpdatedAt: s.now()}
	if next.Previous == name {
		next.Previous = current.Previous
	}
	if err := s.writePointer(next); err != nil {
		return ActivePointer{}, err
	}
	if _, err := s.Prune(ArtifactKeep); err != nil {
		return next, err
	}
	return next, nil
}

// Rollback swaps active and previous. It fails when there is no previous
// artifact (nothing was ever promoted before the current model).
func (s *Store) Rollback() (ActivePointer, error) {
	current, err := s.Pointer()
	if err != nil {
		return ActivePointer{}, err
	}
	if current.Previous == "" {
		return ActivePointer{}, fmt.Errorf("learning: no previous model to roll back to")
	}
	if _, err := Load(filepath.Join(s.Dir, current.Previous)); err != nil {
		return ActivePointer{}, fmt.Errorf("learning: previous model is unusable: %w", err)
	}
	next := ActivePointer{Active: current.Previous, Previous: current.Active, UpdatedAt: s.now()}
	if err := s.writePointer(next); err != nil {
		return ActivePointer{}, err
	}
	return next, nil
}

// Reject deletes a candidate artifact that failed review.
func (s *Store) Reject(name string) error {
	path, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// List returns the artifact names, newest modification first with a name
// tie-break, excluding the pointer document.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	type artifact struct {
		name    string
		modTime time.Time
	}
	var artifacts []artifact
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == ActivePointerFile || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, artifact{name: entry.Name(), modTime: info.ModTime()})
	}
	sort.Slice(artifacts, func(i, j int) bool {
		if !artifacts[i].modTime.Equal(artifacts[j].modTime) {
			return artifacts[i].modTime.After(artifacts[j].modTime)
		}
		return artifacts[i].name > artifacts[j].name
	})
	names := make([]string, len(artifacts))
	for i, artifact := range artifacts {
		names[i] = artifact.name
	}
	return names, nil
}

// Prune keeps the newest keep artifacts plus the active and previous ones.
func (s *Store) Prune(keep int) ([]string, error) {
	if keep < 1 {
		keep = ArtifactKeep
	}
	pointer, err := s.Pointer()
	if err != nil {
		return nil, err
	}
	names, err := s.List()
	if err != nil {
		return nil, err
	}
	protected := map[string]bool{pointer.Active: true, pointer.Previous: true}
	var removed []string
	kept := 0
	for _, name := range names {
		if protected[name] {
			continue
		}
		kept++
		if kept <= keep {
			continue
		}
		if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !os.IsNotExist(err) {
			return removed, err
		}
		removed = append(removed, name)
	}
	sort.Strings(removed)
	return removed, nil
}

func (s *Store) writePointer(pointer ActivePointer) error {
	if err := s.EnsureDir(); err != nil {
		return err
	}
	raw, err := jsonMarshalIndent(pointer)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.Dir, ActivePointerFile), append(raw, '\n'))
}

// writeFileAtomic writes data to a temp file in the destination directory,
// syncs it, and renames it into place. Readers therefore see either the old
// or the new document, never a partial one.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close() //nolint:errcheck
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close() //nolint:errcheck
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close() //nolint:errcheck
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// jsonMarshalIndent is the canonical indented encoding used for pointer
// documents (struct fields only, so it is stable).
func jsonMarshalIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }

// jsonUnmarshalStrict decodes one JSON value and rejects unknown fields.
func jsonUnmarshalStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
