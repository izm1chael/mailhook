package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FSObjectStore stores objects as files under a single data directory. Keys are
// slash-separated paths relative to that directory (e.g.
// "emls/2026/01/02/<hash>.eml"). It keeps the path-containment checks of the
// original EML store: lexical cleaning against the root, symlink resolution of
// the parent directory, and a final symlink check on the target.
type FSObjectStore struct {
	dataDir string
	root    string // resolved dataDir, used to contain symlinked subdirectories
	log     *slog.Logger
}

// NewFSObjectStore creates a filesystem object store rooted at dataDir.
func NewFSObjectStore(dataDir string, log *slog.Logger) (*FSObjectStore, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create object store dir: %w", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve object store dir: %w", err)
	}
	return &FSObjectStore{dataDir: dataDir, root: resolvedRoot, log: log}, nil
}

// DataDir returns the store root.
func (s *FSObjectStore) DataDir() string { return s.dataDir }

// Put writes r at key. With IfAbsent an existing file is left untouched and the
// call succeeds (the EML key is identity addressed). Without it the write is
// staged in a temporary file and renamed into place, so readers never observe
// a partial object.
func (s *FSObjectStore) Put(_ context.Context, key string, r io.Reader, size int64, opts PutOptions) error {
	absPath, err := s.safeAbs(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		return fmt.Errorf("create object dir: %w", err)
	}
	// Re-validate after MkdirAll: a symlinked date directory must not redirect
	// writes outside the store.
	if absPath, err = s.safeAbs(key); err != nil {
		return err
	}

	if opts.IfAbsent {
		f, err := os.OpenFile(absPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- absPath comes from safeAbs() which rejects traversal outside dataDir
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				return nil
			}
			return fmt.Errorf("write object: %w", err)
		}
		if err := writeAndSync(f, r, size); err != nil {
			// Never leave a partial object behind under its final key.
			_ = os.Remove(absPath)
			return err
		}
		return nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(absPath), ".tmp-object-*")
	if err != nil {
		return fmt.Errorf("create object temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // no-op after a successful rename
	if err := writeAndSync(tmp, r, size); err != nil {
		return err
	}
	if err := os.Rename(tmpName, absPath); err != nil {
		return fmt.Errorf("replace object: %w", err)
	}
	return nil
}

// writeAndSync copies r into f, fsyncs and closes it. size < 0 means unknown.
func writeAndSync(f *os.File, r io.Reader, size int64) error {
	written, err := io.Copy(f, r)
	if err == nil && size >= 0 && written != size {
		err = fmt.Errorf("short write: wrote %d of %d bytes", written, size)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("write object: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close object: %w", closeErr)
	}
	return nil
}

// Get opens the object for streaming. The caller must close the reader.
func (s *FSObjectStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	absPath, err := s.safeAbs(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(absPath) // #nosec G304 -- absPath comes from safeAbs() which rejects traversal outside dataDir
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrObjectNotFound, key)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return f, nil
}

// Delete removes the object; a missing object is not an error.
func (s *FSObjectStore) Delete(_ context.Context, key string) error {
	absPath, err := s.safeAbs(key)
	if err != nil {
		return err
	}
	if err := os.Remove(absPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("delete object: %w", err)
	}
	return nil
}

// Exists reports whether the object is present.
func (s *FSObjectStore) Exists(ctx context.Context, key string) (bool, error) {
	_, err := s.Stat(ctx, key)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrObjectNotFound) {
		return false, nil
	}
	return false, err
}

// Stat returns metadata for one object.
func (s *FSObjectStore) Stat(_ context.Context, key string) (ObjectInfo, error) {
	absPath, err := s.safeAbs(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	info, err := os.Stat(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return ObjectInfo{}, fmt.Errorf("%w: %s", ErrObjectNotFound, key)
		}
		return ObjectInfo{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if info.IsDir() {
		return ObjectInfo{}, fmt.Errorf("%w: %s is a directory", ErrObjectNotFound, key)
	}
	return ObjectInfo{Key: key, Size: info.Size(), ModTime: info.ModTime()}, nil
}

// List returns every object under prefix, sorted by key. A missing prefix is an
// empty list, not an error.
func (s *FSObjectStore) List(_ context.Context, prefix string) ([]ObjectInfo, error) {
	base := filepath.Join(s.dataDir, filepath.FromSlash(prefix))
	root := filepath.Join(s.dataDir)
	var out []ObjectInfo
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return nil // skip unreadable entries, like the original EML walk
		}
		if d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		key := filepath.ToSlash(rel)
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		out = append(out, ObjectInfo{Key: key, Size: info.Size(), ModTime: info.ModTime()})
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("%w: walk %s: %v", ErrUnavailable, prefix, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// safeAbs resolves key under dataDir and guards against path traversal. The
// lexical check is followed by a symlink resolution of the parent directory so
// a symlinked subdirectory cannot escape the store.
func (s *FSObjectStore) safeAbs(key string) (string, error) {
	abs := filepath.Join(s.dataDir, filepath.FromSlash(key))
	clean := filepath.Clean(abs)
	root := filepath.Clean(s.dataDir)
	if clean != root && !strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return "", fmt.Errorf("path traversal attempt: %q", key)
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		if parent != s.root && !strings.HasPrefix(parent, s.root+string(filepath.Separator)) {
			return "", fmt.Errorf("path escapes object store: %q", key)
		}
	}
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("path is a symlink: %q", key)
	}
	return clean, nil
}

// ensure the store satisfies the interface at compile time.
var _ ObjectStore = (*FSObjectStore)(nil)
