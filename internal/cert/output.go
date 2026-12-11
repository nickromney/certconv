package cert

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// OutputExistsError indicates the requested output path already exists.
// We never overwrite outputs.
type OutputExistsError struct {
	Path    string
	Suggest string
}

func (e *OutputExistsError) Error() string {
	if strings.TrimSpace(e.Suggest) != "" && e.Suggest != e.Path {
		return fmt.Sprintf("output already exists: %s (try: %s)", e.Path, e.Suggest)
	}
	return fmt.Sprintf("output already exists: %s", e.Path)
}

// NextAvailablePath returns dest if it doesn't exist; otherwise returns an
// incremented sibling path like "file-1.ext", "file-2.ext", etc.
func NextAvailablePath(dest string) string {
	if !pathExists(dest) {
		return dest
	}
	for i := 1; i < 10_000; i++ {
		c := incrementedPath(dest, i)
		if !pathExists(c) {
			return c
		}
	}
	// Fallback (should never happen).
	return incrementedPath(dest, 10_000)
}

func ensureNotExists(dest string) error {
	if !pathExists(dest) {
		return nil
	}
	return &OutputExistsError{Path: dest, Suggest: NextAvailablePath(dest)}
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func incrementedPath(dest string, n int) string {
	dir := filepath.Dir(dest)
	base := filepath.Base(dest)
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	return filepath.Join(dir, name+"-"+strconv.Itoa(n)+ext)
}

// writeFileExclusive creates dest with O_EXCL and writes data.
func writeFileExclusive(dest string, data []byte, perm os.FileMode) error {
	if err := ensureNotExists(dest); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if os.IsExist(err) {
			return &OutputExistsError{Path: dest, Suggest: NextAvailablePath(dest)}
		}
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.Write(data)
	return err
}

// ErrEmptyOutput means a conversion claimed success but produced nothing.
var ErrEmptyOutput = errors.New("conversion produced no output")

// requireOutput refuses a staged file that is missing or empty, so that an
// openssl which exits 0 without writing is never published as a result.
func requireOutput(tmp string) error {
	info, err := os.Stat(tmp)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEmptyOutput, err)
	}
	if info.Size() == 0 {
		return ErrEmptyOutput
	}
	return nil
}

// commitTempFile links tmp into dest (atomic no-overwrite) and removes tmp.
// tmp must be on the same filesystem as dest.
func commitTempFile(tmp, dest string, perm os.FileMode) error {
	if err := requireOutput(tmp); err != nil {
		return err
	}
	if err := ensureNotExists(dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	// os.Link fails if dest exists, which is exactly what we want.
	if err := os.Link(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		if os.IsExist(err) {
			return &OutputExistsError{Path: dest, Suggest: NextAvailablePath(dest)}
		}
		return err
	}

	_ = os.Chmod(dest, perm)
	_ = os.Remove(tmp)
	return nil
}

// newTempPath creates an empty temp file path in the destination directory.
func newTempPath(dest string) (string, error) {
	dir := filepath.Dir(dest)
	f, err := os.CreateTemp(dir, ".certconv-*")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// stagedOutput retains its temporary hard link until the whole set is published.
// This lets rollback identify the files created by this operation.
type stagedOutput struct {
	tmp, dest string
	perm      os.FileMode
}

func commitStagedOutputs(outputs []stagedOutput) (err error) {
	// Nothing is published unless every output has content.
	for _, output := range outputs {
		if err := requireOutput(output.tmp); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(output.dest), err)
		}
	}
	published := make([]stagedOutput, 0, len(outputs))
	defer func() {
		if err == nil {
			return
		}
		for _, output := range published {
			staged, statErr := os.Stat(output.tmp)
			if statErr != nil {
				err = errors.Join(err, fmt.Errorf("rollback %s: %w", output.dest, statErr))
				continue
			}
			current, statErr := os.Lstat(output.dest)
			if os.IsNotExist(statErr) {
				continue
			}
			if statErr != nil {
				err = errors.Join(err, fmt.Errorf("rollback %s: %w", output.dest, statErr))
				continue
			}
			// A replaced file (including a symlink) belongs to someone else.
			if os.SameFile(staged, current) {
				if removeErr := os.Remove(output.dest); removeErr != nil {
					err = errors.Join(err, fmt.Errorf("rollback %s: %w", output.dest, removeErr))
				}
			}
		}
	}()
	// Set permissions before any final path becomes visible, especially keys.
	for _, output := range outputs {
		if err := os.Chmod(output.tmp, output.perm); err != nil {
			return err
		}
	}
	for _, output := range outputs {
		if err := os.Link(output.tmp, output.dest); err != nil {
			if os.IsExist(err) {
				return &OutputExistsError{Path: output.dest, Suggest: NextAvailablePath(output.dest)}
			}
			return err
		}
		published = append(published, output)
	}
	return nil
}
