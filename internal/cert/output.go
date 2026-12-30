package cert

import (
	"errors"
	"fmt"
	"io"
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
	return createExclusive(dest, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// createExclusive creates dest with O_EXCL and has write fill it. If that
// fails, on a full disk for one, dest is removed again: part of a key or a
// certificate must not be taken for the whole.
func createExclusive(dest string, perm os.FileMode, write func(io.Writer) error) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if os.IsExist(err) {
			return &OutputExistsError{Path: dest, Suggest: NextAvailablePath(dest)}
		}
		return err
	}
	created, statErr := f.Stat()
	err = write(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil && statErr == nil {
		err = errors.Join(err, removeOwn(dest, created))
	}
	return err
}

// removeOwn removes path if it is still the file created here. One that has
// taken its place, even a symlink, belongs to someone else.
func removeOwn(path string, created os.FileInfo) error {
	current, err := os.Lstat(path)
	if err == nil && os.SameFile(created, current) {
		err = os.Remove(path)
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove incomplete %s: %w", path, err)
	}
	return nil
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

	_, err := publish(tmp, dest, perm)
	_ = os.Remove(tmp)
	return err
}

// linkFile is overridable in tests.
var linkFile = os.Link

// publish makes the finished file tmp appear as dest, which must not exist, and
// describes the file it made there.
func publish(tmp, dest string, perm os.FileMode) (os.FileInfo, error) {
	// Set permissions before the final path becomes visible, especially a key's.
	_ = os.Chmod(tmp, perm)

	// os.Link fails if dest exists, which is exactly what we want.
	err := linkFile(tmp, dest)
	if err == nil {
		return os.Stat(tmp)
	}
	if os.IsExist(err) {
		return nil, &OutputExistsError{Path: dest, Suggest: NextAvailablePath(dest)}
	}

	// exFAT and FAT, usual on USB sticks, have no hard links.
	data, err := os.ReadFile(tmp)
	if err != nil {
		return nil, err
	}
	if err := writeFileExclusive(dest, data, perm); err != nil {
		return nil, err
	}
	return os.Lstat(dest)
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

// stagedOutput is one of a set of files that are published together or not at
// all.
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
	type publishedFile struct {
		path string
		info os.FileInfo
	}
	published := make([]publishedFile, 0, len(outputs))
	defer func() {
		if err == nil {
			return
		}
		for _, file := range published {
			if removeErr := removeOwn(file.path, file.info); removeErr != nil {
				err = errors.Join(err, fmt.Errorf("rollback: %w", removeErr))
			}
		}
	}()
	for _, output := range outputs {
		info, err := publish(output.tmp, output.dest, output.perm)
		if err != nil {
			return err
		}
		published = append(published, publishedFile{output.dest, info})
	}
	return nil
}
