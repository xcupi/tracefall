// Package credentials stores server-owned integration credentials separately
// from case evidence and the case database. Files are owner-readable, NOT
// encrypted: the OS account running Tracefall and administrators can read them.
package credentials

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var errStorage = errors.New("integration credential storage is unavailable or unsafe")

func prepareDir(path string, create bool) error {
	d := filepath.Dir(path)
	if create {
		if err := os.MkdirAll(d, 0700); err != nil {
			return errStorage
		}
	}
	st, err := os.Lstat(d)
	if os.IsNotExist(err) && !create {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errStorage
	}
	if err = os.Chmod(d, 0700); err != nil {
		return errStorage
	}
	return nil
}

func checkFile(path string, maxBytes int64) error {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return errStorage
	}
	return nil
}

// Read returns a saved credential (up to 256 bytes), or an empty string if none is saved.
func Read(path string) (string, error) {
	return ReadBounded(path, 256)
}

// ReadBounded returns a saved credential/config up to maxBytes, or an empty
// string if none is saved. Refuses symlinks and enforces mode 0600.
func ReadBounded(path string, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		return "", errStorage
	}
	if err := prepareDir(path, false); err != nil {
		return "", err
	}
	if err := checkFile(path, maxBytes); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", errStorage
	}
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return "", errStorage
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return "", errStorage
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return "", errStorage
	}
	return key, nil
}

// Write atomically replaces the saved credential (up to 256 bytes) with mode
// 0600. The caller validates the provider's key format; errors never contain a
// key or its path.
func Write(path, key string) error {
	return WriteBounded(path, key, 256)
}

// WriteBounded atomically replaces the saved credential/config up to maxBytes
// with mode 0600. Refuses symlinks; errors never contain the secret or path.
func WriteBounded(path, key string, maxBytes int) error {
	if key == "" || maxBytes <= 0 || len(key) > maxBytes {
		return errStorage
	}
	if err := prepareDir(path, true); err != nil {
		return err
	}
	if err := checkFile(path, int64(maxBytes)); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".credential-*")
	if err != nil {
		return errStorage
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return errStorage
	}
	if _, err = f.WriteString(key); err != nil {
		return errStorage
	}
	if err = f.Sync(); err != nil {
		return errStorage
	}
	if err = f.Close(); err != nil {
		return errStorage
	}
	if err = os.Rename(tmp, path); err != nil {
		return errStorage
	}
	return syncDir(filepath.Dir(path))
}

// Remove deletes the saved credential; it does not erase filesystem snapshots,
// backups, swap or process memory. Removing an absent key is idempotent.
func Remove(path string) error {
	return RemoveBounded(path, 256)
}

// RemoveBounded deletes a saved credential/config file up to maxBytes.
func RemoveBounded(path string, maxBytes int64) error {
	if maxBytes <= 0 {
		return errStorage
	}
	if err := prepareDir(path, false); err != nil {
		return err
	}
	if err := checkFile(path, maxBytes); err != nil {
		return err
	}
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errStorage
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return errStorage
	}
	defer f.Close()
	if err = f.Sync(); err != nil {
		return errStorage
	}
	return nil
}
