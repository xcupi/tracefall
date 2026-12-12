//go:build !linux

// Package imageinspect provides read-only NTFS inspection and bounded exports.
package imageinspect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Output is a newly created private directory anchored via os.Root so file
// creation and removal cannot escape or follow symlinks across macOS and Windows.
type Output struct{ root *os.Root }

func NewOutput(path string) (*Output, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	vol := filepath.VolumeName(abs)
	rel := strings.TrimPrefix(abs[len(vol):], string(filepath.Separator))
	if rel == "" {
		return nil, fmt.Errorf("unsafe output path")
	}
	parts := strings.Split(rel, string(filepath.Separator))
	cur := vol + string(filepath.Separator)
	for i, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("unsafe output path")
		}
		cur = filepath.Join(cur, p)
		if i < len(parts)-1 {
			fi, lerr := os.Lstat(cur)
			if lerr != nil {
				return nil, lerr
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return nil, fmt.Errorf("unsafe output parent %q", cur)
			}
		} else {
			if merr := os.Mkdir(cur, 0700); merr != nil {
				return nil, merr
			}
		}
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	return &Output{root: root}, nil
}

func (o *Output) Close() error { return o.root.Close() }

func (o *Output) Create(name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return nil, fmt.Errorf("unsafe output name %q", name)
	}
	return o.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

// Remove deletes a single entry confined within the output directory root.
func (o *Output) Remove(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("unsafe output name %q", name)
	}
	return o.root.Remove(name)
}
