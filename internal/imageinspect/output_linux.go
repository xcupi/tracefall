//go:build linux

// Package imageinspect provides read-only NTFS inspection and bounded exports.
package imageinspect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Output is a newly created private directory, held by descriptor. Linux
// openat with O_NOFOLLOW rejects symlink parents, even during rename races.
type Output struct{ fd int }

func NewOutput(path string) (*Output, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for i, p := range parts {
		if p == "" || p == "." || p == ".." {
			syscall.Close(fd)
			return nil, fmt.Errorf("unsafe output path")
		}
		if i == len(parts)-1 {
			if err = syscall.Mkdirat(fd, p, 0700); err != nil {
				syscall.Close(fd)
				return nil, err
			}
		}
		next, e := syscall.Openat(fd, p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	return &Output{fd: fd}, nil
}

func (o *Output) Close() error { return syscall.Close(o.fd) }

func (o *Output) Create(name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return nil, fmt.Errorf("unsafe output name %q", name)
	}
	fd, err := syscall.Openat(o.fd, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// Remove unlinks a single entry inside the output directory without following symlinks.
func (o *Output) Remove(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("unsafe output name %q", name)
	}
	return syscall.Unlinkat(o.fd, name)
}
