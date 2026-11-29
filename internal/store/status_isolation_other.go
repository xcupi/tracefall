//go:build !linux

package store

import "errors"

func statusLocalFilesystem(path string) error {
	return errors.New("status read isolation currently requires Linux and a verified local filesystem")
}
