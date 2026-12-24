//go:build !unix

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
)

func withInstanceLock(_ string, fn func() error) error {
	return fn()
}

func tryExclusiveLockFile(lockPath string) (*os.File, bool, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, false, fmt.Errorf("create lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	return f, true, nil
}

func unlockAndCloseFile(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

func isFileExclusivelyLocked(_ string) bool {
	return false
}
