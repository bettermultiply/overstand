//go:build !linux

package sandbox

import "os"

type dataSegment struct {
	offset int64
	length int64
}

func findDataSegments(_ *os.File, size int64) ([]dataSegment, error) {
	if size <= 0 {
		return nil, nil
	}
	return []dataSegment{{offset: 0, length: size}}, nil
}

func fileAllocatedBytes(info os.FileInfo) int64 {
	if info == nil {
		return 0
	}
	return info.Size()
}

func fileInodeKey(_ os.FileInfo) (dev uint64, ino uint64, ok bool) {
	return 0, 0, false
}
