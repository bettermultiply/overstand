//go:build linux

package sandbox

import (
	"errors"
	"os"
	"syscall"
)

const (
	linuxSeekData = 3
	linuxSeekHole = 4
)

type dataSegment struct {
	offset int64
	length int64
}

// findDataSegments uses Linux SEEK_DATA / SEEK_HOLE to skip unallocated filesystem
// holes in O(1) without reading zero bytes from disk. If the underlying filesystem
// does not support SEEK_DATA, it falls back to scanning [0, size).
func findDataSegments(f *os.File, size int64) ([]dataSegment, error) {
	if size <= 0 {
		return nil, nil
	}
	fd := int(f.Fd())
	var segs []dataSegment
	var off int64
	for off < size {
		dataStart, err := syscall.Seek(fd, off, linuxSeekData)
		if err != nil {
			if errors.Is(err, syscall.ENXIO) {
				// No more allocated data ranges before EOF.
				break
			}
			if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) {
				return []dataSegment{{offset: 0, length: size}}, nil
			}
			return nil, err
		}
		if dataStart >= size {
			break
		}
		holeStart, err := syscall.Seek(fd, dataStart, linuxSeekHole)
		if err != nil {
			if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) {
				holeStart = size
			} else {
				return nil, err
			}
		}
		if holeStart > size {
			holeStart = size
		}
		if holeStart > dataStart {
			segs = append(segs, dataSegment{
				offset: dataStart,
				length: holeStart - dataStart,
			})
		}
		off = holeStart
	}
	return segs, nil
}

func fileAllocatedBytes(info os.FileInfo) int64 {
	if info == nil {
		return 0
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Blocks * 512
	}
	return info.Size()
}

func fileInodeKey(info os.FileInfo) (dev uint64, ino uint64, ok bool) {
	if info == nil {
		return 0, 0, false
	}
	if st, valid := info.Sys().(*syscall.Stat_t); valid && st != nil {
		return uint64(st.Dev), uint64(st.Ino), true
	}
	return 0, 0, false
}
