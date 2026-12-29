//go:build unix

package exportproto

import (
	"os"
	"syscall"
)

func regularFileLinkCount(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Nlink)
	}
	return 1
}
