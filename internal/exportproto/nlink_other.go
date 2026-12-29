//go:build !unix

package exportproto

import "os"

func regularFileLinkCount(_ os.FileInfo) uint64 {
	return 1
}
