package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
)

const (
	sparseMagicHeader = "OSTSPARSE1\x00"
	sparseBlockSize   = 4096
	sparseChunkSize   = 1024 * 1024 // 1 MiB streaming buffer (multiple of sparseBlockSize)

	sparseTagEOF  byte = 0
	sparseTagData byte = 1
)

// SparseArchiveStats summarizes logical, allocated, non-zero payload, and compressed sizes.
type SparseArchiveStats struct {
	LogicalBytes   int64 `json:"logical_bytes"`
	AllocatedBytes int64 `json:"allocated_bytes"`
	DataBytes      int64 `json:"data_bytes"`
	ArchiveBytes   int64 `json:"archive_bytes"`
}

func zstdEncoderLevel(level int) zstd.EncoderLevel {
	switch {
	case level == 1:
		return zstd.SpeedFastest
	case level >= 2 && level <= 4 || level <= 0:
		return zstd.SpeedDefault
	case level >= 5 && level <= 8:
		return zstd.SpeedBetterCompression
	default:
		return zstd.SpeedBestCompression
	}
}

// isAllZero reports whether b contains only zero bytes.
func isAllZero(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

// ArchiveSparseZstd compresses srcPath into dstArchivePath using zstd while preserving
// sparsity on compression:
//  1. Unallocated filesystem holes are skipped in O(1) via SEEK_DATA / SEEK_HOLE on Linux.
//  2. Allocated-but-zero 4 KiB blocks inside data extents are also detected and omitted
//     so zeroed guest blocks never bloat the zstd stream or allocate blocks on restore.
//  3. Writes to a temporary file + fsync + atomic rename so an interrupted archive never
//     leaves a corrupt destination file.
func ArchiveSparseZstd(ctx context.Context, srcPath, dstArchivePath string, level int) (*SparseArchiveStats, error) {
	inFile, err := os.Open(srcPath)
	if err != nil {
		return nil, fmt.Errorf("open source disk %s: %w", srcPath, err)
	}
	defer inFile.Close()

	inInfo, err := inFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat source disk %s: %w", srcPath, err)
	}
	logicalSize := inInfo.Size()
	if logicalSize < 0 {
		return nil, fmt.Errorf("invalid source disk size %d", logicalSize)
	}
	allocatedBefore := fileAllocatedBytes(inInfo)

	segs, err := findDataSegments(inFile, logicalSize)
	if err != nil {
		return nil, fmt.Errorf("scan sparse extents of %s: %w", srcPath, err)
	}

	tmpArchive := dstArchivePath + ".tmp"
	_ = os.Remove(tmpArchive)
	outFile, err := os.OpenFile(tmpArchive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp archive %s: %w", tmpArchive, err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = outFile.Close()
			_ = os.Remove(tmpArchive)
		}
	}()

	zw, err := zstd.NewWriter(outFile, zstd.WithEncoderLevel(zstdEncoderLevel(level)))
	if err != nil {
		return nil, fmt.Errorf("init zstd encoder: %w", err)
	}

	// Header: 11-byte magic + uint64 logical file size.
	var hdr [len(sparseMagicHeader) + 8]byte
	copy(hdr[:len(sparseMagicHeader)], sparseMagicHeader)
	binary.LittleEndian.PutUint64(hdr[len(sparseMagicHeader):], uint64(logicalSize))
	if _, err := zw.Write(hdr[:]); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("write archive header: %w", err)
	}

	buf := make([]byte, sparseChunkSize)
	var recHdr [1 + 16]byte
	var totalDataBytes uint64

	writeExtent := func(offset uint64, payload []byte) error {
		if len(payload) == 0 {
			return nil
		}
		recHdr[0] = sparseTagData
		binary.LittleEndian.PutUint64(recHdr[1:9], offset)
		binary.LittleEndian.PutUint64(recHdr[9:17], uint64(len(payload)))
		if _, err := zw.Write(recHdr[:]); err != nil {
			return err
		}
		if _, err := zw.Write(payload); err != nil {
			return err
		}
		totalDataBytes += uint64(len(payload))
		return nil
	}

	for _, seg := range segs {
		curOff := seg.offset
		rem := seg.length
		for rem > 0 {
			if err := ctx.Err(); err != nil {
				_ = zw.Close()
				return nil, err
			}
			toRead := int64(len(buf))
			if rem < toRead {
				toRead = rem
			}
			n, readErr := inFile.ReadAt(buf[:toRead], curOff)
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				_ = zw.Close()
				return nil, fmt.Errorf("read %s at offset %d: %w", srcPath, curOff, readErr)
			}
			if n == 0 {
				break
			}

			chunk := buf[:n]
			runStart := -1
			for pos := 0; pos < len(chunk); pos += sparseBlockSize {
				end := pos + sparseBlockSize
				if end > len(chunk) {
					end = len(chunk)
				}
				if isAllZero(chunk[pos:end]) {
					if runStart >= 0 {
						if err := writeExtent(uint64(curOff)+uint64(runStart), chunk[runStart:pos]); err != nil {
							_ = zw.Close()
							return nil, fmt.Errorf("write compressed extent: %w", err)
						}
						runStart = -1
					}
				} else if runStart < 0 {
					runStart = pos
				}
			}
			if runStart >= 0 {
				if err := writeExtent(uint64(curOff)+uint64(runStart), chunk[runStart:]); err != nil {
					_ = zw.Close()
					return nil, fmt.Errorf("write compressed extent: %w", err)
				}
			}

			curOff += int64(n)
			rem -= int64(n)
		}
	}

	// EOF trailer verifies archive completeness on restore.
	recHdr[0] = sparseTagEOF
	binary.LittleEndian.PutUint64(recHdr[1:9], totalDataBytes)
	binary.LittleEndian.PutUint64(recHdr[9:17], uint64(logicalSize))
	if _, err := zw.Write(recHdr[:]); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("write archive trailer: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalize zstd stream: %w", err)
	}
	if err := outFile.Sync(); err != nil {
		return nil, fmt.Errorf("fsync archive %s: %w", tmpArchive, err)
	}
	if err := outFile.Close(); err != nil {
		return nil, fmt.Errorf("close archive %s: %w", tmpArchive, err)
	}
	if err := os.Rename(tmpArchive, dstArchivePath); err != nil {
		return nil, fmt.Errorf("commit archive %s: %w", dstArchivePath, err)
	}
	committed = true

	archInfo, err := os.Stat(dstArchivePath)
	if err != nil {
		return nil, fmt.Errorf("stat committed archive %s: %w", dstArchivePath, err)
	}
	return &SparseArchiveStats{
		LogicalBytes:   logicalSize,
		AllocatedBytes: allocatedBefore,
		DataBytes:      int64(totalDataBytes),
		ArchiveBytes:   archInfo.Size(),
	}, nil
}

// RestoreSparseZstd decompresses srcArchivePath into dstPath while preserving sparsity
// on decompression:
//  1. Creates a fresh 0-block sparse file via Truncate(logicalSize).
//  2. Writes only non-zero data extents at their original offsets via WriteAt, leaving
//     all holes unallocated on the host filesystem.
//  3. Verifies the EOF integrity trailer before fsync + atomic rename to dstPath.
func RestoreSparseZstd(ctx context.Context, srcArchivePath, dstPath string) (*SparseArchiveStats, error) {
	inFile, err := os.Open(srcArchivePath)
	if err != nil {
		return nil, fmt.Errorf("open archive %s: %w", srcArchivePath, err)
	}
	defer inFile.Close()

	archInfo, err := inFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat archive %s: %w", srcArchivePath, err)
	}

	zr, err := zstd.NewReader(inFile)
	if err != nil {
		return nil, fmt.Errorf("init zstd decoder: %w", err)
	}
	defer zr.Close()

	var hdr [len(sparseMagicHeader) + 8]byte
	if _, err := io.ReadFull(zr, hdr[:]); err != nil {
		return nil, fmt.Errorf("read archive header: %w", err)
	}
	if string(hdr[:len(sparseMagicHeader)]) != sparseMagicHeader {
		return nil, fmt.Errorf("invalid sparse archive magic in %s", srcArchivePath)
	}
	logicalSize := binary.LittleEndian.Uint64(hdr[len(sparseMagicHeader):])
	if logicalSize > uint64(1<<50) {
		return nil, fmt.Errorf("unreasonable logical disk size %d in %s", logicalSize, srcArchivePath)
	}

	tmpDst := dstPath + ".restore.tmp"
	_ = os.Remove(tmpDst)
	outFile, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp restore file %s: %w", tmpDst, err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = outFile.Close()
			_ = os.Remove(tmpDst)
		}
	}()

	if err := outFile.Truncate(int64(logicalSize)); err != nil {
		return nil, fmt.Errorf("allocate sparse logical size %d: %w", logicalSize, err)
	}

	buf := make([]byte, sparseChunkSize)
	var recHdr [1 + 16]byte
	var writtenDataBytes uint64
	var prevEnd uint64

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(zr, recHdr[:]); err != nil {
			return nil, fmt.Errorf("corrupt or truncated sparse archive %s: %w", srcArchivePath, err)
		}
		tag := recHdr[0]
		a := binary.LittleEndian.Uint64(recHdr[1:9])
		b := binary.LittleEndian.Uint64(recHdr[9:17])

		if tag == sparseTagEOF {
			if a != writtenDataBytes || b != logicalSize {
				return nil, fmt.Errorf("archive trailer mismatch in %s (got data=%d/size=%d, expected data=%d/size=%d)",
					srcArchivePath, writtenDataBytes, logicalSize, a, b)
			}
			break
		}
		if tag != sparseTagData {
			return nil, fmt.Errorf("unknown record tag %d in %s", tag, srcArchivePath)
		}

		offset, length := a, b
		if length == 0 || offset < prevEnd || offset+length < offset || offset+length > logicalSize {
			return nil, fmt.Errorf("invalid extent [%d, +%d) for logical size %d in %s",
				offset, length, logicalSize, srcArchivePath)
		}

		curOff := offset
		rem := length
		for rem > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			toRead := uint64(len(buf))
			if rem < toRead {
				toRead = rem
			}
			if _, err := io.ReadFull(zr, buf[:toRead]); err != nil {
				return nil, fmt.Errorf("read extent payload at offset %d: %w", curOff, err)
			}
			if _, err := outFile.WriteAt(buf[:toRead], int64(curOff)); err != nil {
				return nil, fmt.Errorf("write restored disk at offset %d: %w", curOff, err)
			}
			curOff += toRead
			rem -= toRead
			writtenDataBytes += toRead
		}
		prevEnd = offset + length
	}

	if err := outFile.Sync(); err != nil {
		return nil, fmt.Errorf("fsync restored disk %s: %w", tmpDst, err)
	}
	if err := outFile.Close(); err != nil {
		return nil, fmt.Errorf("close restored disk %s: %w", tmpDst, err)
	}
	_ = os.Chmod(tmpDst, 0o600)
	if err := os.Rename(tmpDst, dstPath); err != nil {
		return nil, fmt.Errorf("commit restored disk %s: %w", dstPath, err)
	}
	committed = true

	restoredInfo, err := os.Stat(dstPath)
	if err != nil {
		return nil, fmt.Errorf("stat restored disk %s: %w", dstPath, err)
	}
	return &SparseArchiveStats{
		LogicalBytes:   restoredInfo.Size(),
		AllocatedBytes: fileAllocatedBytes(restoredInfo),
		DataBytes:      int64(writtenDataBytes),
		ArchiveBytes:   archInfo.Size(),
	}, nil
}
