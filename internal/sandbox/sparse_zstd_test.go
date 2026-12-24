package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func fileSHA256(t *testing.T, path string) [32]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func TestSparseZstdPreservesSparsityAndDenseZeroBlocks(t *testing.T) {
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "rootfs.raw")
	archPath := filepath.Join(tmp, "rootfs.raw.ost.zst")
	dstPath := filepath.Join(tmp, "restored.raw")

	const logicalSize = 64 * 1024 * 1024 // 64 MiB logical disk
	f, err := os.OpenFile(srcPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(logicalSize); err != nil {
		t.Fatal(err)
	}

	// Write two 1 MiB non-zero extents at 16 MiB and 48 MiB, plus an 8 MiB DENSE zero
	// region at 17 MiB (simulating zeroed guest blocks not yet hole-punched), plus a
	// non-block-aligned tail marker near EOF.
	rng := rand.New(rand.NewSource(42))
	ext1 := make([]byte, 1024*1024)
	for i := range ext1 {
		ext1[i] = byte((i % 251) ^ int(rng.Int31n(16)))
	}
	ext2 := bytes.Repeat([]byte("overstand-ext4-inode-table-block"), 32768) // 1 MiB
	denseZeros := make([]byte, 8*1024*1024)                                 // 8 MiB explicit zeros
	tailMarker := []byte("TAIL_SUPERBLOCK_BACKUP")

	if _, err := f.WriteAt(ext1, 16*1024*1024); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(denseZeros, 17*1024*1024); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(ext2, 48*1024*1024); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(tailMarker, logicalSize-int64(len(tailMarker))); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	origSum := fileSHA256(t, srcPath)

	// 1. Archive: must skip both the 54 MiB filesystem holes AND the 8 MiB dense zeros!
	ctx := context.Background()
	archStats, err := ArchiveSparseZstd(ctx, srcPath, archPath, 3)
	if err != nil {
		t.Fatalf("ArchiveSparseZstd: %v", err)
	}
	if archStats.LogicalBytes != logicalSize {
		t.Fatalf("LogicalBytes = %d, want %d", archStats.LogicalBytes, logicalSize)
	}
	// Only 1 MiB + 1 MiB + 1 trailing 4 KiB block = 2,101,248 bytes should enter zstd!
	const expectedNonZeroData = 2*1024*1024 + sparseBlockSize
	if archStats.DataBytes != expectedNonZeroData {
		t.Fatalf("DataBytes = %d, want %d (dense zero blocks or holes were not skipped!)", archStats.DataBytes, expectedNonZeroData)
	}
	if archStats.ArchiveBytes <= 0 || archStats.ArchiveBytes >= expectedNonZeroData {
		t.Fatalf("unexpected ArchiveBytes = %d for %d non-zero bytes", archStats.ArchiveBytes, expectedNonZeroData)
	}

	// 2. Restore: must match original 64 MiB SHA-256 bit-for-bit AND preserve sparsity on disk!
	restStats, err := RestoreSparseZstd(ctx, archPath, dstPath)
	if err != nil {
		t.Fatalf("RestoreSparseZstd: %v", err)
	}
	if restStats.LogicalBytes != logicalSize {
		t.Fatalf("restored LogicalBytes = %d, want %d", restStats.LogicalBytes, logicalSize)
	}
	restSum := fileSHA256(t, dstPath)
	if restSum != origSum {
		t.Fatalf("SHA-256 mismatch after sparse restore: got %x, want %x", restSum, origSum)
	}

	if runtime.GOOS == "linux" {
		// Restored file has 64 MiB logical size, while allocated disk blocks must be ~2 MiB
		// (strictly smaller than 4 MiB, proving neither the 54 MiB holes nor the 8 MiB dense
		// zero region allocated physical blocks on decompression!).
		const maxExpectedAllocated = 4 * 1024 * 1024
		if restStats.AllocatedBytes > maxExpectedAllocated {
			t.Fatalf("restored file lost sparsity: allocated=%d bytes (> %d) for %d non-zero bytes",
				restStats.AllocatedBytes, maxExpectedAllocated, expectedNonZeroData)
		}
	}

	// 3. Truncated/corrupt archive must fail cleanly without leaving partial target or temp files.
	corruptArch := filepath.Join(tmp, "corrupt.ost.zst")
	rawArch, err := os.ReadFile(archPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptArch, rawArch[:len(rawArch)-12], 0o600); err != nil {
		t.Fatal(err)
	}
	badDst := filepath.Join(tmp, "bad-restored.raw")
	if _, err := RestoreSparseZstd(ctx, corruptArch, badDst); err == nil {
		t.Fatalf("expected error restoring truncated archive")
	}
	if _, err := os.Stat(badDst); !os.IsNotExist(err) {
		t.Fatalf("expected no corrupt destination file left behind, err=%v", err)
	}
	if _, err := os.Stat(badDst + ".restore.tmp"); !os.IsNotExist(err) {
		t.Fatalf("expected temp restore file cleaned up, err=%v", err)
	}
}
