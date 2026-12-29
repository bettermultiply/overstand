package exportproto

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PullOptions configures host-side receiving, sanitization, and quota enforcement.
type PullOptions struct {
	GuestPath       string
	StageDir        string // empty hidden temporary staging directory (.overstand-export-*.tmp)
	MaxSizeBytes    int64  // maximum bytes for this single export (> 0)
	MaxFiles        int64  // maximum file/dir entries for this single export (> 0)
	MaxTotalBytes   int64  // maximum cumulative bytes in allowlist root (> 0)
	CurrentRootSize int64  // bytes already stored in allowlist root before this export (>= 0)
}

// PullFromConn sends an ExportRequest over conn, receives the framed tar stream from guest
// standd, and independently sanitizes and unpacks every entry into opts.StageDir while
// strictly enforcing all security and quota boundaries (Fail-Closed).
func PullFromConn(conn io.ReadWriteCloser, opts PullOptions) (*ExtractStats, error) {
	defer conn.Close()

	cleanGuestPath, err := ValidateGuestSourcePath(opts.GuestPath)
	if err != nil {
		return nil, err
	}
	if opts.MaxSizeBytes <= 0 {
		return nil, fmt.Errorf("invalid max_size_bytes %d (must be > 0)", opts.MaxSizeBytes)
	}
	if opts.MaxFiles <= 0 {
		return nil, fmt.Errorf("invalid max_files %d (must be > 0)", opts.MaxFiles)
	}
	if opts.MaxTotalBytes <= 0 {
		return nil, fmt.Errorf("invalid max_total_bytes %d (must be > 0)", opts.MaxTotalBytes)
	}
	if opts.MaxSizeBytes > opts.MaxTotalBytes {
		return nil, fmt.Errorf("max_size_bytes (%d) exceeds max_total_bytes (%d)", opts.MaxSizeBytes, opts.MaxTotalBytes)
	}
	if opts.CurrentRootSize < 0 {
		return nil, fmt.Errorf("invalid current root size %d", opts.CurrentRootSize)
	}
	if opts.CurrentRootSize >= opts.MaxTotalBytes {
		return nil, fmt.Errorf("%w: export root already uses %d bytes (limit: %d bytes)", ErrQuotaExceeded, opts.CurrentRootSize, opts.MaxTotalBytes)
	}

	stageReal, err := filepath.EvalSymlinks(opts.StageDir)
	if err != nil {
		return nil, fmt.Errorf("resolve stage directory %q: %w", opts.StageDir, err)
	}
	stageReal = filepath.Clean(stageReal)
	stInfo, err := os.Stat(stageReal)
	if err != nil || !stInfo.IsDir() {
		return nil, fmt.Errorf("stage path %q is not a directory", stageReal)
	}

	req := ExportRequest{
		GuestPath:    cleanGuestPath,
		MaxSizeBytes: opts.MaxSizeBytes,
		MaxFiles:     opts.MaxFiles,
	}
	if err := WriteControlFrame(conn, req); err != nil {
		return nil, fmt.Errorf("send export request: %w", err)
	}

	var hdr ExportHeader
	if err := ReadControlFrame(conn, &hdr); err != nil {
		return nil, fmt.Errorf("read export header from guest: %w", err)
	}
	if hdr.Status != "ok" {
		msg := strings.TrimSpace(hdr.Error)
		if msg == "" {
			msg = fmt.Sprintf("unexpected status %q", hdr.Status)
		}
		return nil, fmt.Errorf("guest rejected export of %q: %s", cleanGuestPath, msg)
	}
	if hdr.SourceKind != SourceKindFile && hdr.SourceKind != SourceKindDir {
		return nil, fmt.Errorf("guest returned invalid source_kind %q", hdr.SourceKind)
	}
	sourceName, err := CleanSourceName(hdr.SourceName)
	if err != nil {
		return nil, fmt.Errorf("guest returned invalid source_name %q: %w", hdr.SourceName, err)
	}

	fr := &frameStreamReader{r: conn}
	stats, err := extractTarStream(fr, stageReal, hdr.SourceKind, sourceName, opts)
	if err != nil {
		return nil, err
	}
	if err := fr.drainToEOF(); err != nil {
		return nil, err
	}
	return stats, nil
}

func extractTarStream(r io.Reader, stageReal, sourceKind, sourceName string, opts PullOptions) (*ExtractStats, error) {
	tr := tar.NewReader(r)
	stats := &ExtractStats{
		SourceKind: sourceKind,
		SourceName: sourceName,
	}
	seenPaths := make(map[string]bool)
	copyBuf := make([]byte, 32*1024)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read export archive: %w", err)
		}

		// Host-side independent entry type enforcement: ONLY TypeReg and TypeDir are allowed.
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			return nil, fmt.Errorf("archive entry %q rejected: %s", hdr.Name, DescribeUnsupportedTarType(hdr.Typeflag))
		}

		relPath, err := ValidateArchiveEntryPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if seenPaths[relPath] {
			return nil, fmt.Errorf("archive entry %q rejected: duplicate path in archive", relPath)
		}
		seenPaths[relPath] = true

		if stats.Entries+1 > opts.MaxFiles {
			return nil, fmt.Errorf("%w: export exceeded max-files limit (%d entries)", ErrQuotaExceeded, opts.MaxFiles)
		}
		stats.Entries++

		if sourceKind == SourceKindFile {
			if hdr.Typeflag != tar.TypeReg {
				return nil, fmt.Errorf("single-file export rejected non-regular entry %q", hdr.Name)
			}
			if stats.Entries > 1 {
				return nil, fmt.Errorf("single-file export received multiple entries (unexpected %q)", hdr.Name)
			}
			if strings.Contains(relPath, "/") {
				return nil, fmt.Errorf("single-file export entry %q must not contain directory separators", hdr.Name)
			}
			stats.SingleFileName = relPath
		}

		dstPath := filepath.Join(stageReal, filepath.FromSlash(relPath))
		if !isStrictChildPath(dstPath, stageReal) {
			return nil, fmt.Errorf("archive entry %q resolves outside staging directory", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			dirMode := SanitizeDirMode(hdr.Mode)
			if err := ensureStageDirs(stageReal, dstPath); err != nil {
				return nil, err
			}
			if err := os.Chmod(dstPath, dirMode); err != nil {
				return nil, fmt.Errorf("chmod directory %q: %w", relPath, err)
			}
			stats.Directories++

		case tar.TypeReg:
			if hdr.Size < 0 {
				return nil, fmt.Errorf("archive entry %q has negative size %d", relPath, hdr.Size)
			}
			if stats.Bytes+hdr.Size > opts.MaxSizeBytes {
				return nil, fmt.Errorf("%w: export exceeded max-size limit (%d bytes)", ErrQuotaExceeded, opts.MaxSizeBytes)
			}
			if opts.CurrentRootSize+stats.Bytes+hdr.Size > opts.MaxTotalBytes {
				return nil, fmt.Errorf("%w: export would exceed allowlist max-total-size limit (%d bytes; current root usage: %d bytes)",
					ErrQuotaExceeded, opts.MaxTotalBytes, opts.CurrentRootSize)
			}

			parentDir := filepath.Dir(dstPath)
			if parentDir != stageReal {
				if err := ensureStageDirs(stageReal, parentDir); err != nil {
					return nil, err
				}
			}

			fileMode := SanitizeFileMode(hdr.Mode)
			f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, fileMode)
			if err != nil {
				return nil, fmt.Errorf("create staged file %q: %w", relPath, err)
			}

			// Enforce real-time streaming byte limits independent of header claims.
			remainingSingle := opts.MaxSizeBytes - stats.Bytes
			remainingTotal := opts.MaxTotalBytes - opts.CurrentRootSize - stats.Bytes
			allowed := remainingSingle
			if remainingTotal < allowed {
				allowed = remainingTotal
			}
			if allowed < 0 {
				allowed = 0
			}

			written, copyErr := copyBounded(f, tr, allowed, copyBuf)
			chmodErr := f.Chmod(fileMode)
			closeErr := f.Close()
			if copyErr != nil {
				return nil, copyErr
			}
			if chmodErr != nil {
				return nil, fmt.Errorf("chmod staged file %q: %w", relPath, chmodErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close staged file %q: %w", relPath, closeErr)
			}
			if written != hdr.Size {
				return nil, fmt.Errorf("archive entry %q size mismatch (header=%d, written=%d)", relPath, hdr.Size, written)
			}
			stats.Files++
			stats.Bytes += written
		}
	}

	if sourceKind == SourceKindFile && stats.Files != 1 {
		return nil, fmt.Errorf("single-file export archive contained %d files (expected 1)", stats.Files)
	}

	return stats, nil
}

func copyBounded(dst io.Writer, src io.Reader, maxBytes int64, buf []byte) (int64, error) {
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if total+int64(n) > maxBytes {
				return total, fmt.Errorf("%w: streamed file bytes exceeded export quota", ErrQuotaExceeded)
			}
			wn, writeErr := dst.Write(buf[:n])
			total += int64(wn)
			if writeErr != nil {
				return total, writeErr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}

func isStrictChildPath(target, root string) bool {
	t := filepath.Clean(target)
	r := filepath.Clean(root)
	if t == r {
		return false
	}
	rel, err := filepath.Rel(r, t)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ensureStageDirs creates intermediate directories within stageReal and verifies no
// existing component along the path is a symlink or non-directory.
func ensureStageDirs(stageReal, targetDir string) error {
	if !isStrictChildPath(targetDir, stageReal) {
		return fmt.Errorf("directory %q escapes staging root", targetDir)
	}
	rel, err := filepath.Rel(stageReal, targetDir)
	if err != nil {
		return err
	}
	cur := stageReal
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid directory segment %q", seg)
		}
		cur = filepath.Join(cur, seg)
		info, statErr := os.Lstat(cur)
		if statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("unexpected symlink %q inside staging directory", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("path collision in archive: %q already exists as a non-directory", seg)
			}
			continue
		}
		if !os.IsNotExist(statErr) {
			return statErr
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			return fmt.Errorf("mkdir staged dir %q: %w", seg, err)
		}
		_ = os.Chmod(cur, 0o755)
	}
	return nil
}

type frameStreamReader struct {
	r      io.Reader
	buf    []byte
	sawEOF bool
	err    error
}

func (f *frameStreamReader) Read(p []byte) (int, error) {
	if len(f.buf) > 0 {
		n := copy(p, f.buf)
		f.buf = f.buf[n:]
		return n, nil
	}
	if f.err != nil {
		return 0, f.err
	}
	if f.sawEOF {
		return 0, io.EOF
	}
	for {
		ft, payload, err := ReadStreamFrame(f.r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				f.err = io.ErrUnexpectedEOF
				return 0, f.err
			}
			f.err = err
			return 0, err
		}
		switch ft {
		case FrameData:
			if len(payload) == 0 {
				continue
			}
			n := copy(p, payload)
			if n < len(payload) {
				f.buf = payload[n:]
			}
			return n, nil
		case FrameEOF:
			f.sawEOF = true
			return 0, io.EOF
		case FrameError:
			msg := strings.TrimSpace(string(payload))
			if msg == "" {
				msg = "guest aborted export stream"
			}
			f.err = formatGuestStreamError(msg)
			return 0, f.err
		default:
			f.err = fmt.Errorf("unexpected export stream frame type %d", ft)
			return 0, f.err
		}
	}
}

func (f *frameStreamReader) drainToEOF() error {
	if f.err != nil {
		return f.err
	}
	if f.sawEOF {
		return nil
	}
	// tar.Reader stops at the two 512-byte zero blocks, so drain any remaining trailing
	// padding frames (bounded) until FrameEOF or FrameError arrives.
	const maxTrailingBytes = 1 << 20 // 1 MiB
	var drained int
	for !f.sawEOF {
		ft, payload, err := ReadStreamFrame(f.r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		switch ft {
		case FrameData:
			drained += len(payload)
			if drained > maxTrailingBytes {
				return errors.New("unexpected trailing data after export archive end")
			}
		case FrameEOF:
			f.sawEOF = true
			return nil
		case FrameError:
			msg := strings.TrimSpace(string(payload))
			if msg == "" {
				msg = "guest aborted export stream"
			}
			return formatGuestStreamError(msg)
		default:
			return fmt.Errorf("unexpected export stream frame type %d", ft)
		}
	}
	return nil
}

func formatGuestStreamError(msg string) error {
	if strings.Contains(msg, ErrQuotaExceeded.Error()) {
		return fmt.Errorf("%w (guest): %s", ErrQuotaExceeded, msg)
	}
	return fmt.Errorf("guest export error: %s", msg)
}
