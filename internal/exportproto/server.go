package exportproto

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Server runs inside guest standd on AF_VSOCK (default port 2227) and serves
// strictly read-only, sanitized pull exports of guest files or directories.
type Server struct{}

// HandleConn processes a single pull-export request over conn and closes conn on return.
func (s *Server) HandleConn(conn io.ReadWriteCloser) {
	defer conn.Close()

	var req ExportRequest
	if err := ReadControlFrame(conn, &req); err != nil {
		_ = WriteControlFrame(conn, ExportHeader{
			Status: "error",
			Error:  fmt.Sprintf("read export request: %v", err),
		})
		return
	}

	cleanPath, err := ValidateGuestSourcePath(req.GuestPath)
	if err != nil {
		_ = WriteControlFrame(conn, ExportHeader{
			Status: "error",
			Error:  err.Error(),
		})
		return
	}

	info, err := os.Lstat(cleanPath)
	if err != nil {
		_ = WriteControlFrame(conn, ExportHeader{
			Status: "error",
			Error:  fmt.Sprintf("stat guest path %q: %v", cleanPath, err),
		})
		return
	}

	if err := validateGuestEntryInfo(cleanPath, info); err != nil {
		_ = WriteControlFrame(conn, ExportHeader{
			Status: "error",
			Error:  err.Error(),
		})
		return
	}

	// Ensure no symlinked ancestor directory resolves into a forbidden pseudo-filesystem.
	if resolvedParent, evalErr := filepath.EvalSymlinks(filepath.Dir(cleanPath)); evalErr == nil {
		resolvedTarget := filepath.Join(resolvedParent, filepath.Base(cleanPath))
		if err := RejectForbiddenGuestPath(filepath.ToSlash(resolvedTarget)); err != nil {
			_ = WriteControlFrame(conn, ExportHeader{
				Status: "error",
				Error:  err.Error(),
			})
			return
		}
	}

	kind := SourceKindDir
	if info.Mode().IsRegular() {
		kind = SourceKindFile
	}
	sourceName := path.Base(cleanPath)

	if err := WriteControlFrame(conn, ExportHeader{
		Status:     "ok",
		SourceKind: kind,
		SourceName: sourceName,
	}); err != nil {
		return
	}

	fw := newChunkFrameWriter(conn, DefaultStreamChunkBytes)
	tw := tar.NewWriter(fw)

	var streamErr error
	if kind == SourceKindFile {
		streamErr = streamSingleFile(tw, cleanPath, sourceName, info, req.MaxSizeBytes, req.MaxFiles)
	} else {
		streamErr = streamDirectory(tw, cleanPath, req.MaxSizeBytes, req.MaxFiles)
	}
	if streamErr != nil {
		_ = fw.Flush()
		_ = WriteStreamFrame(conn, FrameError, []byte(streamErr.Error()))
		return
	}

	if err := tw.Close(); err != nil {
		_ = WriteStreamFrame(conn, FrameError, []byte(fmt.Sprintf("finalize export archive: %v", err)))
		return
	}
	if err := fw.Flush(); err != nil {
		return
	}
	_ = WriteStreamFrame(conn, FrameEOF, nil)
}

func validateGuestEntryInfo(displayPath string, info os.FileInfo) error {
	mode := info.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		return fmt.Errorf("refusing to export %q: symlinks are forbidden", displayPath)
	case mode&os.ModeNamedPipe != 0:
		return fmt.Errorf("refusing to export %q: FIFOs are forbidden", displayPath)
	case mode&os.ModeSocket != 0:
		return fmt.Errorf("refusing to export %q: sockets are forbidden", displayPath)
	case mode&os.ModeDevice != 0 || mode&os.ModeCharDevice != 0:
		return fmt.Errorf("refusing to export %q: device nodes are forbidden", displayPath)
	case mode.IsDir():
		return nil
	case mode.IsRegular():
		if nlink := regularFileLinkCount(info); nlink > 1 {
			return fmt.Errorf("refusing to export %q: hardlinks (nlink=%d) are forbidden", displayPath, nlink)
		}
		return nil
	default:
		return fmt.Errorf("refusing to export %q: unsupported file type (%s); only regular files and directories are allowed", displayPath, mode.Type().String())
	}
}

func streamSingleFile(tw *tar.Writer, fullPath, name string, lstatInfo os.FileInfo, maxSize, maxFiles int64) error {
	if maxFiles > 0 && maxFiles < 1 {
		return fmt.Errorf("%w: single file exceeds max-files limit (%d)", ErrQuotaExceeded, maxFiles)
	}
	if _, err := ValidateArchiveEntryPath(name); err != nil {
		return err
	}
	if maxSize > 0 && lstatInfo.Size() > maxSize {
		return fmt.Errorf("%w: file %q (%d bytes) exceeds max-size limit (%d bytes)", ErrQuotaExceeded, fullPath, lstatInfo.Size(), maxSize)
	}
	var totalBytes int64
	return writeRegularFileToTar(tw, fullPath, name, maxSize, &totalBytes)
}

func streamDirectory(tw *tar.Writer, rootDir string, maxSize, maxFiles int64) error {
	var entries int64
	var totalBytes int64

	return filepath.WalkDir(rootDir, func(curPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk %q: %w", curPath, walkErr)
		}
		rel, err := filepath.Rel(rootDir, curPath)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}

		// Always Lstat so symlinks are never dereferenced.
		info, err := os.Lstat(curPath)
		if err != nil {
			return fmt.Errorf("lstat %q: %w", curPath, err)
		}
		if err := validateGuestEntryInfo(curPath, info); err != nil {
			return err
		}

		entries++
		if maxFiles > 0 && entries > maxFiles {
			return fmt.Errorf("%w: export exceeded max-files limit (%d)", ErrQuotaExceeded, maxFiles)
		}

		relSlash := filepath.ToSlash(rel)
		cleanRel, err := ValidateArchiveEntryPath(relSlash)
		if err != nil {
			return err
		}

		if info.Mode().IsDir() {
			hdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     cleanRel + "/",
				Mode:     int64(SanitizeDirMode(int64(info.Mode().Perm()))),
				ModTime:  info.ModTime().UTC(),
			}
			return tw.WriteHeader(hdr)
		}

		return writeRegularFileToTar(tw, curPath, cleanRel, maxSize, &totalBytes)
	})
}

func writeRegularFileToTar(tw *tar.Writer, fullPath, tarName string, maxSize int64, totalBytes *int64) error {
	f, err := os.Open(fullPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", fullPath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %q: %w", fullPath, err)
	}
	if err := validateGuestEntryInfo(fullPath, info); err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to export %q: changed to non-regular file", fullPath)
	}

	size := info.Size()
	if size < 0 {
		return fmt.Errorf("invalid negative file size for %q", fullPath)
	}
	if maxSize > 0 && *totalBytes+size > maxSize {
		return fmt.Errorf("%w: export exceeded max-size limit (%d bytes)", ErrQuotaExceeded, maxSize)
	}

	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     tarName,
		Size:     size,
		Mode:     int64(SanitizeFileMode(int64(info.Mode().Perm()))),
		ModTime:  info.ModTime().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if size > 0 {
		n, err := io.CopyN(tw, f, size)
		if err != nil {
			return fmt.Errorf("read %q: %w", fullPath, err)
		}
		*totalBytes += n
	}
	return nil
}

type chunkFrameWriter struct {
	w      io.Writer
	buf    []byte
	maxLen int
}

func newChunkFrameWriter(w io.Writer, chunkSize int) *chunkFrameWriter {
	if chunkSize <= 0 || chunkSize > MaxDataChunkBytes {
		chunkSize = DefaultStreamChunkBytes
	}
	return &chunkFrameWriter{
		w:      w,
		buf:    make([]byte, 0, chunkSize),
		maxLen: chunkSize,
	}
}

func (c *chunkFrameWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		space := c.maxLen - len(c.buf)
		if space == 0 {
			if err := c.Flush(); err != nil {
				return total, err
			}
			space = c.maxLen
		}
		n := len(p)
		if n > space {
			n = space
		}
		c.buf = append(c.buf, p[:n]...)
		p = p[n:]
		total += n
		if len(c.buf) == c.maxLen {
			if err := c.Flush(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (c *chunkFrameWriter) Flush() error {
	if len(c.buf) == 0 {
		return nil
	}
	err := WriteStreamFrame(c.w, FrameData, c.buf)
	c.buf = c.buf[:0]
	return err
}

// DescribeUnsupportedTarType returns a clear rejection reason for disallowed tar types.
func DescribeUnsupportedTarType(tf byte) string {
	switch tf {
	case tar.TypeSymlink:
		return "symlinks are forbidden"
	case tar.TypeLink:
		return "hardlinks are forbidden"
	case tar.TypeChar, tar.TypeBlock:
		return "device nodes are forbidden"
	case tar.TypeFifo:
		return "FIFOs are forbidden"
	default:
		if tf >= 0x20 && tf <= 0x7e {
			return fmt.Sprintf("unsupported tar entry type %q (only regular files and directories are allowed)", string(tf))
		}
		return fmt.Sprintf("unsupported tar entry type 0x%02x (only regular files and directories are allowed)", tf)
	}
}

// CleanSourceName validates a single path component (no slashes, traversal, or control chars).
func CleanSourceName(name string) (string, error) {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") {
		return "", fmt.Errorf("invalid source name %q", name)
	}
	return ValidateArchiveEntryPath(name)
}
