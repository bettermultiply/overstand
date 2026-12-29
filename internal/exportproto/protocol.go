package exportproto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
)

const (
	// MaxControlFrameBytes bounds a single JSON control frame on the vsock export channel.
	MaxControlFrameBytes = 1 << 20 // 1 MiB
	// MaxDataChunkBytes bounds a single framed tar data chunk.
	MaxDataChunkBytes = 256 << 10 // 256 KiB
	// DefaultStreamChunkBytes is the chunk size used by the guest server when streaming tar bytes.
	DefaultStreamChunkBytes = 64 << 10 // 64 KiB
)

const (
	// FrameData carries a chunk of sanitized tar archive bytes.
	FrameData byte = 1
	// FrameEOF signals clean completion of the tar archive stream.
	FrameEOF byte = 2
	// FrameError carries a UTF-8 error message from the guest aborting the stream.
	FrameError byte = 3
)

const (
	SourceKindFile = "file"
	SourceKindDir  = "dir"
)

// ExportRequest is sent from host to guest over AF_VSOCK to initiate a read-only pull export.
type ExportRequest struct {
	GuestPath    string `json:"guest_path"`
	MaxSizeBytes int64  `json:"max_size_bytes"`
	MaxFiles     int64  `json:"max_files"`
}

// ExportHeader is sent from guest to host before streaming framed tar chunks.
type ExportHeader struct {
	Status     string `json:"status"` // "ok" | "error"
	Error      string `json:"error,omitempty"`
	SourceKind string `json:"source_kind,omitempty"` // "file" | "dir"
	SourceName string `json:"source_name,omitempty"` // basename of guest_path
}

// ExtractStats summarizes the verified files and bytes extracted by the host.
type ExtractStats struct {
	SourceKind     string
	SourceName     string
	SingleFileName string // set when SourceKind == SourceKindFile
	Files          int64
	Directories    int64
	Entries        int64
	Bytes          int64
}

var (
	// ErrQuotaExceeded indicates a configured export quota (size, files, or total root size) was exceeded.
	ErrQuotaExceeded = errors.New("export quota exceeded")
)

var forbiddenGuestPrefixes = []string{
	"/proc",
	"/sys",
	"/dev",
}

// ContainsControlChar reports whether s contains ASCII control characters (including NUL, CR, LF, DEL).
func ContainsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ValidateGuestSourcePath enforces that guestPath is a clean absolute Linux path
// outside root '/' and pseudo-filesystems (/proc, /sys, /dev).
func ValidateGuestSourcePath(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("invalid guest path %q: must be a clean absolute path without leading/trailing whitespace", raw)
	}
	if ContainsControlChar(raw) || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("invalid guest path %q: contains forbidden control characters or backslashes", raw)
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("invalid guest path %q: must be an absolute path (e.g. /workspace/out)", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." || seg == "." {
			return "", fmt.Errorf("invalid guest path %q: path traversal segments ('.' / '..') are forbidden", raw)
		}
	}
	clean := path.Clean(raw)
	if clean == "/" {
		return "", errors.New("refusing to export guest root '/'")
	}
	if err := RejectForbiddenGuestPath(clean); err != nil {
		return "", err
	}
	return clean, nil
}

// RejectForbiddenGuestPath rejects '/' and pseudo-filesystems (/proc, /sys, /dev).
func RejectForbiddenGuestPath(cleanAbs string) error {
	clean := path.Clean(cleanAbs)
	if clean == "/" {
		return errors.New("refusing to export guest root '/'")
	}
	for _, prefix := range forbiddenGuestPrefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("refusing to export guest pseudo-filesystem path %q (%s is forbidden)", clean, prefix)
		}
	}
	return nil
}

// ValidateArchiveEntryPath strictly validates a tar header entry name as a clean relative
// path with no leading '/', no '..', no '.', no control characters, and no backslashes.
func ValidateArchiveEntryPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("archive entry has empty path")
	}
	if ContainsControlChar(raw) || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("archive entry %q contains forbidden control characters or backslashes", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("archive entry %q must not be an absolute path", raw)
	}
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("archive entry %q is invalid", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("archive entry %q contains forbidden path segment %q", raw, seg)
		}
	}
	clean := path.Clean(trimmed)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("archive entry %q resolves outside destination", raw)
	}
	return clean, nil
}

// SanitizeFileMode strips setuid/setgid/sticky special bits and group/other write bits,
// preserving standard read/write and normal execute bits (masked against 0o644 / 0o755).
func SanitizeFileMode(mode int64) fs.FileMode {
	perm := fs.FileMode(mode) & 0o777
	if perm&0o111 != 0 {
		return (perm & 0o755) | 0o600
	}
	return (perm & 0o644) | 0o600
}

// SanitizeDirMode strips setuid/setgid/sticky special bits and group/other write bits
// for directories while ensuring owner rwx access so staging and cleanup succeed.
func SanitizeDirMode(mode int64) fs.FileMode {
	perm := fs.FileMode(mode) & 0o777
	return (perm & 0o755) | 0o700
}

// WriteControlFrame writes a 4-byte length-prefixed JSON control frame.
func WriteControlFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > MaxControlFrameBytes {
		return fmt.Errorf("export control frame size %d exceeds limit %d", len(payload), MaxControlFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadControlFrame reads a 4-byte length-prefixed JSON control frame.
func ReadControlFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > MaxControlFrameBytes {
		return fmt.Errorf("invalid export control frame length %d", size)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, v)
}

// WriteStreamFrame writes one typed data/eof/error frame: [type:1][len:4][payload:len].
func WriteStreamFrame(w io.Writer, frameType byte, payload []byte) error {
	if len(payload) > MaxDataChunkBytes {
		return fmt.Errorf("export stream frame size %d exceeds limit %d", len(payload), MaxDataChunkBytes)
	}
	var hdr [5]byte
	hdr[0] = frameType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

// ReadStreamFrame reads one typed data/eof/error frame.
func ReadStreamFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	frameType := hdr[0]
	size := binary.BigEndian.Uint32(hdr[1:5])
	if size > MaxDataChunkBytes {
		return 0, nil, fmt.Errorf("invalid export stream frame length %d", size)
	}
	var payload []byte
	if size > 0 {
		payload = make([]byte, size)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return frameType, payload, nil
}
