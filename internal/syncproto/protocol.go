package syncproto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxFrameBytes bounds a single JSON control frame on the vsock hot-sync channel.
	MaxFrameBytes = 64 << 20 // 64 MiB
)

// PlanRequest is sent from host to guest to initiate a hot-sync check and delta plan.
type PlanRequest struct {
	Force    bool         `json:"force"`
	Manifest SyncManifest `json:"manifest"`
}

// SyncConflict describes a single tracked workspace path whose guest state diverged
// from the last synced manifest.
type SyncConflict struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// PlanResponse is returned by the guest after comparing /workspace against the previous
// manifest and the incoming target manifest.
type PlanResponse struct {
	Status    string         `json:"status"` // "ok" | "conflict" | "error"
	Error     string         `json:"error,omitempty"`
	Conflicts []SyncConflict `json:"conflicts,omitempty"`
	NeedFiles []string       `json:"need_files,omitempty"`
}

// FileHeader precedes each raw file payload streamed from host to guest.
type FileHeader struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Mode uint32 `json:"mode"`
}

// ResultResponse is sent by the guest once all file updates, deletions, and manifest
// persistence have completed.
type ResultResponse struct {
	Status    string `json:"status"` // "ok" | "error"
	Error     string `json:"error,omitempty"`
	Updated   int    `json:"updated"`
	Deleted   int    `json:"deleted"`
	Unchanged int    `json:"unchanged"`
}

// ConflictError is returned when hot-sync aborts Fail-Closed due to sandbox edits.
type ConflictError struct {
	Conflicts []SyncConflict
}

func (e *ConflictError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "workspace hot-sync aborted due to %d conflict(s) in sandbox /workspace (no files were overwritten):", len(e.Conflicts))
	for _, c := range e.Conflicts {
		fmt.Fprintf(&b, "\n  - %s (%s)", c.Path, c.Reason)
	}
	b.WriteString("\nPass `--force` to overwrite conflicting files with your local version, `--no-sync` to reuse the sandbox as-is, or `--recreate` for a clean sandbox.")
	return b.String()
}

// WriteFrame writes a length-prefixed JSON frame to w.
func WriteFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > MaxFrameBytes {
		return fmt.Errorf("sync frame size %d exceeds limit %d", len(payload), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadFrame reads a length-prefixed JSON frame from r into v.
func ReadFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > MaxFrameBytes {
		return fmt.Errorf("invalid sync frame length %d", size)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, v)
}
