package dialrelay

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// ProtocolMagic identifies Overstand Stream Relay v1 handshakes on an outer transport.
	ProtocolMagic = "OSR1"

	// DefaultBufferSize is the default per-direction bounded replay ring buffer (8 MiB).
	DefaultBufferSize = 8 * 1024 * 1024

	// DefaultDisconnectTTL is the default grace window a detached remote relay waits
	// for reconnection after the outer SSH hop drops before closing the guest vsock.
	DefaultDisconnectTTL = 10 * time.Minute

	// DefaultPingInterval is how often an attached relay sends heartbeat probes.
	DefaultPingInterval = 10 * time.Second

	// DefaultReadTimeout is how long an attached relay waits without receiving any
	// frame from its peer before declaring the outer hop dead and triggering reconnect.
	DefaultReadTimeout = 30 * time.Second

	// DefaultInitialAttachTimeout is how long a freshly spawned relay waits for its
	// very first Hello handshake before self-terminating.
	DefaultInitialAttachTimeout = 30 * time.Second

	// MaxChunkSize is the maximum payload size emitted per TypeData frame.
	MaxChunkSize = 32 * 1024

	// MaxFramePayload is the hard upper bound accepted when decoding any frame.
	MaxFramePayload = 64 * 1024

	// MinTokenLen is the minimum accepted authentication token length in bytes.
	MinTokenLen = 16

	// MaxTokenLen is the maximum accepted authentication token length in bytes.
	MaxTokenLen = 128

	frameHeaderSize = 1 + 8 + 4 // type(1) + offset(8) + length(4)
)

// Frame types exchanged between local `overstand dial` and remote `overstand dial-relay`.
const (
	TypeHello    byte = 0x01
	TypeHelloAck byte = 0x02
	TypeData     byte = 0x10
	TypeAck      byte = 0x11
	TypePing     byte = 0x12
	TypePong     byte = 0x13
	TypeEOF      byte = 0x14
	TypeClose    byte = 0x15
	TypeError    byte = 0x16
)

var (
	// ErrRelayUnsupported signals that the remote overstand binary is too old to
	// support `--relay`, allowing the client to transparently fall back to legacy DialBridge.
	ErrRelayUnsupported = errors.New("remote overstand does not support resumable dial relay")

	// ErrRelayGone signals that the remote relay session no longer exists (expired or exited),
	// so the client should stop reconnecting immediately.
	ErrRelayGone = errors.New("remote dial relay session no longer exists")
)

// Frame represents a single framed control or payload message on the outer transport.
type Frame struct {
	Type    byte
	Offset  uint64
	Payload []byte
}

// GenerateSessionCredentials returns a fresh (relayID, authToken) hex pair.
// relayID (16 hex chars / 64 bits) names the remote Unix socket inside a 0700 directory;
// authToken (32 hex chars / 128 bits) authenticates every Hello handshake inside the stream.
func GenerateSessionCredentials() (relayID, authToken string, err error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("generate relay credentials: %w", err)
	}
	return hex.EncodeToString(raw[:8]), hex.EncodeToString(raw[8:]), nil
}

// WriteHello writes the initial OSR1 Hello handshake frame (magic + header + token).
func WriteHello(w io.Writer, clientRxOffset uint64, token []byte) error {
	if len(token) < MinTokenLen || len(token) > MaxTokenLen {
		return fmt.Errorf("invalid relay token length %d", len(token))
	}
	var hdr [4 + frameHeaderSize]byte
	copy(hdr[:4], ProtocolMagic)
	hdr[4] = TypeHello
	binary.BigEndian.PutUint64(hdr[5:13], clientRxOffset)
	binary.BigEndian.PutUint32(hdr[13:17], uint32(len(token)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, token)
}

// ReadHello reads and validates an OSR1 Hello handshake frame.
func ReadHello(r io.Reader) (clientRxOffset uint64, token []byte, err error) {
	var hdr [4 + frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if string(hdr[:4]) != ProtocolMagic {
		return 0, nil, fmt.Errorf("unexpected relay magic %q", string(hdr[:4]))
	}
	if hdr[4] != TypeHello {
		return 0, nil, fmt.Errorf("expected HELLO frame (0x%02x), got 0x%02x", TypeHello, hdr[4])
	}
	offset := binary.BigEndian.Uint64(hdr[5:13])
	n := binary.BigEndian.Uint32(hdr[13:17])
	if n < MinTokenLen || n > MaxTokenLen {
		return 0, nil, fmt.Errorf("invalid HELLO token length %d", n)
	}
	tok := make([]byte, n)
	if _, err := io.ReadFull(r, tok); err != nil {
		return 0, nil, err
	}
	return offset, tok, nil
}

// WriteHelloAck writes the OSR1 HelloAck handshake response.
func WriteHelloAck(w io.Writer, serverRxOffset uint64) error {
	var hdr [4 + frameHeaderSize]byte
	copy(hdr[:4], ProtocolMagic)
	hdr[4] = TypeHelloAck
	binary.BigEndian.PutUint64(hdr[5:13], serverRxOffset)
	binary.BigEndian.PutUint32(hdr[13:17], 0)
	return writeAll(w, hdr[:])
}

// WriteHandshakeError writes an OSR1-prefixed fatal error frame during handshake.
func WriteHandshakeError(w io.Writer, msg string) error {
	payload := []byte(msg)
	if len(payload) > 4096 {
		payload = payload[:4096]
	}
	var hdr [4 + frameHeaderSize]byte
	copy(hdr[:4], ProtocolMagic)
	hdr[4] = TypeError
	binary.BigEndian.PutUint64(hdr[5:13], 0)
	binary.BigEndian.PutUint32(hdr[13:17], uint32(len(payload)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, payload)
}

// ReadHelloAck reads the server's OSR1 HelloAck (or fatal TypeError) response.
// If the server sent TypeError, remoteErr is returned alongside a non-nil err.
func ReadHelloAck(r io.Reader) (serverRxOffset uint64, remoteErr string, err error) {
	var hdr [4 + frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	if string(hdr[:4]) != ProtocolMagic {
		return 0, "", fmt.Errorf("unexpected relay ack magic %q", string(hdr[:4]))
	}
	ftype := hdr[4]
	offset := binary.BigEndian.Uint64(hdr[5:13])
	n := binary.BigEndian.Uint32(hdr[13:17])
	if n > MaxFramePayload {
		return 0, "", fmt.Errorf("handshake payload too large: %d", n)
	}
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, "", err
		}
	}
	switch ftype {
	case TypeHelloAck:
		return offset, "", nil
	case TypeError:
		msg := string(payload)
		if msg == "" {
			msg = "remote relay rejected handshake"
		}
		return 0, msg, errors.New(msg)
	default:
		return 0, "", fmt.Errorf("expected HELLO_ACK frame, got 0x%02x", ftype)
	}
}

// WriteFrame writes a post-handshake frame.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxFramePayload {
		return fmt.Errorf("frame payload too large: %d > %d", len(f.Payload), MaxFramePayload)
	}
	var hdr [frameHeaderSize]byte
	hdr[0] = f.Type
	binary.BigEndian.PutUint64(hdr[1:9], f.Offset)
	binary.BigEndian.PutUint32(hdr[9:13], uint32(len(f.Payload)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(f.Payload) > 0 {
		return writeAll(w, f.Payload)
	}
	return nil
}

// ReadFrame reads a post-handshake frame.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	f := Frame{
		Type:   hdr[0],
		Offset: binary.BigEndian.Uint64(hdr[1:9]),
	}
	n := binary.BigEndian.Uint32(hdr[9:13])
	if n > MaxFramePayload {
		return Frame{}, fmt.Errorf("frame payload too large: %d > %d", n, MaxFramePayload)
	}
	if n > 0 {
		f.Payload = make([]byte, n)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			return Frame{}, err
		}
	}
	return f, nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// ByteRing is a bounded, offset-addressed FIFO buffer storing unacknowledged stream bytes
// for lossless replay after a transport drop. All methods are goroutine-safe.
type ByteRing struct {
	mu      sync.Mutex
	maxSize int
	base    uint64 // stream offset of buf[0] (cumulative ACKed offset)
	buf     []byte
}

// NewByteRing creates a ByteRing capped at maxSize bytes.
func NewByteRing(maxSize int) *ByteRing {
	if maxSize <= 0 {
		maxSize = DefaultBufferSize
	}
	return &ByteRing{
		maxSize: maxSize,
	}
}

// MaxSize returns the configured buffer capacity in bytes.
func (r *ByteRing) MaxSize() int {
	return r.maxSize
}

// Base returns the oldest buffered (cumulative ACKed) byte offset.
func (r *ByteRing) Base() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.base
}

// End returns the next byte offset to be appended (total bytes ever buffered).
func (r *ByteRing) End() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.base + uint64(len(r.buf))
}

// AvailableSpace returns how many bytes can still be appended without exceeding maxSize.
func (r *ByteRing) AvailableSpace() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	rem := r.maxSize - len(r.buf)
	if rem < 0 {
		return 0
	}
	return rem
}

// CanResumeFrom reports whether offset lies within [Base, End], meaning lossless replay is possible.
func (r *ByteRing) CanResumeFrom(offset uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	end := r.base + uint64(len(r.buf))
	return offset >= r.base && offset <= end
}

// Append adds p to the buffer and returns the starting offset of p.
// Callers must respect AvailableSpace() to enforce bounded backpressure.
func (r *ByteRing) Append(p []byte) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	start := r.base + uint64(len(r.buf))
	r.buf = append(r.buf, p...)
	return start
}

// Ack advances base to offset (if offset > base), discarding acknowledged bytes.
// Returns (freedBytes, error). Returns an error if offset exceeds End().
func (r *ByteRing) Ack(offset uint64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	end := r.base + uint64(len(r.buf))
	if offset > end {
		return 0, fmt.Errorf("ack offset %d exceeds sent offset %d", offset, end)
	}
	if offset <= r.base {
		return 0, nil
	}
	drop := int(offset - r.base)
	rem := len(r.buf) - drop
	if rem == 0 {
		r.buf = r.buf[:0]
	} else {
		copy(r.buf, r.buf[drop:])
		r.buf = r.buf[:rem]
	}
	// Release oversized backing array if buffer drained completely after a big burst.
	if len(r.buf) == 0 && cap(r.buf) > 256*1024 {
		r.buf = nil
	}
	r.base = offset
	return drop, nil
}

// CopyFrom copies up to maxLen bytes starting at stream offset into a freshly allocated slice.
// Returns (nil, true) when offset == End() (caught up), or (nil, false) when offset is out of range.
func (r *ByteRing) CopyFrom(offset uint64, maxLen int) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	end := r.base + uint64(len(r.buf))
	if offset < r.base || offset > end {
		return nil, false
	}
	if offset == end {
		return nil, true
	}
	startIdx := int(offset - r.base)
	avail := len(r.buf) - startIdx
	if maxLen > 0 && avail > maxLen {
		avail = maxLen
	}
	out := make([]byte, avail)
	copy(out, r.buf[startIdx:startIdx+avail])
	return out, true
}

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
