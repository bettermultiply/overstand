package dialrelay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestByteRingOperations(t *testing.T) {
	r := NewByteRing(16)
	if r.AvailableSpace() != 16 || r.Base() != 0 || r.End() != 0 {
		t.Fatalf("unexpected initial ring state: base=%d end=%d avail=%d", r.Base(), r.End(), r.AvailableSpace())
	}

	off := r.Append([]byte("hello "))
	if off != 0 || r.End() != 6 || r.AvailableSpace() != 10 {
		t.Fatalf("after first append: off=%d end=%d avail=%d", off, r.End(), r.AvailableSpace())
	}
	off2 := r.Append([]byte("world!"))
	if off2 != 6 || r.End() != 12 {
		t.Fatalf("after second append: off2=%d end=%d", off2, r.End())
	}

	chunk, ok := r.CopyFrom(3, 5)
	if !ok || string(chunk) != "lo wo" {
		t.Fatalf("CopyFrom(3,5) = %q, ok=%v", string(chunk), ok)
	}

	freed, err := r.Ack(6)
	if err != nil || freed != 6 || r.Base() != 6 || r.AvailableSpace() != 10 {
		t.Fatalf("Ack(6): freed=%d err=%v base=%d avail=%d", freed, err, r.Base(), r.AvailableSpace())
	}
	if r.CanResumeFrom(5) || !r.CanResumeFrom(6) || !r.CanResumeFrom(12) || r.CanResumeFrom(13) {
		t.Fatalf("unexpected CanResumeFrom bounds for [%d, %d]", r.Base(), r.End())
	}
	if _, err := r.Ack(13); err == nil {
		t.Fatal("expected Ack past End() to fail")
	}
	// Idempotent older Ack is a no-op.
	if freed, err := r.Ack(4); err != nil || freed != 0 {
		t.Fatalf("older Ack(4): freed=%d err=%v", freed, err)
	}
}

// newTestUnixListener creates a short Unix domain socket listener in a temp dir.
func newTestUnixListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "relay.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, sock
}

// dropAfterConn wraps a net.Conn and forcibly closes it after limit bytes read or written
// to deterministically simulate mid-stream VPN outages.
type dropAfterConn struct {
	net.Conn
	limit   int64
	counted atomic.Int64
	dropped atomic.Bool
}

func (d *dropAfterConn) Read(p []byte) (int, error) {
	n, err := d.Conn.Read(p)
	if n > 0 && d.limit > 0 {
		if d.counted.Add(int64(n)) >= d.limit && d.dropped.CompareAndSwap(false, true) {
			_ = d.Conn.Close()
		}
	}
	return n, err
}

func (d *dropAfterConn) Write(p []byte) (int, error) {
	n, err := d.Conn.Write(p)
	if n > 0 && d.limit > 0 {
		if d.counted.Add(int64(n)) >= d.limit && d.dropped.CompareAndSwap(false, true) {
			_ = d.Conn.Close()
		}
	}
	return n, err
}

func TestRelayMidStreamDisconnectAndResume(t *testing.T) {
	ln, sockPath := newTestUnixListener(t)
	guestConn, relayUpstream := net.Pipe()
	defer guestConn.Close()

	// 1 MiB random payload in each direction.
	const payloadSize = 1024 * 1024
	clientPayload := make([]byte, payloadSize)
	guestPayload := make([]byte, payloadSize)
	if _, err := rand.Read(clientPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(guestPayload); err != nil {
		t.Fatal(err)
	}
	wantClientHash := sha256.Sum256(clientPayload)
	wantGuestHash := sha256.Sum256(guestPayload)

	_, token, err := GenerateSessionCredentials()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv := NewServer(relayUpstream, ServerConfig{
		DisconnectTTL: 10 * time.Second,
		PingInterval:  100 * time.Millisecond,
		ReadTimeout:   2 * time.Second,
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, nil, ln)
	}()

	// Guest side: simultaneously reads full clientPayload and writes full guestPayload, then closes.
	var guestGot bytes.Buffer
	guestErrCh := make(chan error, 1)
	go func() {
		var wg sync.WaitGroup
		var writeErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, writeErr = io.Copy(guestConn, bytes.NewReader(guestPayload))
		}()
		_, readErr := io.CopyN(&guestGot, guestConn, payloadSize)
		wg.Wait()
		_ = guestConn.Close()
		if readErr != nil {
			guestErrCh <- readErr
			return
		}
		guestErrCh <- writeErr
	}()

	// Force 5 outer drops during the transfer (~200 KiB per outer attachment).
	var connects atomic.Int32
	var statusMu sync.Mutex
	var statuses []string

	client, err := NewClient(ClientConfig{
		Token:          token,
		RetryTTL:       10 * time.Second,
		PingInterval:   100 * time.Millisecond,
		ReadTimeout:    2 * time.Second,
		InitialBackoff: 15 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		Connect: func(cctx context.Context, attempt int, resumed bool) (io.ReadWriteCloser, error) {
			n := connects.Add(1)
			c, err := net.Dial("unix", sockPath)
			if err != nil {
				return nil, err
			}
			if n <= 5 {
				return &dropAfterConn{Conn: c, limit: 256 * 1024}, nil
			}
			return c, nil
		},
		OnStatus: func(msg string) {
			statusMu.Lock()
			statuses = append(statuses, msg)
			statusMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var clientGot bytes.Buffer
	if err := client.Run(ctx, bytes.NewReader(clientPayload), &clientGot); err != nil {
		t.Fatalf("client.Run failed: %v", err)
	}
	if err := <-guestErrCh; err != nil {
		t.Fatalf("guest side error: %v", err)
	}
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("server.Serve error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not exit cleanly after TypeClose")
	}

	if connects.Load() < 6 {
		t.Fatalf("expected at least 6 connects (5 drops + final), got %d", connects.Load())
	}
	if gotHash := sha256.Sum256(guestGot.Bytes()); gotHash != wantClientHash {
		t.Fatalf("guest received corrupted client payload: got %d bytes, hash mismatch", guestGot.Len())
	}
	if gotHash := sha256.Sum256(clientGot.Bytes()); gotHash != wantGuestHash {
		t.Fatalf("client received corrupted guest payload: got %d bytes, hash mismatch", clientGot.Len())
	}
	statusMu.Lock()
	defer statusMu.Unlock()
	if len(statuses) < 2 {
		t.Fatalf("expected disconnect and restore status notices, got %v", statuses)
	}
}

func TestRelayBackpressureNoDrop(t *testing.T) {
	ln, sockPath := newTestUnixListener(t)
	guestConn, relayUpstream := net.Pipe()
	defer guestConn.Close()

	const smallBuf = 32 * 1024
	const totalBytes = 256 * 1024
	payload := make([]byte, totalBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)
	_, token, _ := GenerateSessionCredentials()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv := NewServer(relayUpstream, ServerConfig{
		BufferSize:    smallBuf,
		DisconnectTTL: 10 * time.Second,
		PingInterval:  100 * time.Millisecond,
		ReadTimeout:   2 * time.Second,
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, nil, ln)
	}()

	// Guest starts writing 256 KiB once first byte from client arrives (guaranteeing initial attach).
	guestStarted := make(chan struct{})
	guestDone := make(chan error, 1)
	go func() {
		var b [1]byte
		if _, err := io.ReadFull(guestConn, b[:]); err != nil {
			guestDone <- err
			return
		}
		close(guestStarted)
		_, err := io.Copy(guestConn, bytes.NewReader(payload))
		_ = guestConn.Close()
		guestDone <- err
	}()

	// Drop attachment 1 almost immediately after 16 KiB, hold offline for 120ms so guest
	// fills the 32 KiB server buffer and hits backpressure, then allow reconnect.
	var connects atomic.Int32
	client, err := NewClient(ClientConfig{
		Token:          token,
		BufferSize:     smallBuf,
		RetryTTL:       10 * time.Second,
		PingInterval:   100 * time.Millisecond,
		ReadTimeout:    2 * time.Second,
		InitialBackoff: 120 * time.Millisecond,
		MaxBackoff:     150 * time.Millisecond,
		Connect: func(cctx context.Context, attempt int, resumed bool) (io.ReadWriteCloser, error) {
			n := connects.Add(1)
			c, err := net.Dial("unix", sockPath)
			if err != nil {
				return nil, err
			}
			if n == 1 {
				return &dropAfterConn{Conn: c, limit: 16 * 1024}, nil
			}
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got bytes.Buffer
	if err := client.Run(ctx, bytes.NewReader([]byte("x")), &got); err != nil {
		t.Fatalf("client.Run: %v", err)
	}
	<-guestStarted
	if err := <-guestDone; err != nil {
		t.Fatalf("guest write error: %v", err)
	}
	<-srvDone

	if got.Len() != totalBytes || sha256.Sum256(got.Bytes()) != wantHash {
		t.Fatalf("backpressure data mismatch: got %d bytes (want %d)", got.Len(), totalBytes)
	}
	if connects.Load() < 2 {
		t.Fatalf("expected reconnect after drop, connects=%d", connects.Load())
	}
}

func TestRelayStaleAttachmentTakeoverAndTokenAuth(t *testing.T) {
	ln, sockPath := newTestUnixListener(t)
	guestConn, relayUpstream := net.Pipe()
	defer guestConn.Close()

	_, token, _ := GenerateSessionCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := NewServer(relayUpstream, ServerConfig{
		Token:         token,
		DisconnectTTL: 5 * time.Second,
		PingInterval:  5 * time.Second,
		ReadTimeout:   10 * time.Second,
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, nil, ln)
	}()

	// Guest echoes one message, then writes "after-takeover" and closes.
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(guestConn, buf)
		_, _ = guestConn.Write([]byte("HELLO"))
		buf2 := make([]byte, 4)
		_, _ = io.ReadFull(guestConn, buf2)
		_, _ = guestConn.Write([]byte("DONE"))
		_ = guestConn.Close()
	}()

	// 1. Open legitimate attachment 1 and leave it silently hung (half-open TCP simulation).
	conn1, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()
	if err := WriteHello(conn1, 0, []byte(token)); err != nil {
		t.Fatal(err)
	}
	if srvRx, remErr, err := ReadHelloAck(conn1); err != nil || remErr != "" || srvRx != 0 {
		t.Fatalf("conn1 handshake: srvRx=%d remErr=%q err=%v", srvRx, remErr, err)
	}
	if err := WriteFrame(conn1, Frame{Type: TypeData, Offset: 0, Payload: []byte("ping1")}); err != nil {
		t.Fatal(err)
	}
	// Read "HELLO" on conn1 (5 bytes, NOT acking them yet).
	var f Frame
	for {
		f, err = ReadFrame(conn1)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type == TypeData {
			break
		}
	}
	if string(f.Payload) != "HELLO" {
		t.Fatalf("conn1 got %q, want HELLO", string(f.Payload))
	}

	// 2. Rogue client with wrong token MUST be rejected without disturbing conn1.
	badConn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer badConn.Close()
	_ = WriteHello(badConn, 0, []byte("00000000000000000000000000000000"))
	_, remErr, err := ReadHelloAck(badConn)
	if err == nil || remErr == "" {
		t.Fatalf("expected bad token rejection, got remErr=%q err=%v", remErr, err)
	}

	// 3. Legitimate client reconnects with valid token while conn1 is STILL open (stale takeover).
	conn2, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if err := WriteHello(conn2, 5, []byte(token)); err != nil {
		t.Fatal(err)
	}
	srvRx, remErr, err := ReadHelloAck(conn2)
	if err != nil || remErr != "" || srvRx != 5 {
		t.Fatalf("conn2 takeover handshake: srvRx=%d remErr=%q err=%v", srvRx, remErr, err)
	}

	// conn1 must have been closed by the server during takeover (drain any pre-takeover ACK).
	_ = conn1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	closed := false
	for i := 0; i < 4; i++ {
		if _, err := ReadFrame(conn1); err != nil {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("expected stale conn1 to be closed upon takeover")
	}

	// Continue session seamlessly on conn2.
	if err := WriteFrame(conn2, Frame{Type: TypeData, Offset: 5, Payload: []byte("next")}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	gotEOF := false
	for !gotEOF {
		fr, err := ReadFrame(conn2)
		if err != nil {
			t.Fatalf("conn2 read: %v", err)
		}
		switch fr.Type {
		case TypeData:
			got = append(got, fr.Payload...)
		case TypeEOF:
			gotEOF = true
		}
	}
	if string(got) != "DONE" {
		t.Fatalf("conn2 got %q, want DONE", string(got))
	}
	_ = WriteFrame(conn2, Frame{Type: TypeClose})

	select {
	case <-srvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not exit after TypeClose")
	}
}

func TestRelayUpstreamFinishesWhileDisconnected(t *testing.T) {
	ln, sockPath := newTestUnixListener(t)
	guestConn, relayUpstream := net.Pipe()
	defer guestConn.Close()

	_, token, _ := GenerateSessionCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := NewServer(relayUpstream, ServerConfig{
		Token:         token,
		DisconnectTTL: 5 * time.Second,
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, nil, ln)
	}()

	// Initial attach, then disconnect BEFORE guest outputs its final bytes & EOF.
	conn1, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteHello(conn1, 0, []byte(token)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadHelloAck(conn1); err != nil {
		t.Fatal(err)
	}
	_ = conn1.Close()

	// Wait briefly so server is detached, then guest writes final result and exits.
	time.Sleep(40 * time.Millisecond)
	_, _ = guestConn.Write([]byte("final-result-while-offline\n"))
	_ = guestConn.Close()
	time.Sleep(40 * time.Millisecond)

	// Client reconnects and must receive the buffered final bytes + TypeEOF cleanly.
	conn2, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("reconnect after upstream EOF failed: %v", err)
	}
	defer conn2.Close()
	if err := WriteHello(conn2, 0, []byte(token)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadHelloAck(conn2); err != nil {
		t.Fatalf("reconnect HelloAck failed: %v", err)
	}
	var out bytes.Buffer
	for {
		fr, err := ReadFrame(conn2)
		if err != nil {
			t.Fatalf("read replayed frame: %v", err)
		}
		if fr.Type == TypeData {
			out.Write(fr.Payload)
		}
		if fr.Type == TypeEOF {
			_ = WriteFrame(conn2, Frame{Type: TypeAck, Offset: fr.Offset})
			_ = WriteFrame(conn2, Frame{Type: TypeClose})
			break
		}
	}
	if out.String() != "final-result-while-offline\n" {
		t.Fatalf("got %q, want final-result-while-offline\\n", out.String())
	}
	select {
	case <-srvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down after draining offline output")
	}
}

func TestRelayDisconnectTTLExpires(t *testing.T) {
	ln, sockPath := newTestUnixListener(t)
	guestConn, relayUpstream := net.Pipe()
	defer guestConn.Close()

	_, token, _ := GenerateSessionCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := NewServer(relayUpstream, ServerConfig{
		Token:         token,
		DisconnectTTL: 120 * time.Millisecond,
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, nil, ln)
	}()

	conn1, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = WriteHello(conn1, 0, []byte(token))
	_, _, _ = ReadHelloAck(conn1)
	_ = conn1.Close()

	select {
	case <-srvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not exit after DisconnectTTL expired")
	}
	// Upstream must be closed as well.
	_ = guestConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var b [1]byte
	if _, err := guestConn.Read(b[:]); err == nil {
		t.Fatal("expected upstream guestConn to be closed when server expired")
	}
}

func TestRelayClientFastFailAndErrRelayGone(t *testing.T) {
	_, token, _ := GenerateSessionCredentials()

	// 1. Initial connect error fails immediately without waiting for RetryTTL.
	calls := 0
	c1, err := NewClient(ClientConfig{
		Token:    token,
		RetryTTL: 10 * time.Minute,
		Connect: func(ctx context.Context, attempt int, resumed bool) (io.ReadWriteCloser, error) {
			calls++
			return nil, errors.New("initial connection refused")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := c1.Run(context.Background(), bytes.NewReader(nil), io.Discard); err == nil {
		t.Fatal("expected initial error")
	}
	if calls != 1 || time.Since(start) > time.Second {
		t.Fatalf("expected immediate fail on attempt 0: calls=%d elapsed=%s", calls, time.Since(start))
	}

	// 2. ErrRelayGone on resume stops retry loop immediately.
	ln, sockPath := newTestUnixListener(t)
	guestConn, relayUpstream := net.Pipe()
	defer guestConn.Close()

	srv := NewServer(relayUpstream, ServerConfig{
		Token:         token,
		DisconnectTTL: 5 * time.Second,
	})
	go func() { _ = srv.Serve(context.Background(), nil, ln) }()
	defer srv.Shutdown()

	resumeCalls := 0
	c2, err := NewClient(ClientConfig{
		Token:          token,
		RetryTTL:       10 * time.Minute,
		InitialBackoff: 10 * time.Millisecond,
		Connect: func(ctx context.Context, attempt int, resumed bool) (io.ReadWriteCloser, error) {
			if !resumed {
				conn, err := net.Dial("unix", sockPath)
				if err != nil {
					return nil, err
				}
				// Drop immediately after handshake completes.
				go func() {
					time.Sleep(40 * time.Millisecond)
					_ = conn.Close()
				}()
				return conn, nil
			}
			resumeCalls++
			return nil, ErrRelayGone
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	start2 := time.Now()
	err = c2.Run(context.Background(), bytes.NewReader(nil), io.Discard)
	if !errors.Is(err, ErrRelayGone) {
		t.Fatalf("expected ErrRelayGone, got %v", err)
	}
	if resumeCalls != 1 || time.Since(start2) > 2*time.Second {
		t.Fatalf("expected immediate stop on ErrRelayGone: resumeCalls=%d elapsed=%s", resumeCalls, time.Since(start2))
	}
}
