package dialrelay

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type closeWriter interface {
	CloseWrite() error
}

// ServerConfig configures a remote resumable stream relay holding a live upstream
// connection (typically a Cloud Hypervisor AF_VSOCK connection to guest sshd).
type ServerConfig struct {
	// Token optionally pre-pins the expected authentication token. If empty, the
	// first valid Hello handshake (at offset 0) pins the token for subsequent resumes.
	Token string

	// BufferSize bounds unacknowledged upstream -> client bytes (default 8 MiB).
	BufferSize int

	// DisconnectTTL is how long the relay preserves the upstream connection with no
	// attached client before shutting down (default 10m).
	DisconnectTTL time.Duration

	// InitialAttachTimeout is how long the relay waits for its very first valid Hello
	// before exiting (default 30s).
	InitialAttachTimeout time.Duration

	// PingInterval controls heartbeat frequency while a client is attached (default 10s).
	PingInterval time.Duration

	// ReadTimeout controls how long an attached transport may stay silent before being
	// dropped to wait for a fresh reconnect (default 30s).
	ReadTimeout time.Duration
}

func (c *ServerConfig) normalize() {
	if c.BufferSize <= 0 {
		c.BufferSize = DefaultBufferSize
	}
	if c.DisconnectTTL <= 0 {
		c.DisconnectTTL = DefaultDisconnectTTL
	}
	if c.InitialAttachTimeout <= 0 {
		c.InitialAttachTimeout = DefaultInitialAttachTimeout
	}
	if c.PingInterval <= 0 {
		c.PingInterval = DefaultPingInterval
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = DefaultReadTimeout
	}
}

type serverAttach struct {
	id          uint64
	conn        io.ReadWriteCloser
	sendCursor  uint64
	writeWake   chan struct{}
	pongPending atomic.Bool
	ackPending  atomic.Bool
	lastRxNano  atomic.Int64
	stopOnce    sync.Once
	stopCh      chan struct{}
	readerDone  chan struct{}
	writerDone  chan struct{}
}

func (a *serverAttach) close() {
	a.stopOnce.Do(func() {
		close(a.stopCh)
		_ = a.conn.Close()
	})
}

// Server keeps an upstream connection (remote KVM host -> guest vsock) alive across
// outer SSH disconnections and replays unacknowledged bytes on resume.
type Server struct {
	cfg      ServerConfig
	upstream net.Conn
	txBuf    *ByteRing

	mu                  sync.Mutex
	token               []byte
	tokenPinned         bool
	hasEverAttached     bool
	active              *serverAttach
	nextAttachID        uint64
	upstreamEOF         bool
	upstreamEOFOffset   uint64
	serverRxOffset      uint64
	clientEOF           bool
	clientEOFOffset     uint64
	upstreamWriteClosed bool
	closed              bool
	ttlTimer            *time.Timer

	upstreamWriteMu sync.Mutex

	txSpaceCh chan struct{}
	doneOnce  sync.Once
	doneCh    chan struct{}
}

// NewServer constructs a resumable relay server bound to upstream.
func NewServer(upstream net.Conn, cfg ServerConfig) *Server {
	cfg.normalize()
	s := &Server{
		cfg:       cfg,
		upstream:  upstream,
		txBuf:     NewByteRing(cfg.BufferSize),
		txSpaceCh: make(chan struct{}, 1),
		doneCh:    make(chan struct{}),
	}
	if cfg.Token != "" {
		s.token = []byte(cfg.Token)
		s.tokenPinned = true
	}
	return s
}

// Serve runs the relay until explicitly closed (TypeClose), upstream finishes and is
// fully acknowledged by the client, DisconnectTTL expires while detached, or ctx cancels.
// initialConn is optional (e.g. a parent-inherited socketpair FD for zero-race startup);
// listener accepts subsequent reconnection attachments.
func (s *Server) Serve(ctx context.Context, initialConn io.ReadWriteCloser, listener net.Listener) error {
	defer s.Shutdown()

	ctxDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			s.Shutdown()
		case <-s.doneCh:
		}
		close(ctxDone)
	}()
	defer func() {
		s.Shutdown()
		<-ctxDone
	}()

	// Start initial attach timeout so an orphaned relay cannot linger forever if
	// the initial Hello never arrives.
	s.mu.Lock()
	s.startTTLTimerLocked(s.cfg.InitialAttachTimeout)
	s.mu.Unlock()

	var wg sync.WaitGroup

	// Pump upstream -> bounded txBuf with backpressure.
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.pumpUpstreamRead()
	}()

	if initialConn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleIncoming(initialConn)
		}()
	}

	if listener != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			go func() {
				<-s.doneCh
				_ = listener.Close()
			}()
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					s.handleIncoming(c)
				}(conn)
			}
		}()
	}

	<-s.doneCh
	if listener != nil {
		_ = listener.Close()
	}
	wg.Wait()
	return nil
}

// Shutdown terminates the relay, closes the upstream vsock connection, and wakes all waiters.
func (s *Server) Shutdown() {
	s.doneOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.ttlTimer != nil {
			s.ttlTimer.Stop()
			s.ttlTimer = nil
		}
		prev := s.active
		s.active = nil
		s.mu.Unlock()

		if prev != nil {
			prev.close()
		}
		_ = s.upstream.Close()
		close(s.doneCh)
		signalChan(s.txSpaceCh)
	})
}

func (s *Server) startTTLTimerLocked(d time.Duration) {
	if s.closed {
		return
	}
	if s.ttlTimer != nil {
		s.ttlTimer.Stop()
	}
	s.ttlTimer = time.AfterFunc(d, func() {
		s.mu.Lock()
		stillDetached := s.active == nil && !s.closed
		s.mu.Unlock()
		if stillDetached {
			s.Shutdown()
		}
	})
}

func (s *Server) stopTTLTimerLocked() {
	if s.ttlTimer != nil {
		s.ttlTimer.Stop()
		s.ttlTimer = nil
	}
}

func (s *Server) pumpUpstreamRead() {
	buf := make([]byte, MaxChunkSize)
	for {
		// Enforce bounded memory via backpressure: stop reading upstream when txBuf is full.
		for {
			avail := s.txBuf.AvailableSpace()
			if avail > 0 {
				readLen := len(buf)
				if avail < readLen {
					readLen = avail
				}
				n, err := s.upstream.Read(buf[:readLen])
				if n > 0 {
					s.txBuf.Append(buf[:n])
					s.wakeActiveWriter()
				}
				if err != nil {
					s.mu.Lock()
					s.upstreamEOF = true
					s.upstreamEOFOffset = s.txBuf.End()
					active := s.active
					fullyDrained := active == nil && s.hasEverAttached && s.txBuf.Base() >= s.upstreamEOFOffset
					s.mu.Unlock()
					if active != nil {
						signalChan(active.writeWake)
					}
					if fullyDrained {
						s.Shutdown()
					}
					return
				}
				break
			}
			select {
			case <-s.doneCh:
				return
			case <-s.txSpaceCh:
			}
		}
	}
}

func (s *Server) wakeActiveWriter() {
	s.mu.Lock()
	active := s.active
	s.mu.Unlock()
	if active != nil {
		signalChan(active.writeWake)
	}
}

func (s *Server) handleIncoming(conn io.ReadWriteCloser) {
	// Bound handshake duration so a wedged half-open attachment never leaks a goroutine.
	hsDone := make(chan struct{})
	hsTimer := time.AfterFunc(15*time.Second, func() {
		_ = conn.Close()
	})
	clientRxOffset, tok, err := ReadHello(conn)
	hsTimer.Stop()
	close(hsDone)
	if err != nil {
		_ = conn.Close()
		return
	}

	// Authenticate token and check buffer range before touching any existing attachment.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = WriteHandshakeError(conn, "relay session closed")
		_ = conn.Close()
		return
	}
	if !s.tokenPinned {
		if clientRxOffset != 0 {
			s.mu.Unlock()
			_ = WriteHandshakeError(conn, "initial relay attach must start at offset 0")
			_ = conn.Close()
			return
		}
		s.token = append([]byte(nil), tok...)
		s.tokenPinned = true
	} else if subtle.ConstantTimeCompare(s.token, tok) != 1 {
		s.mu.Unlock()
		_ = WriteHandshakeError(conn, "invalid relay session token")
		_ = conn.Close()
		return
	}

	if !s.txBuf.CanResumeFrom(clientRxOffset) {
		base := s.txBuf.Base()
		end := s.txBuf.End()
		s.mu.Unlock()
		_ = WriteHandshakeError(conn, fmt.Sprintf("cannot resume from offset %d (buffered range [%d, %d])", clientRxOffset, base, end))
		_ = conn.Close()
		return
	}

	// Kick any stale active attachment so its reader/writer stop before we snapshot serverRxOffset.
	prev := s.active
	s.nextAttachID++
	myID := s.nextAttachID
	attach := &serverAttach{
		id:         myID,
		conn:       conn,
		sendCursor: clientRxOffset,
		writeWake:  make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		readerDone: make(chan struct{}),
		writerDone: make(chan struct{}),
	}
	attach.lastRxNano.Store(time.Now().UnixNano())
	s.active = attach
	s.hasEverAttached = true
	s.stopTTLTimerLocked()

	freed, _ := s.txBuf.Ack(clientRxOffset)
	s.mu.Unlock()

	if freed > 0 {
		signalChan(s.txSpaceCh)
	}
	if prev != nil {
		prev.close()
		<-prev.readerDone
		<-prev.writerDone
	}

	// Snapshot serverRxOffset under upstreamWriteMu so any in-flight upstream write from
	// prev has strictly completed before HelloAck is sent.
	s.upstreamWriteMu.Lock()
	s.mu.Lock()
	curRx := s.serverRxOffset
	stillActive := !s.closed && s.active == attach
	s.mu.Unlock()
	s.upstreamWriteMu.Unlock()

	if !stillActive {
		_ = conn.Close()
		close(attach.readerDone)
		close(attach.writerDone)
		return
	}

	if err := WriteHelloAck(conn, curRx); err != nil {
		s.detach(attach)
		close(attach.readerDone)
		close(attach.writerDone)
		return
	}

	go s.runAttachWriter(attach)
	s.runAttachReader(attach)
	<-attach.writerDone
	s.detach(attach)
}

func (s *Server) isActive(a *serverAttach) bool {
	s.mu.Lock()
	ok := !s.closed && s.active == a
	s.mu.Unlock()
	return ok
}

func (s *Server) detach(a *serverAttach) {
	a.close()
	s.mu.Lock()
	if s.active == a {
		s.active = nil
		if !s.closed {
			if s.upstreamEOF && s.txBuf.Base() >= s.upstreamEOFOffset {
				s.mu.Unlock()
				s.Shutdown()
				return
			}
			s.startTTLTimerLocked(s.cfg.DisconnectTTL)
		}
	}
	s.mu.Unlock()
}

func (s *Server) runAttachReader(a *serverAttach) {
	defer close(a.readerDone)
	defer a.close()

	for {
		f, err := ReadFrame(a.conn)
		if err != nil {
			return
		}
		a.lastRxNano.Store(time.Now().UnixNano())

		switch f.Type {
		case TypeData:
			if err := s.handleClientData(a, f.Offset, f.Payload); err != nil {
				return
			}

		case TypeAck:
			freed, err := s.txBuf.Ack(f.Offset)
			if err != nil {
				return
			}
			if freed > 0 {
				signalChan(s.txSpaceCh)
			}

		case TypePing:
			if freed, err := s.txBuf.Ack(f.Offset); err == nil && freed > 0 {
				signalChan(s.txSpaceCh)
			}
			a.pongPending.Store(true)
			signalChan(a.writeWake)

		case TypePong:
			if freed, err := s.txBuf.Ack(f.Offset); err == nil && freed > 0 {
				signalChan(s.txSpaceCh)
			}

		case TypeEOF:
			s.upstreamWriteMu.Lock()
			s.mu.Lock()
			s.clientEOF = true
			s.clientEOFOffset = f.Offset
			canHalfClose := !s.upstreamWriteClosed && s.serverRxOffset >= s.clientEOFOffset
			if canHalfClose {
				s.upstreamWriteClosed = true
			}
			s.mu.Unlock()
			if canHalfClose {
				if cw, ok := s.upstream.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
			}
			s.upstreamWriteMu.Unlock()

		case TypeClose:
			s.Shutdown()
			return

		case TypeError:
			s.Shutdown()
			return

		default:
			return
		}
	}
}

func (s *Server) handleClientData(a *serverAttach, offset uint64, payload []byte) error {
	s.upstreamWriteMu.Lock()
	defer s.upstreamWriteMu.Unlock()

	if !s.isActive(a) {
		return errors.New("attachment superseded")
	}

	s.mu.Lock()
	curRx := s.serverRxOffset
	s.mu.Unlock()

	end := offset + uint64(len(payload))
	if end <= curRx {
		// Pure duplicate from replay; re-ack so client can trim its buffer.
		a.ackPending.Store(true)
		signalChan(a.writeWake)
		return nil
	}
	if offset > curRx {
		// Stream gap — drop attachment so client resyncs cleanly from curRx.
		return fmt.Errorf("client stream gap: got offset %d, expected %d", offset, curRx)
	}
	if offset < curRx {
		payload = payload[curRx-offset:]
	}

	if err := writeAll(s.upstream, payload); err != nil {
		// Upstream closed/errored; upstreamReader will also observe EOF/error.
		return err
	}

	s.mu.Lock()
	s.serverRxOffset += uint64(len(payload))
	canHalfClose := s.clientEOF && !s.upstreamWriteClosed && s.serverRxOffset >= s.clientEOFOffset
	if canHalfClose {
		s.upstreamWriteClosed = true
	}
	s.mu.Unlock()

	if canHalfClose {
		if cw, ok := s.upstream.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}

	a.ackPending.Store(true)
	signalChan(a.writeWake)
	return nil
}

func (s *Server) runAttachWriter(a *serverAttach) {
	defer close(a.writerDone)
	defer a.close()

	pingTicker := time.NewTicker(s.cfg.PingInterval)
	defer pingTicker.Stop()

	eofSent := false

	// Immediately drain any buffered/replayed bytes on attach.
	signalChan(a.writeWake)

	for {
		// Drain pending frames before waiting.
		for {
			select {
			case <-a.stopCh:
				return
			case <-s.doneCh:
				return
			default:
			}

			sentAnything := false

			if a.pongPending.Swap(false) {
				s.mu.Lock()
				rx := s.serverRxOffset
				s.mu.Unlock()
				if err := WriteFrame(a.conn, Frame{Type: TypePong, Offset: rx}); err != nil {
					return
				}
				sentAnything = true
			}

			chunk, ok := s.txBuf.CopyFrom(a.sendCursor, MaxChunkSize)
			if !ok {
				return
			}
			if len(chunk) > 0 {
				if err := WriteFrame(a.conn, Frame{Type: TypeData, Offset: a.sendCursor, Payload: chunk}); err != nil {
					return
				}
				a.sendCursor += uint64(len(chunk))
				sentAnything = true
			}

			if a.ackPending.Swap(false) {
				s.mu.Lock()
				rx := s.serverRxOffset
				s.mu.Unlock()
				if err := WriteFrame(a.conn, Frame{Type: TypeAck, Offset: rx}); err != nil {
					return
				}
				sentAnything = true
			}

			if !eofSent {
				s.mu.Lock()
				upEOF := s.upstreamEOF
				upEOFOff := s.upstreamEOFOffset
				s.mu.Unlock()
				if upEOF && a.sendCursor >= upEOFOff {
					if err := WriteFrame(a.conn, Frame{Type: TypeEOF, Offset: upEOFOff}); err != nil {
						return
					}
					eofSent = true
					sentAnything = true
				}
			}

			if !sentAnything {
				break
			}
		}

		select {
		case <-a.stopCh:
			return
		case <-s.doneCh:
			return
		case <-a.writeWake:
		case <-pingTicker.C:
			lastRx := time.Unix(0, a.lastRxNano.Load())
			if time.Since(lastRx) > s.cfg.ReadTimeout {
				return
			}
			s.mu.Lock()
			rx := s.serverRxOffset
			s.mu.Unlock()
			if err := WriteFrame(a.conn, Frame{Type: TypePing, Offset: rx}); err != nil {
				return
			}
		}
	}
}
