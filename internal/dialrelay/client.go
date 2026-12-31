package dialrelay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// ErrorClassifier may optionally be implemented by transports returned from ConnectFunc
// to map post-close transport/process errors (e.g. remote stderr inspection) into
// ErrRelayUnsupported or ErrRelayGone.
type ErrorClassifier interface {
	ClassifyCloseError(err error) error
}

// ConnectFunc opens an outer transport stream to the remote relay.
// When resumed is false (attempt 0), Connect creates/attaches the initial relay.
// When resumed is true (attempt >= 1), Connect attaches to the existing remote relay.
// Returning ErrRelayUnsupported on attempt 0 triggers transparent fallback to legacy DialBridge.
// Returning ErrRelayGone stops reconnection immediately.
type ConnectFunc func(ctx context.Context, attempt int, resumed bool) (io.ReadWriteCloser, error)

// ClientConfig configures the local resumable dial client.
type ClientConfig struct {
	Token           string
	BufferSize      int
	RetryTTL        time.Duration
	PingInterval    time.Duration
	ReadTimeout     time.Duration
	InitialBackoff  time.Duration
	MaxBackoff      time.Duration
	Connect         ConnectFunc
	OnStatus        func(msg string)
}

func (c *ClientConfig) normalize() {
	if c.BufferSize <= 0 {
		c.BufferSize = DefaultBufferSize
	}
	if c.RetryTTL <= 0 {
		c.RetryTTL = DefaultDisconnectTTL
	}
	if c.PingInterval <= 0 {
		c.PingInterval = DefaultPingInterval
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = DefaultReadTimeout
	}
	if c.InitialBackoff <= 0 {
		c.InitialBackoff = 500 * time.Millisecond
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = 5 * time.Second
	}
}

// Client bridges local stdin/stdout (inner OpenSSH ProxyCommand) across one or more
// reconnectable outer transports to a remote dialrelay.Server.
type Client struct {
	cfg   ClientConfig
	txBuf *ByteRing

	mu             sync.Mutex
	stdinEOF       bool
	stdinEOFOffset uint64
	clientRxOffset uint64
	remoteEOF      bool
	remoteEOFOff   uint64

	stdoutWriteMu sync.Mutex
	txSpaceCh     chan struct{}
	txDataCh      chan struct{}
	doneCh        chan struct{}
	doneOnce      sync.Once
}

// NewClient constructs a resumable dial client.
func NewClient(cfg ClientConfig) (*Client, error) {
	cfg.normalize()
	if cfg.Connect == nil {
		return nil, errors.New("dialrelay.Client requires Connect callback")
	}
	if len(cfg.Token) < MinTokenLen || len(cfg.Token) > MaxTokenLen {
		return nil, fmt.Errorf("invalid dialrelay token length %d", len(cfg.Token))
	}
	return &Client{
		cfg:       cfg,
		txBuf:     NewByteRing(cfg.BufferSize),
		txSpaceCh: make(chan struct{}, 1),
		txDataCh:  make(chan struct{}, 1),
		doneCh:    make(chan struct{}),
	}, nil
}

func (c *Client) shutdown() {
	c.doneOnce.Do(func() {
		close(c.doneCh)
		signalChan(c.txSpaceCh)
		signalChan(c.txDataCh)
	})
}

func (c *Client) emitStatus(msg string) {
	if c.cfg.OnStatus != nil && msg != "" {
		c.cfg.OnStatus(msg)
	}
}

// Run executes the resumable dial session until remote EOF is fully delivered to stdout,
// local stdout closes, RetryTTL expires after an outage, or ctx is canceled.
func (c *Client) Run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	defer c.shutdown()

	// Start reading local stdin only AFTER the initial handshake succeeds, so that
	// if attempt 0 returns ErrRelayUnsupported (older remote binary), ZERO bytes have
	// been consumed from stdin and legacy DialBridge can run transparently!
	var stdinStarted bool
	startStdinReader := func() {
		if stdinStarted || stdin == nil {
			return
		}
		stdinStarted = true
		go c.pumpStdinRead(stdin)
	}

	established := false
	attempt := 0
	var disconnectDeadline time.Time
	notifiedDrop := false
	backoff := c.cfg.InitialBackoff

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if established {
			if disconnectDeadline.IsZero() {
				disconnectDeadline = time.Now().Add(c.cfg.RetryTTL)
			}
			if time.Now().After(disconnectDeadline) {
				return fmt.Errorf("remote connection lost and could not reconnect within %s", c.cfg.RetryTTL.Round(time.Second))
			}
		}

		conn, err := c.cfg.Connect(ctx, attempt, established)
		attempt++
		if err != nil {
			if errors.Is(err, ErrRelayUnsupported) && !established {
				return ErrRelayUnsupported
			}
			if errors.Is(err, ErrRelayGone) {
				return err
			}
			if !established {
				// Fail fast when initial connection cannot be established.
				return err
			}
			if err := c.sleepBackoff(ctx, backoff, disconnectDeadline); err != nil {
				return err
			}
			backoff = nextBackoff(backoff, c.cfg.MaxBackoff)
			continue
		}

		c.mu.Lock()
		curClientRx := c.clientRxOffset
		c.mu.Unlock()

		// Perform OSR1 handshake with bounded timeout and ctx cancellation.
		hsDone := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				_ = conn.Close()
			case <-hsDone:
			}
		}()
		hsTimer := time.AfterFunc(15*time.Second, func() {
			_ = conn.Close()
		})
		hsErr := WriteHello(conn, curClientRx, []byte(c.cfg.Token))
		var serverRx uint64
		var remoteFatal string
		if hsErr == nil {
			serverRx, remoteFatal, hsErr = ReadHelloAck(conn)
		}
		hsTimer.Stop()
		close(hsDone)

		if hsErr != nil {
			_ = conn.Close()
			if ec, ok := conn.(ErrorClassifier); ok {
				hsErr = ec.ClassifyCloseError(hsErr)
			}
			if remoteFatal != "" {
				return fmt.Errorf("remote relay error: %s", remoteFatal)
			}
			if errors.Is(hsErr, ErrRelayUnsupported) && !established {
				return ErrRelayUnsupported
			}
			if errors.Is(hsErr, ErrRelayGone) {
				return ErrRelayGone
			}
			if !established {
				return hsErr
			}
			if err := c.sleepBackoff(ctx, backoff, disconnectDeadline); err != nil {
				return err
			}
			backoff = nextBackoff(backoff, c.cfg.MaxBackoff)
			continue
		}

		// Handshake succeeded!
		if !established {
			established = true
			startStdinReader()
		} else if notifiedDrop {
			c.emitStatus("[overstand] notice: remote connection restored.")
			notifiedDrop = false
		}
		disconnectDeadline = time.Time{}
		backoff = c.cfg.InitialBackoff

		if !c.txBuf.CanResumeFrom(serverRx) {
			_ = WriteFrame(conn, Frame{Type: TypeClose})
			_ = conn.Close()
			return fmt.Errorf("remote relay ack offset %d out of local buffer range [%d, %d]", serverRx, c.txBuf.Base(), c.txBuf.End())
		}
		if freed, err := c.txBuf.Ack(serverRx); err == nil && freed > 0 {
			signalChan(c.txSpaceCh)
		}

		outcome, runErr := c.runAttached(ctx, conn, serverRx, stdout)
		_ = conn.Close()

		switch outcome {
		case attachDoneClean:
			return nil
		case attachDoneFatal:
			return runErr
		case attachDropped:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !notifiedDrop {
				c.emitStatus(fmt.Sprintf("[overstand] notice: remote connection interrupted; reconnecting (up to %s)...", c.cfg.RetryTTL.Round(time.Second)))
				notifiedDrop = true
			}
			disconnectDeadline = time.Now().Add(c.cfg.RetryTTL)
			if err := c.sleepBackoff(ctx, backoff, disconnectDeadline); err != nil {
				return err
			}
			backoff = nextBackoff(backoff, c.cfg.MaxBackoff)
		}
	}
}

type attachOutcome int

const (
	attachDropped attachOutcome = iota
	attachDoneClean
	attachDoneFatal
)

func (c *Client) sleepBackoff(ctx context.Context, d time.Duration, deadline time.Time) error {
	rem := time.Until(deadline)
	if rem <= 0 {
		return fmt.Errorf("remote connection lost and could not reconnect within %s", c.cfg.RetryTTL.Round(time.Second))
	}
	if d > rem {
		d = rem
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func nextBackoff(cur, max time.Duration) time.Duration {
	n := cur * 2
	if n > max {
		return max
	}
	return n
}

func (c *Client) pumpStdinRead(stdin io.Reader) {
	buf := make([]byte, MaxChunkSize)
	for {
		for {
			avail := c.txBuf.AvailableSpace()
			if avail > 0 {
				readLen := len(buf)
				if avail < readLen {
					readLen = avail
				}
				n, err := stdin.Read(buf[:readLen])
				if n > 0 {
					c.txBuf.Append(buf[:n])
					signalChan(c.txDataCh)
				}
				if err != nil {
					c.mu.Lock()
					c.stdinEOF = true
					c.stdinEOFOffset = c.txBuf.End()
					c.mu.Unlock()
					signalChan(c.txDataCh)
					return
				}
				break
			}
			select {
			case <-c.doneCh:
				return
			case <-c.txSpaceCh:
			}
		}
	}
}

func (c *Client) runAttached(ctx context.Context, conn io.ReadWriteCloser, startSendCursor uint64, stdout io.Writer) (attachOutcome, error) {
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(stopCh)
		})
	}

	writeWake := make(chan struct{}, 1)
	var connWriteMu sync.Mutex
	safeWriteFrame := func(f Frame) error {
		connWriteMu.Lock()
		defer connWriteMu.Unlock()
		return WriteFrame(conn, f)
	}
	var pongPending atomic.Bool
	var ackPending atomic.Bool
	var lastRxNano atomic.Int64
	lastRxNano.Store(time.Now().UnixNano())

	// Forward client txDataCh notifications into this attachment's writeWake.
	fwdDone := make(chan struct{})
	go func() {
		defer close(fwdDone)
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				_ = safeWriteFrame(Frame{Type: TypeClose})
				_ = conn.Close()
				stop()
				return
			case <-c.txDataCh:
				signalChan(writeWake)
			}
		}
	}()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer func() {
			stop()
			_ = conn.Close()
		}()

		sendCursor := startSendCursor
		eofSent := false
		pingTicker := time.NewTicker(c.cfg.PingInterval)
		defer pingTicker.Stop()

		// Kick off replay immediately if any bytes are buffered in txBuf.
		signalChan(writeWake)

		for {
			for {
				select {
				case <-stopCh:
					return
				default:
				}

				sentAnything := false

				if pongPending.Swap(false) {
					c.mu.Lock()
					rx := c.clientRxOffset
					c.mu.Unlock()
					if err := safeWriteFrame(Frame{Type: TypePong, Offset: rx}); err != nil {
						return
					}
					sentAnything = true
				}

				chunk, ok := c.txBuf.CopyFrom(sendCursor, MaxChunkSize)
				if !ok {
					return
				}
				if len(chunk) > 0 {
					if err := safeWriteFrame(Frame{Type: TypeData, Offset: sendCursor, Payload: chunk}); err != nil {
						return
					}
					sendCursor += uint64(len(chunk))
					sentAnything = true
				}

				if ackPending.Swap(false) {
					c.mu.Lock()
					rx := c.clientRxOffset
					c.mu.Unlock()
					if err := safeWriteFrame(Frame{Type: TypeAck, Offset: rx}); err != nil {
						return
					}
					sentAnything = true
				}

				if !eofSent {
					c.mu.Lock()
					sEOF := c.stdinEOF
					sEOFOff := c.stdinEOFOffset
					c.mu.Unlock()
					if sEOF && sendCursor >= sEOFOff {
						if err := safeWriteFrame(Frame{Type: TypeEOF, Offset: sEOFOff}); err != nil {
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
			case <-stopCh:
				return
			case <-writeWake:
			case <-pingTicker.C:
				lastRx := time.Unix(0, lastRxNano.Load())
				if time.Since(lastRx) > c.cfg.ReadTimeout {
					return
				}
				c.mu.Lock()
				rx := c.clientRxOffset
				c.mu.Unlock()
				if err := safeWriteFrame(Frame{Type: TypePing, Offset: rx}); err != nil {
					return
				}
			}
		}
	}()

	outcome := attachDropped
	var fatalErr error

	for {
		f, err := ReadFrame(conn)
		if err != nil {
			break
		}
		lastRxNano.Store(time.Now().UnixNano())

		switch f.Type {
		case TypeData:
			done, gap, writeErr := c.handleServerData(f.Offset, f.Payload, stdout)
			if gap {
				// Transport desync: drop this attachment and reconnect to resync from clientRxOffset.
				goto finish
			}
			if writeErr != nil {
				// Local stdout (inner ssh) closed/broken -> tear down remote relay cleanly.
				_ = safeWriteFrame(Frame{Type: TypeClose})
				outcome = attachDoneClean
				goto finish
			}
			ackPending.Store(true)
			signalChan(writeWake)
			if done {
				c.mu.Lock()
				rx := c.clientRxOffset
				c.mu.Unlock()
				_ = safeWriteFrame(Frame{Type: TypeAck, Offset: rx})
				_ = safeWriteFrame(Frame{Type: TypeClose})
				outcome = attachDoneClean
				goto finish
			}

		case TypeAck:
			freed, err := c.txBuf.Ack(f.Offset)
			if err != nil {
				goto finish
			}
			if freed > 0 {
				signalChan(c.txSpaceCh)
			}

		case TypePing:
			if freed, err := c.txBuf.Ack(f.Offset); err == nil && freed > 0 {
				signalChan(c.txSpaceCh)
			}
			pongPending.Store(true)
			signalChan(writeWake)

		case TypePong:
			if freed, err := c.txBuf.Ack(f.Offset); err == nil && freed > 0 {
				signalChan(c.txSpaceCh)
			}

		case TypeEOF:
			c.mu.Lock()
			c.remoteEOF = true
			c.remoteEOFOff = f.Offset
			done := c.clientRxOffset >= c.remoteEOFOff
			rx := c.clientRxOffset
			c.mu.Unlock()
			if done {
				_ = safeWriteFrame(Frame{Type: TypeAck, Offset: rx})
				_ = safeWriteFrame(Frame{Type: TypeClose})
				outcome = attachDoneClean
				goto finish
			}

		case TypeClose:
			outcome = attachDoneClean
			goto finish

		case TypeError:
			msg := string(f.Payload)
			if msg == "" {
				msg = "remote relay error"
			}
			outcome = attachDoneFatal
			fatalErr = errors.New(msg)
			goto finish

		default:
			goto finish
		}
	}

finish:
	stop()
	_ = conn.Close()
	<-writerDone
	<-fwdDone
	return outcome, fatalErr
}

func (c *Client) handleServerData(offset uint64, payload []byte, stdout io.Writer) (done bool, gap bool, err error) {
	c.stdoutWriteMu.Lock()
	defer c.stdoutWriteMu.Unlock()

	c.mu.Lock()
	curRx := c.clientRxOffset
	c.mu.Unlock()

	end := offset + uint64(len(payload))
	if end <= curRx {
		c.mu.Lock()
		done = c.remoteEOF && c.clientRxOffset >= c.remoteEOFOff
		c.mu.Unlock()
		return done, false, nil
	}
	if offset > curRx {
		return false, true, fmt.Errorf("server stream gap: got offset %d, expected %d", offset, curRx)
	}
	if offset < curRx {
		payload = payload[curRx-offset:]
	}

	if stdout != nil && len(payload) > 0 {
		if err := writeAll(stdout, payload); err != nil {
			return false, false, err
		}
	}

	c.mu.Lock()
	c.clientRxOffset += uint64(len(payload))
	done = c.remoteEOF && c.clientRxOffset >= c.remoteEOFOff
	c.mu.Unlock()
	return done, false, nil
}
