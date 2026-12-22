package netstack

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bettermultiply/overstand/internal/vsock"
)

// PortMapping describes a host-to-guest TCP port forward (e.g. -p 8080:80).
type PortMapping struct {
	HostIP    string `json:"host_ip"`
	HostPort  int    `json:"host_port"`
	GuestPort int    `json:"guest_port"`
}

// String renders the canonical [hostIP:]hostPort:guestPort notation.
func (p PortMapping) String() string {
	ip := p.HostIP
	if ip == "" {
		ip = "127.0.0.1"
	}
	if ip == "127.0.0.1" {
		return fmt.Sprintf("%d:%d", p.HostPort, p.GuestPort)
	}
	return fmt.Sprintf("%s:%d:%d", ip, p.HostPort, p.GuestPort)
}

// ListenAddr returns the host TCP bind address (e.g. "127.0.0.1:8080").
func (p PortMapping) ListenAddr() string {
	ip := p.HostIP
	if ip == "" {
		ip = "127.0.0.1"
	}
	return net.JoinHostPort(ip, strconv.Itoa(p.HostPort))
}

// ParsePortMapping parses specs like "8080", "8080:80", or "127.0.0.1:8080:80".
func ParsePortMapping(spec string) (PortMapping, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return PortMapping{}, fmt.Errorf("empty port mapping")
	}

	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 1:
		p, err := parsePortNum(parts[0])
		if err != nil {
			return PortMapping{}, fmt.Errorf("invalid port %q: %w", spec, err)
		}
		return PortMapping{HostIP: "127.0.0.1", HostPort: p, GuestPort: p}, nil
	case 2:
		hp, err := parsePortNum(parts[0])
		if err != nil {
			return PortMapping{}, fmt.Errorf("invalid host port in %q: %w", spec, err)
		}
		gp, err := parsePortNum(parts[1])
		if err != nil {
			return PortMapping{}, fmt.Errorf("invalid guest port in %q: %w", spec, err)
		}
		return PortMapping{HostIP: "127.0.0.1", HostPort: hp, GuestPort: gp}, nil
	case 3:
		hostIP := strings.TrimSpace(parts[0])
		if hostIP == "" {
			hostIP = "127.0.0.1"
		} else if net.ParseIP(hostIP) == nil {
			return PortMapping{}, fmt.Errorf("invalid host IP %q in %q", hostIP, spec)
		}
		hp, err := parsePortNum(parts[1])
		if err != nil {
			return PortMapping{}, fmt.Errorf("invalid host port in %q: %w", spec, err)
		}
		gp, err := parsePortNum(parts[2])
		if err != nil {
			return PortMapping{}, fmt.Errorf("invalid guest port in %q: %w", spec, err)
		}
		return PortMapping{HostIP: hostIP, HostPort: hp, GuestPort: gp}, nil
	default:
		return PortMapping{}, fmt.Errorf("invalid port mapping %q (use [hostIP:]hostPort:guestPort)", spec)
	}
}

func parsePortNum(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port must be 1..65535")
	}
	return n, nil
}

// ForwardDialFunc opens a stream to the guest's port-forward listener (vsock port 2224).
type ForwardDialFunc func(ctx context.Context) (net.Conn, error)

// StartPortForwarders starts TCP listeners on the host for each mapping and proxies
// accepted connections to guest 127.0.0.1:<guestPort> over the guest forwarder stream.
func StartPortForwarders(
	ctx context.Context,
	mappings []PortMapping,
	dialGuest ForwardDialFunc,
) ([]net.Listener, func(), error) {
	if len(mappings) == 0 {
		return nil, func() {}, nil
	}

	listeners := make([]net.Listener, 0, len(mappings))
	var wg sync.WaitGroup
	fwdCtx, cancel := context.WithCancel(ctx)

	cleanup := func() {
		cancel()
		for _, ln := range listeners {
			_ = ln.Close()
		}
		wg.Wait()
	}

	for _, m := range mappings {
		ln, err := net.Listen("tcp", m.ListenAddr())
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("listen %s for port forward %s: %w", m.ListenAddr(), m.String(), err)
		}
		listeners = append(listeners, ln)

		mapping := m
		wg.Add(1)
		go func(l net.Listener) {
			defer wg.Done()
			for {
				clientConn, err := l.Accept()
				if err != nil {
					if fwdCtx.Err() != nil {
						return
					}
					return
				}
				go handleForwardedConn(fwdCtx, clientConn, mapping.GuestPort, dialGuest)
			}
		}(ln)
	}

	go func() {
		<-fwdCtx.Done()
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()

	return listeners, cleanup, nil
}

func handleForwardedConn(ctx context.Context, clientConn net.Conn, guestPort int, dialGuest ForwardDialFunc) {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	guestConn, err := dialGuest(dialCtx)
	cancel()
	if err != nil {
		_ = clientConn.Close()
		return
	}

	target := fmt.Sprintf("127.0.0.1:%d", guestPort)
	_ = guestConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(guestConn, "DIAL "+target+"\n"); err != nil {
		_ = guestConn.Close()
		_ = clientConn.Close()
		return
	}

	line, err := readLineUnbuffered(guestConn, 256)
	if err != nil || strings.TrimSpace(line) != "OK" {
		_ = guestConn.Close()
		_ = clientConn.Close()
		return
	}
	_ = guestConn.SetDeadline(time.Time{})

	vsock.ProxyConns(clientConn, guestConn)
}

func readLineUnbuffered(r io.Reader, maxLen int) (string, error) {
	buf := make([]byte, 0, 32)
	var b [1]byte
	for len(buf) < maxLen {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimRight(string(buf), "\r"), nil
		}
		buf = append(buf, b[0])
	}
	return "", fmt.Errorf("line exceeded %d bytes", maxLen)
}

type deadlineSetter interface {
	SetDeadline(time.Time) error
}

// ServeForwardStream handles one accepted guest-side port-forward stream:
// reads "DIAL <host>:<port>\n", dials tcp locally, replies "OK\n" or "ERR ...\n", and proxies.
func ServeForwardStream(stream io.ReadWriteCloser) {
	if ds, ok := stream.(deadlineSetter); ok {
		_ = ds.SetDeadline(time.Now().Add(5 * time.Second))
	}
	reader := bufio.NewReader(stream)
	line, err := reader.ReadString('\n')
	if err != nil {
		_ = stream.Close()
		return
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "DIAL ") {
		_, _ = io.WriteString(stream, "ERR invalid command\n")
		_ = stream.Close()
		return
	}
	target := strings.TrimSpace(strings.TrimPrefix(line, "DIAL "))
	localConn, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		_, _ = io.WriteString(stream, "ERR "+err.Error()+"\n")
		_ = stream.Close()
		return
	}
	if _, err := io.WriteString(stream, "OK\n"); err != nil {
		_ = localConn.Close()
		_ = stream.Close()
		return
	}
	if ds, ok := stream.(deadlineSetter); ok {
		_ = ds.SetDeadline(time.Time{})
	}

	if buffered := reader.Buffered(); buffered > 0 {
		if _, err := io.CopyN(localConn, reader, int64(buffered)); err != nil {
			_ = localConn.Close()
			_ = stream.Close()
			return
		}
	}
	vsock.ProxyConns(stream, localConn)
}
