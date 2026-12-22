package netstack

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bettermultiply/overstand/internal/vsock"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultNICID       tcpip.NICID = 1
	defaultTCPWinSize              = 256 * 1024
	defaultMaxInFlight             = 1024
	udpIdleTimeout                 = 60 * time.Second
)

// Config customizes the host-side user-space IPv4 network stack.
type Config struct {
	MTU         uint32
	GatewayIP   string
	DNSUpstream []string // e.g. ["8.8.8.8:53"]; auto-detected from /etc/resolv.conf when empty
	DialTCP     func(ctx context.Context, network, addr string) (net.Conn, error)
	DialUDP     func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Stack is a pure-Go, rootless user-space IPv4 router (TCP, UDP, DNS, ICMP)
// backed by gVisor netstack.
type Stack struct {
	s       *stack.Stack
	ep      *channel.Endpoint
	cfg     Config
	gwAddr  tcpip.Address
	dnsList []string

	closeOnce sync.Once
	closed    chan struct{}
}

// New creates and initializes a user-space IPv4 network stack ready to bridge
// framed IPv4 packets from a guest TUN interface.
func New(cfg Config) (*Stack, error) {
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.GatewayIP == "" {
		cfg.GatewayIP = GatewayIP
	}
	if cfg.DialTCP == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		cfg.DialTCP = d.DialContext
	}
	if cfg.DialUDP == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		cfg.DialUDP = d.DialContext
	}

	dnsList := cfg.DNSUpstream
	if len(dnsList) == 0 {
		dnsList = DiscoverHostDNS("/etc/resolv.conf")
	}

	gwParsed, err := netip.ParseAddr(cfg.GatewayIP)
	if err != nil || !gwParsed.Is4() {
		return nil, fmt.Errorf("invalid gateway IPv4 %q", cfg.GatewayIP)
	}
	gwBytes := gwParsed.As4()
	gwAddr := tcpip.AddrFrom4(gwBytes)

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})

	ep := channel.New(512, cfg.MTU, "")
	if tcpipErr := s.CreateNIC(defaultNICID, ep); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("create netstack NIC: %v", tcpipErr)
	}

	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   gwAddr,
			PrefixLen: 24,
		},
	}
	if tcpipErr := s.AddProtocolAddress(defaultNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("add gateway address: %v", tcpipErr)
	}

	// Accept packets addressed to any external IPv4 destination (NAT/routing).
	if tcpipErr := s.SetPromiscuousMode(defaultNICID, true); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("set promiscuous mode: %v", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(defaultNICID, true); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("set spoofing: %v", tcpipErr)
	}

	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         defaultNICID,
		},
	})

	ns := &Stack{
		s:       s,
		ep:      ep,
		cfg:     cfg,
		gwAddr:  gwAddr,
		dnsList: dnsList,
		closed:  make(chan struct{}),
	}

	tcpFwd := tcp.NewForwarder(s, defaultTCPWinSize, defaultMaxInFlight, ns.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, ns.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return ns, nil
}

// Close shuts down the netstack and releases all endpoints.
func (n *Stack) Close() {
	n.closeOnce.Do(func() {
		close(n.closed)
		n.ep.Close()
		n.s.Close()
	})
}

// Bridge pumps length-prefixed IPv4 packets bidirectionally between rw and the netstack
// until ctx is canceled, rw hits EOF/error, or Close is called.
func (n *Stack) Bridge(ctx context.Context, rw io.ReadWriteCloser) error {
	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)

	// Guest -> Host netstack
	go func() {
		buf := make([]byte, MaxPacketSize)
		for {
			pktBytes, err := ReadPacket(rw, buf)
			if err != nil {
				errCh <- err
				return
			}
			// Copy payload because buf is reused across reads.
			copied := make([]byte, len(pktBytes))
			copy(copied, pktBytes)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(copied),
			})
			n.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()

	// Host netstack -> Guest
	go func() {
		for {
			pkt := n.ep.ReadContext(bridgeCtx)
			if pkt == nil {
				errCh <- bridgeCtx.Err()
				return
			}
			view := pkt.ToView()
			raw := view.AsSlice()
			err := WritePacket(rw, raw)
			view.Release()
			pkt.DecRef()
			if err != nil {
				errCh <- err
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = rw.Close()
		return ctx.Err()
	case <-n.closed:
		_ = rw.Close()
		return nil
	case err := <-errCh:
		cancel()
		_ = rw.Close()
		if err == io.EOF {
			return nil
		}
		return err
	}
}

func (n *Stack) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP := id.LocalAddress
	dstPort := id.LocalPort

	targetHost := dstIP.String()
	// Allow guest to reach host loopback services via the gateway IP (10.0.2.2 / host.overstand).
	if dstIP == n.gwAddr {
		targetHost = "127.0.0.1"
	}
	targetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", dstPort))

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	upstream, err := n.cfg.DialTCP(dialCtx, "tcp", targetAddr)
	cancel()
	if err != nil {
		r.Complete(true) // send RST
		return
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		_ = upstream.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)

	guestConn := gonet.NewTCPConn(&wq, ep)
	go vsock.ProxyConns(guestConn, upstream)
}

func (n *Stack) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	dstIP := id.LocalAddress
	dstPort := id.LocalPort

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return
	}
	guestConn := gonet.NewUDPConn(&wq, ep)

	// Intercept DNS queries directed at the gateway (10.0.2.2:53).
	if dstIP == n.gwAddr && dstPort == 53 {
		go n.proxyDNS(guestConn)
		return
	}

	targetHost := dstIP.String()
	if dstIP == n.gwAddr {
		targetHost = "127.0.0.1"
	}
	targetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", dstPort))
	go n.proxyUDP(guestConn, targetAddr)
}

func (n *Stack) proxyDNS(guestConn *gonet.UDPConn) {
	defer guestConn.Close()
	buf := make([]byte, 4096)

	for {
		_ = guestConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		nr, err := guestConn.Read(buf)
		if err != nil {
			return
		}
		query := buf[:nr]

		resp, err := n.forwardDNSQuery(query)
		if err != nil {
			continue
		}
		_, _ = guestConn.Write(resp)
	}
}

func (n *Stack) forwardDNSQuery(query []byte) ([]byte, error) {
	var lastErr error
	for _, server := range n.dnsList {
		dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		up, err := n.cfg.DialUDP(dialCtx, "udp", server)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		_ = up.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := up.Write(query); err != nil {
			_ = up.Close()
			lastErr = err
			continue
		}
		resp := make([]byte, 4096)
		nr, err := up.Read(resp)
		_ = up.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return resp[:nr], nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream DNS servers configured")
	}
	return nil, lastErr
}

func (n *Stack) proxyUDP(guestConn *gonet.UDPConn, targetAddr string) {
	defer guestConn.Close()
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	up, err := n.cfg.DialUDP(dialCtx, "udp", targetAddr)
	cancel()
	if err != nil {
		return
	}
	defer up.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = up.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			nr, err := up.Read(buf)
			if err != nil {
				return
			}
			if _, err := guestConn.Write(buf[:nr]); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = guestConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		nr, err := guestConn.Read(buf)
		if err != nil {
			break
		}
		if _, err := up.Write(buf[:nr]); err != nil {
			break
		}
	}
	_ = up.Close()
	<-done
}

// DiscoverHostDNS parses nameserver entries from resolvConfPath, falling back to
// well-known public resolvers if none are found.
func DiscoverHostDNS(resolvConfPath string) []string {
	var servers []string
	seen := make(map[string]bool)

	if f, err := os.Open(resolvConfPath); err == nil {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				ip := net.ParseIP(fields[1])
				if ip == nil {
					continue
				}
				addr := net.JoinHostPort(ip.String(), "53")
				if !seen[addr] {
					seen[addr] = true
					servers = append(servers, addr)
				}
			}
		}
		_ = f.Close()
	}

	for _, fallback := range []string{"8.8.8.8:53", "1.1.1.1:53"} {
		if !seen[fallback] {
			seen[fallback] = true
			servers = append(servers, fallback)
		}
	}
	return servers
}
