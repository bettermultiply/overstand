package netstack

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestFramingRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	pkt1 := []byte{0x45, 0x00, 0x00, 0x1c, 0xaa, 0xbb}
	pkt2 := bytes.Repeat([]byte{0x7f}, 1400)

	if err := WritePacket(&buf, pkt1); err != nil {
		t.Fatalf("WritePacket 1: %v", err)
	}
	if err := WritePacket(&buf, pkt2); err != nil {
		t.Fatalf("WritePacket 2: %v", err)
	}

	readBuf := make([]byte, MaxPacketSize)
	got1, err := ReadPacket(&buf, readBuf)
	if err != nil || !bytes.Equal(got1, pkt1) {
		t.Fatalf("ReadPacket 1: got %x, err=%v", got1, err)
	}
	got2, err := ReadPacket(&buf, readBuf)
	if err != nil || !bytes.Equal(got2, pkt2) {
		t.Fatalf("ReadPacket 2: len=%d, err=%v", len(got2), err)
	}

	if err := WritePacket(&buf, nil); err == nil {
		t.Fatal("expected error for empty packet")
	}
}

func TestParsePortMapping(t *testing.T) {
	cases := []struct {
		in      string
		wantStr string
		wantErr bool
	}{
		{"8080", "8080:8080", false},
		{"8080:80", "8080:80", false},
		{"127.0.0.1:8080:80", "8080:80", false},
		{"0.0.0.0:9000:3000", "0.0.0.0:9000:3000", false},
		{"", "", true},
		{"0:80", "", true},
		{"99999:80", "", true},
		{"not-an-ip:80:80", "", true},
		{"1:2:3:4", "", true},
	}
	for _, tc := range cases {
		m, err := ParsePortMapping(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParsePortMapping(%q): expected error, got %+v", tc.in, m)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParsePortMapping(%q): unexpected error: %v", tc.in, err)
		}
		if got := m.String(); got != tc.wantStr {
			t.Fatalf("ParsePortMapping(%q).String() = %q, want %q", tc.in, got, tc.wantStr)
		}
	}
}

func TestDiscoverHostDNS(t *testing.T) {
	tmp := t.TempDir()
	resolv := filepath.Join(tmp, "resolv.conf")
	content := "# comment\nnameserver 192.168.1.1\nnameserver 192.168.1.1\nnameserver invalid\n"
	if err := os.WriteFile(resolv, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := DiscoverHostDNS(resolv)
	if len(got) < 3 || got[0] != "192.168.1.1:53" || got[1] != "8.8.8.8:53" || got[2] != "1.1.1.1:53" {
		t.Fatalf("unexpected DNS list: %v", got)
	}
}

// buildMockGuestStack creates a second gVisor stack representing the Linux guest's eth0 (10.0.2.15/24)
// bridged over guestConn with our exact length-prefixed framing.
func buildMockGuestStack(t *testing.T, ctx context.Context, guestConn net.Conn) *stack.Stack {
	t.Helper()
	gs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(256, DefaultMTU, "")
	if err := gs.CreateNIC(1, ep); err != nil {
		t.Fatalf("guest CreateNIC: %v", err)
	}
	guestIP := netip.MustParseAddr(GuestIP).As4()
	if err := gs.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(guestIP),
			PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("guest AddProtocolAddress: %v", err)
	}
	gs.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	// Guest stack -> host pipe
	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			err := WritePacket(guestConn, view.AsSlice())
			view.Release()
			pkt.DecRef()
			if err != nil {
				return
			}
		}
	}()
	// Host pipe -> guest stack
	go func() {
		buf := make([]byte, MaxPacketSize)
		for {
			raw, err := ReadPacket(guestConn, buf)
			if err != nil {
				return
			}
			cp := make([]byte, len(raw))
			copy(cp, raw)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(cp)})
			ep.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()

	t.Cleanup(func() {
		ep.Close()
		gs.Close()
	})
	return gs
}

func TestStackEndToEndTCPAndUDP(t *testing.T) {
	// 1. Real HTTP server on host 127.0.0.1
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "hello-from-host:%s", r.URL.Path)
	}))
	defer httpSrv.Close()
	httpPort := httpSrv.Listener.Addr().(*net.TCPAddr).Port

	// 2. Real UDP mock DNS server on host 127.0.0.1
	dnsConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := dnsConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte("DNS-OK:"), buf[:n]...)
			_, _ = dnsConn.WriteToUDP(reply, addr)
		}
	}()

	// 3. Spin up host netstack bridged to a mock guest stack over net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hostPipe, guestPipe := net.Pipe()
	ns, err := New(Config{
		DNSUpstream: []string{dnsConn.LocalAddr().String()},
	})
	if err != nil {
		t.Fatalf("netstack.New: %v", err)
	}
	defer ns.Close()

	go func() {
		_ = ns.Bridge(ctx, hostPipe)
	}()

	guestStack := buildMockGuestStack(t, ctx, guestPipe)

	// 4. Guest dials host HTTP server via gateway IP 10.0.2.2:<httpPort>
	gwAddr := tcpip.AddrFrom4(netip.MustParseAddr(GatewayIP).As4())
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return gonet.DialContextTCP(dctx, guestStack, tcpip.FullAddress{
					NIC:  1,
					Addr: gwAddr,
					Port: uint16(httpPort),
				}, ipv4.ProtocolNumber)
			},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := httpClient.Get("http://host.overstand/ping")
	if err != nil {
		t.Fatalf("guest HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-from-host:/ping" {
		t.Fatalf("unexpected HTTP response: %d %q", resp.StatusCode, string(body))
	}

	// 5. Guest sends UDP DNS query to 10.0.2.2:53 and receives reply from host mock DNS
	udpConn, err := gonet.DialUDP(guestStack, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: gwAddr,
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest DialUDP: %v", err)
	}
	defer udpConn.Close()

	_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := udpConn.Write([]byte("example.com")); err != nil {
		t.Fatalf("guest UDP write: %v", err)
	}
	respBuf := make([]byte, 256)
	n, err := udpConn.Read(respBuf)
	if err != nil {
		t.Fatalf("guest UDP read: %v", err)
	}
	if got := string(respBuf[:n]); got != "DNS-OK:example.com" {
		t.Fatalf("unexpected DNS response %q", got)
	}
}

func TestPortForwarderEndToEnd(t *testing.T) {
	// Target TCP echo server representing a service inside the guest (127.0.0.1:<guestPort>).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	guestPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err == nil {
					_, _ = conn.Write([]byte("ECHO:" + strings.TrimSpace(string(buf[:n]))))
				}
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// dialGuest simulates connecting to guest vsock port 2224 served by ServeForwardStream.
	dialGuest := func(_ context.Context) (net.Conn, error) {
		clientEnd, serverEnd := net.Pipe()
		go ServeForwardStream(serverEnd)
		return clientEnd, nil
	}

	listeners, stop, err := StartPortForwarders(ctx, []PortMapping{
		{HostIP: "127.0.0.1", HostPort: 0, GuestPort: guestPort},
	}, dialGuest)
	if err != nil {
		t.Fatalf("StartPortForwarders: %v", err)
	}
	defer stop()

	conn, err := net.DialTimeout("tcp", listeners[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded host port: %v", err)
	}
	defer conn.Close()

	_, _ = io.WriteString(conn, "hello-guest\n")
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read forwarded response: %v", err)
	}
	if string(got) != "ECHO:hello-guest" {
		t.Fatalf("got %q, want %q", string(got), "ECHO:hello-guest")
	}
}
