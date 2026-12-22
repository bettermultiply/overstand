//go:build linux

package guest

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/vsock"
)

const (
	tunSetIFF = 0x400454ca
	iffTun    = 0x0001
	iffNoPI   = 0x1000
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

func openTUN(name string) (*os.File, error) {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var req ifReq
	copy(req.Name[:], name)
	req.Flags = iffTun | iffNoPI

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(tunSetIFF),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("TUNSETIFF %q: %w", name, errno)
	}
	return f, nil
}

func configureTUNInterface(ifName string) error {
	cmds := [][]string{
		{"ip", "addr", "replace", netstack.GuestCIDR, "dev", ifName},
		{"ip", "link", "set", ifName, "mtu", fmt.Sprintf("%d", netstack.DefaultMTU), "up"},
		{"ip", "route", "replace", "default", "via", netstack.GatewayIP, "dev", ifName},
	}
	for _, args := range cmds {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s failed: %w (%s)", args, err, string(out))
		}
	}
	return WriteResolvAndHosts("/etc/resolv.conf", "/etc/hosts")
}

// ServeUserNetwork creates eth0 (10.0.2.15/24 -> gw 10.0.2.2) via /dev/net/tun and
// bridges framed IPv4 packets to the host net-daemon over AF_VSOCK port vsockPort.
func ServeUserNetwork(vsockPort uint32) error {
	tunFile, err := openTUN("eth0")
	if err != nil {
		return err
	}
	if err := configureTUNInterface("eth0"); err != nil {
		_ = tunFile.Close()
		return err
	}

	ln, err := vsock.ListenAFVsock(vsockPort)
	if err != nil {
		_ = tunFile.Close()
		return fmt.Errorf("listen AF_VSOCK net port %d: %w", vsockPort, err)
	}
	log.Printf("user-space network ready on eth0 (%s -> %s), listening on AF_VSOCK port %d",
		netstack.GuestCIDR, netstack.GatewayIP, vsockPort)

	var (
		activeMu   sync.RWMutex
		activeConn io.ReadWriteCloser
	)

	// Continuously drain TUN packets and forward them to whichever host net-daemon is connected.
	go func() {
		buf := make([]byte, netstack.MaxPacketSize)
		for {
			n, err := tunFile.Read(buf)
			if err != nil {
				log.Printf("tun read error: %v", err)
				return
			}
			activeMu.RLock()
			c := activeConn
			activeMu.RUnlock()
			if c == nil {
				continue
			}
			if err := netstack.WritePacket(c, buf[:n]); err != nil {
				_ = c.Close()
			}
		}
	}()

	go func() {
		defer ln.Close()
		defer tunFile.Close()
		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Printf("net vsock accept error: %v", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}

			activeMu.Lock()
			if activeConn != nil {
				_ = activeConn.Close()
			}
			activeConn = conn
			activeMu.Unlock()

			// Pump Host -> Guest TUN until this host net-daemon disconnects.
			buf := make([]byte, netstack.MaxPacketSize)
			for {
				pkt, err := netstack.ReadPacket(conn, buf)
				if err != nil {
					break
				}
				if _, err := tunFile.Write(pkt); err != nil {
					log.Printf("tun write error: %v", err)
				}
			}

			activeMu.Lock()
			if activeConn == conn {
				activeConn = nil
			}
			activeMu.Unlock()
			_ = conn.Close()
		}
	}()

	return nil
}

// ServePortForward listens on AF_VSOCK port vsockPort and handles host-to-guest TCP
// port forwarding requests ("DIAL 127.0.0.1:<port>\n").
func ServePortForward(vsockPort uint32) error {
	ln, err := vsock.ListenAFVsock(vsockPort)
	if err != nil {
		return fmt.Errorf("listen AF_VSOCK forward port %d: %w", vsockPort, err)
	}
	log.Printf("listening on AF_VSOCK port %d for host-to-guest port forwarding", vsockPort)

	go func() {
		defer ln.Close()
		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Printf("port-forward accept error: %v", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go netstack.ServeForwardStream(conn)
		}
	}()
	return nil
}
