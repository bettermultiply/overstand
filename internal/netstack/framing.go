package netstack

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// MaxPacketSize bounds a single framed IP packet carried over vsock.
	MaxPacketSize = 65535
	// DefaultMTU is the virtual Ethernet/TUN MTU shared by host netstack and guest eth0.
	DefaultMTU = 1500
	// GuestIP is the fixed IPv4 address assigned to the guest TUN interface (eth0).
	GuestIP = "10.0.2.15"
	// GuestCIDR is the guest interface address with prefix length.
	GuestCIDR = "10.0.2.15/24"
	// GatewayIP is the user-space router and DNS resolver IP inside the guest.
	// Traffic addressed to GatewayIP is translated to host 127.0.0.1 (except DNS on UDP/53).
	GatewayIP = "10.0.2.2"
)

// WritePacket writes a single length-prefixed IP packet (4-byte big-endian length + payload).
func WritePacket(w io.Writer, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > MaxPacketSize {
		return fmt.Errorf("invalid packet length %d", len(pkt))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(pkt)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, pkt)
}

// ReadPacket reads a single length-prefixed IP packet into buf and returns the populated slice.
// buf must have length >= MaxPacketSize (or at least the incoming packet length).
func ReadPacket(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxPacketSize {
		return nil, fmt.Errorf("invalid framed packet length %d", n)
	}
	if int(n) > len(buf) {
		buf = make([]byte, n)
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
