//go:build linux

package vsock

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

const (
	afVsock      = 40 // AF_VSOCK in <linux/socket.h>
	vmaddrCIDAny = 0xFFFFFFFF
)

// rawSockaddrVM matches struct sockaddr_vm in <linux/vm_sockets.h> (16 bytes).
type rawSockaddrVM struct {
	Family    uint16
	Reserved1 uint16
	Port      uint32
	CID       uint32
	Flags     uint8
	Zero      [3]uint8
}

// Listener accepts incoming AF_VSOCK stream connections inside a Linux guest VM.
type Listener struct {
	fd   int
	port uint32
	once sync.Once
}

// Conn wraps an accepted AF_VSOCK stream file descriptor using Go's non-blocking runtime poller.
type Conn struct {
	file  *os.File
	rawFD int
}

// ListenAFVsock opens a listening AF_VSOCK SOCK_STREAM socket on VMADDR_CID_ANY:<port>.
func ListenAFVsock(port uint32) (*Listener, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_VSOCK): %w", err)
	}

	var addr rawSockaddrVM
	addr.Family = afVsock
	addr.Port = port
	addr.CID = vmaddrCIDAny

	// Ensure native endianness matches kernel struct fields via direct struct pointer.
	_, _, errno := syscall.Syscall(
		syscall.SYS_BIND,
		uintptr(fd),
		uintptr(unsafe.Pointer(&addr)),
		unsafe.Sizeof(addr),
	)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("bind(AF_VSOCK port %d): %w", port, errno)
	}

	if err := syscall.Listen(fd, 128); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("listen(AF_VSOCK port %d): %w", port, err)
	}

	// Keep binary import referenced for explicitness in packet diagnostics if extended.
	_ = binary.NativeEndian

	return &Listener{fd: fd, port: port}, nil
}

// Accept waits for and returns the next incoming AF_VSOCK connection.
func (l *Listener) Accept() (io.ReadWriteCloser, error) {
	for {
		var peer rawSockaddrVM
		peerLen := uint32(unsafe.Sizeof(peer))

		r1, _, errno := syscall.Syscall6(
			syscall.SYS_ACCEPT4,
			uintptr(l.fd),
			uintptr(unsafe.Pointer(&peer)),
			uintptr(unsafe.Pointer(&peerLen)),
			uintptr(syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC),
			0,
			0,
		)
		if errno != 0 {
			if errno == syscall.EINTR {
				continue
			}
			if errno == syscall.EBADF || errno == syscall.EINVAL {
				return nil, errors.New("vsock listener closed")
			}
			return nil, fmt.Errorf("accept4(AF_VSOCK): %w", errno)
		}

		connFD := int(r1)
		f := os.NewFile(uintptr(connFD), fmt.Sprintf("vsock:%d", l.port))
		if f == nil {
			_ = syscall.Close(connFD)
			return nil, errors.New("os.NewFile returned nil for vsock fd")
		}
		return &Conn{file: f, rawFD: connFD}, nil
	}
}

// Close stops the AF_VSOCK listener.
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() {
		_ = syscall.Shutdown(l.fd, syscall.SHUT_RDWR)
		err = syscall.Close(l.fd)
	})
	return err
}

func (c *Conn) Read(p []byte) (int, error)  { return c.file.Read(p) }
func (c *Conn) Write(p []byte) (int, error) { return c.file.Write(p) }

// CloseWrite half-closes the write side of the AF_VSOCK stream.
func (c *Conn) CloseWrite() error {
	sc, err := c.file.SyscallConn()
	if err != nil {
		return nil
	}
	var sysErr error
	_ = sc.Control(func(fd uintptr) {
		sysErr = syscall.Shutdown(int(fd), syscall.SHUT_WR)
	})
	return sysErr
}

func (c *Conn) Close() error {
	return c.file.Close()
}
