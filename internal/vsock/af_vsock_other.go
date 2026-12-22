//go:build !linux

package vsock

import (
	"errors"
	"io"
)

type Listener struct{}

func ListenAFVsock(port uint32) (*Listener, error) {
	return nil, errors.New("AF_VSOCK guest listener is only supported on Linux")
}

func (l *Listener) Accept() (io.ReadWriteCloser, error) {
	return nil, errors.New("AF_VSOCK guest listener is only supported on Linux")
}

func (l *Listener) Close() error {
	return nil
}
