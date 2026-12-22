//go:build !linux

package guest

import "errors"

// ServeUserNetwork is only supported inside Linux guests.
func ServeUserNetwork(_ uint32) error {
	return errors.New("guest user-space network is only supported on Linux")
}

// ServePortForward is only supported inside Linux guests.
func ServePortForward(_ uint32) error {
	return errors.New("guest port forwarding is only supported on Linux")
}

func SyncClock(int64) error {
	return nil
}
