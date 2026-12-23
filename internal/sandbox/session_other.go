//go:build !linux

package sandbox

func currentProcessAncestors() []ProcessAnchor {
	return nil
}

func processAnchorAlive(a ProcessAnchor) bool {
	return processAlive(a.PID)
}
