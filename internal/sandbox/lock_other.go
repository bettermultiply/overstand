//go:build !unix

package sandbox

func withInstanceLock(_ string, fn func() error) error {
	return fn()
}
