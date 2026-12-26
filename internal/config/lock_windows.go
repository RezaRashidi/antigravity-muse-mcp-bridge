//go:build windows

package config

// SetSecureUmask is a no-op on Windows.
func SetSecureUmask() {}

// WithLock runs fn directly on Windows where advisory flock is unavailable.
func WithLock(_ string, fn func() error) error {
	return fn()
}
