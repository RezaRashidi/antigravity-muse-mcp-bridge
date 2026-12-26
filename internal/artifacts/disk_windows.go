//go:build windows

package artifacts

// availableDiskBytes is a no-op on Windows (quota cap still enforced via SQLite).
func availableDiskBytes(_ string) (uint64, error) {
	return 0, nil
}
