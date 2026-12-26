//go:build !windows

package artifacts

import "syscall"

// availableDiskBytes returns unprivileged available bytes on the filesystem containing dir.
func availableDiskBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	// Bavail excludes root-reserved blocks so non-root services also stay safe.
	return st.Bavail * uint64(st.Bsize), nil
}
