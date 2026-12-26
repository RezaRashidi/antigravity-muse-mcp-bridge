//go:build !windows

package artifacts

import (
	"os"
	"syscall"
)

func isHardlinked(info os.FileInfo) bool {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Nlink > 1
	}
	return false
}
