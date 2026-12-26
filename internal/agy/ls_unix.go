//go:build !windows

package agy

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

func readHubFileSafe(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- daemon hub_*.json discovery
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if statT, ok := st.Sys().(*syscall.Stat_t); ok && statT != nil {
		if euid := os.Geteuid(); euid >= 0 && statT.Uid != uint32(euid) { // #nosec G115 -- guarded by euid >= 0
			return nil, fmt.Errorf("hub file owner UID mismatch")
		}
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
