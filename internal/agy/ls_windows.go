//go:build windows

package agy

import (
	"fmt"
	"io"
	"os"
)

func readHubFileSafe(path string, maxBytes int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular non-symlink file")
	}
	f, err := os.Open(path) // #nosec G304 -- daemon hub_*.json discovery
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(linfo, st) {
		return nil, fmt.Errorf("not an unchanged regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
