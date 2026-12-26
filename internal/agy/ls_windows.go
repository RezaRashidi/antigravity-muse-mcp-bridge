//go:build windows

package agy

import (
	"fmt"
	"io"
	"os"
)

func readHubFileSafe(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- daemon hub_*.json discovery
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
