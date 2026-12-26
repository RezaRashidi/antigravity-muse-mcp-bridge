//go:build windows

package artifacts

import "os"

func isHardlinked(_ os.FileInfo) bool {
	return false
}
