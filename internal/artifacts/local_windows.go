//go:build windows

package artifacts

import (
	"os"
	"syscall"
)

func isHardlinked(f *os.File, _ os.FileInfo) bool {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return true
	}
	return info.NumberOfLinks > 1
}
