//go:build windows

package registry

import (
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	movefileReplaceExisting = 0x1
	movefileWriteThrough    = 0x8

	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2

	winErrAccessDenied     = syscall.Errno(5)
	winErrSharingViolation = syscall.Errno(32)
	winErrLockViolation    = syscall.Errno(33)
	winErrIOPending        = syscall.Errno(997)
)

var (
	kernel32DLL  = syscall.NewLazyDLL("kernel32.dll")
	moveFileExW  = kernel32DLL.NewProc("MoveFileExW")
	lockFileEx   = kernel32DLL.NewProc("LockFileEx")
	unlockFileEx = kernel32DLL.NewProc("UnlockFileEx")
)

// replaceFile atomically replaces dstPath with tmpPath on Windows via MoveFileExW
// so an existing valid cache file is never unlinked before replacement succeeds.
func replaceFile(tmpPath, dstPath string) error {
	srcPtr, err := syscall.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	dstPtr, err := syscall.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		r1, _, callErr := moveFileExW.Call(
			uintptr(unsafe.Pointer(srcPtr)),
			uintptr(unsafe.Pointer(dstPtr)),
			uintptr(movefileReplaceExisting|movefileWriteThrough),
		)
		if r1 != 0 {
			return nil
		}
		if callErr != nil && callErr != syscall.Errno(0) {
			lastErr = callErr
		} else {
			lastErr = errors.New("MoveFileExW failed")
		}
		if lastErr != winErrAccessDenied && lastErr != winErrSharingViolation {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return lastErr
}

func tryLockFile(f *os.File) (bool, error) {
	var ol syscall.Overlapped
	r1, _, callErr := lockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 != 0 {
		return true, nil
	}
	if callErr == winErrLockViolation || callErr == winErrIOPending {
		return false, nil
	}
	if callErr != nil && callErr != syscall.Errno(0) {
		return false, callErr
	}
	return false, errors.New("LockFileEx failed")
}

func unlockFile(f *os.File) error {
	var ol syscall.Overlapped
	r1, _, callErr := unlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 != 0 {
		return nil
	}
	if callErr != nil && callErr != syscall.Errno(0) {
		return callErr
	}
	return errors.New("UnlockFileEx failed")
}
