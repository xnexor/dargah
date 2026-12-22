//go:build linux || darwin

package certmgr

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// acquireLockFile takes a real OS advisory lock (flock) on the lock
// file. The kernel releases it when the process dies, so a crashed
// renewal never leaves a stale lock behind; a concurrent second run
// is rejected immediately.
func acquireLockFile(dir string, now time.Time) (func(), error) {
	lockPath := filepath.Join(dir, ".cert.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another cert operation is running (lock %s)", lockPath)
	}
	f.Truncate(0)
	fmt.Fprintf(f, "pid %d started %s\n", os.Getpid(), now.Format(time.RFC3339))
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
