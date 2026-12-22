//go:build !linux && !darwin

package certmgr

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Fallback for platforms without flock: exclusive-create lock file.
func acquireLockFile(dir string, now time.Time) (func(), error) {
	lockPath := filepath.Join(dir, ".cert.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("another cert operation is running (lock %s); if it is stale, remove the lock file", lockPath)
		}
		return nil, err
	}
	fmt.Fprintf(f, "pid %d started %s\n", os.Getpid(), now.Format(time.RFC3339))
	f.Close()
	return func() { os.Remove(lockPath) }, nil
}
