//go:build unix

package engine

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// LockFileStore takes an exclusive, non-blocking lock beside a FileStore's
// JSON file and holds it for the life of the process. FileStore keeps its
// whole state in one process's memory and rewrites the file on every
// mutation, so a second Engine process on the same file would silently
// overwrite the first one's writes (and neither would see the other's
// pending OAuth flows, approvals or leases). The second process is refused
// at startup instead. The returned func releases the lock.
func LockFileStore(path string) (func(), error) {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open file store lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s is in use by another Engine process", ErrFileStoreInUse, path)
		}
		return nil, fmt.Errorf("lock file store %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
