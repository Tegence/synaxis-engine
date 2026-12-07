//go:build !unix

package engine

// LockFileStore is a no-op where flock is unavailable. FileStore remains
// single-process by contract (see filestore_lock_unix.go).
func LockFileStore(string) (func(), error) { return func() {}, nil }
