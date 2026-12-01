// Package storage persists node state, signed history and immutable roster
// snapshots. Its methods perform synchronous I/O and run outside the event engine.
package storage

import "io"

// FS is one private, exclusively owned state directory. Rename atomically
// replaces a name; SyncDir makes name changes durable. File.Sync alone does not
// persist a rename. Implementations must preserve open files across replacement
// or removal of their names. The caller owns FS and closes it after Store.
type FS interface {
	Open(name string, flags int) (File, error)
	Rename(old, next string) error
	Remove(name string) error
	Names() ([]string, error)
	SyncDir() error
}

// File uses positional I/O so independent snapshot readers share no cursor.
// A short WriteAt, including one with a nil error, is a failed storage operation.
// Close ends ownership even when it reports an error.
type File interface {
	io.ReaderAt
	io.WriterAt
	Size() (int64, error)
	Truncate(int64) error
	Sync() error
	Close() error
}
