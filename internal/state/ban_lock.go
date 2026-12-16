package state

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// LockBans serializes firewall changes with their state transitions across
// daemon and CLI processes. Keep the lock file in place even after closing.
func (s *Store) LockBans(ctx context.Context) (func(), error) {
	file, err := os.OpenFile(s.path+".firewall.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { file.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			file.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	file.Close()
	return nil, ctx.Err()
}
