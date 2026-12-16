package logwatch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

type Tailer struct {
	Path                 string
	PollEvery            time.Duration
	StartAtEnd           bool
	MaxConsecutiveErrors int
}

const maxLineBytes = 1 << 20

func (t Tailer) Follow(ctx context.Context, lines chan<- string) error {
	if t.Path == "" {
		return errors.New("tail path is required")
	}
	poll := t.PollEvery
	if poll <= 0 {
		poll = time.Second
	}

	initial, err := os.Stat(t.Path)
	if err != nil {
		return fmt.Errorf("stat tail path: %w", err)
	}
	if !initial.Mode().IsRegular() {
		return fmt.Errorf("tail path must be a regular file")
	}
	var offset int64
	previous := initial
	if t.StartAtEnd {
		offset = initial.Size()
	}
	skipInitialPartial := t.StartAtEnd && offset > 0
	maxErrors := t.MaxConsecutiveErrors
	if maxErrors <= 0 {
		maxErrors = 5
	}
	consecutiveErrors := 0

	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, current, skip, err := t.readFrom(ctx, offset, previous, skipInitialPartial, lines)
		if err == nil {
			offset = next
			previous = current
			skipInitialPartial = skip
			consecutiveErrors = 0
		} else {
			consecutiveErrors++
			if consecutiveErrors >= maxErrors {
				return fmt.Errorf("tail %s failed %d consecutive times: %w", t.Path, consecutiveErrors, err)
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (t Tailer) readFrom(ctx context.Context, offset int64, previous os.FileInfo, skipInitialPartial bool, lines chan<- string) (int64, os.FileInfo, bool, error) {
	file, err := os.Open(t.Path)
	if err != nil {
		return offset, previous, skipInitialPartial, err
	}
	defer file.Close()

	st, err := file.Stat()
	if err != nil {
		return offset, previous, skipInitialPartial, err
	}
	if previous != nil && !os.SameFile(previous, st) {
		offset = 0
		skipInitialPartial = false
	}
	if st.Size() < offset {
		offset = 0
		skipInitialPartial = false
	} else if offset > 0 {
		ok, err := isLineBoundary(file, offset)
		if err != nil {
			return offset, st, skipInitialPartial, err
		}
		if !ok {
			if !skipInitialPartial {
				offset = 0
			}
		} else {
			skipInitialPartial = false
		}
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return offset, st, skipInitialPartial, err
	}

	reader := bufio.NewReader(file)
	position := offset
	var line []byte
	var lineLength int64
	for {
		chunk, err := reader.ReadSlice('\n')
		lineLength += int64(len(chunk))
		if !skipInitialPartial && lineLength <= maxLineBytes {
			line = append(line, chunk...)
		}
		if err == nil {
			if !skipInitialPartial && lineLength <= maxLineBytes {
				select {
				case lines <- string(line):
				case <-ctx.Done():
					return position, st, skipInitialPartial, ctx.Err()
				}
			}
			position += lineLength
			skipInitialPartial = false
			line = line[:0]
			lineLength = 0
		}
		if errors.Is(err, io.EOF) {
			return position, st, skipInitialPartial, nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return position, st, skipInitialPartial, err
		}
	}
}

func isLineBoundary(file *os.File, offset int64) (bool, error) {
	if _, err := file.Seek(offset-1, io.SeekStart); err != nil {
		return false, err
	}
	var previous [1]byte
	n, err := file.Read(previous[:])
	if err != nil {
		return false, err
	}
	return n == 1 && previous[0] == '\n', nil
}
