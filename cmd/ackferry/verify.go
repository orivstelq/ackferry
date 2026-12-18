package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/orivstelq/ackferry"
)

// Only open generated names. Never interpret paths from the manifest.
func regular(dir *os.Root, name string, limit int64) (*os.File, error) {
	info, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", name)
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		f.Close()
		return nil, errors.Join(fmt.Errorf("invalid file or size for %s", name), err)
	}
	return f, nil
}

func verifyOutput(ctx context.Context, path string) error {
	dir, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	const limit = 4096
	f, err := regular(dir, "manifest.json", limit)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	var entries []manifestEntry
	if len(raw) > limit || json.Unmarshal(raw, &entries) != nil || len(entries) == 0 || len(entries) > ackferry.MaxStreams {
		return errors.New("invalid stream manifest")
	}
	// Require the exact receiver schema, including zero lengths and unique fields.
	canonical, err := json.Marshal(entries)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return errors.New("unexpected manifest format")
	}
	listing, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer listing.Close()
	names, err := listing.Readdirnames(len(entries) + 2)
	if err != nil || len(names) != len(entries)+1 {
		return errors.New("unexpected received directory contents")
	}
	for i, e := range entries {
		name := fmt.Sprintf("stream-%02d.bin", i+1)
		if e.File != name || e.Bytes > ackferry.MaxStreamBytes {
			return fmt.Errorf("invalid manifest entry for %s", name)
		}
		if err := checkStream(ctx, dir, e); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func checkStream(ctx context.Context, dir *os.Root, e manifestEntry) error {
	f, err := regular(dir, e.File, int64(e.Bytes))
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	reader := io.LimitReader(f, int64(e.Bytes)+1)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := io.CopyN(h, reader, 1<<20)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if uint64(info.Size()) != e.Bytes || fmt.Sprintf("%x", h.Sum(nil)) != e.SHA256 {
		return errors.New("length or SHA-256 mismatch")
	}
	return nil
}
