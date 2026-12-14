//go:build !windows

package ioc

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestDecoysFIFOBounded: a FIFO has no size to stat, so the read itself
// must stop past MaxFileBytes.
func TestDecoysFIFOBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "decoy_assets.csv")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	go func() {
		w, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer w.Close()
		_, _ = w.WriteString(decoyHeader + "\n")
		chunk := strings.Repeat("x", 1<<16)
		for range MaxFileBytes/len(chunk) + 2 {
			if _, err := w.WriteString(chunk); err != nil {
				return // the reader stopped
			}
		}
	}()
	done := make(chan error, 1)
	go func() { _, err := LoadDecoys(p); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "limit") {
			t.Errorf("err %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("LoadDecoys did not return")
	}
}
