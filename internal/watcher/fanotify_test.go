//go:build linux

package watcher

import (
	"os"
	"testing"
	"unsafe"
)

func TestFanotifyStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(fanotifyEventMetadata{}); got != 24 {
		t.Fatalf("fanotifyEventMetadata size = %d, want 24", got)
	}
	if got := unsafe.Sizeof(fanotifyResponse{}); got != 8 {
		t.Fatalf("fanotifyResponse size = %d, want 8", got)
	}
}

func TestNewWatcherRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		w, err := New()
		if err != nil {
			t.Fatalf("New() as root failed: %v", err)
		}
		_ = w
		return
	}
	if _, err := New(); err == nil {
		t.Log("fanotify_init unexpectedly succeeded without root (user namespace?)")
	}
}
