//go:build linux

package memcheck

import "testing"

func TestParseLDPreload(t *testing.T) {
	env := []byte("PATH=/usr/bin\x00LD_PRELOAD=/tmp/hook.so\x00HOME=/home/user\x00")
	if got := parseLDPreload(env); got != "/tmp/hook.so" {
		t.Fatalf("got %q, want /tmp/hook.so", got)
	}
	if got := parseLDPreload([]byte("PATH=/usr/bin\x00")); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestCountAnonRWX(t *testing.T) {
	sample := `7f1234000000-7f1234001000 rwxp 00000000 00:00 0 
7f1234001000-7f1234002000 r-xp 00000000 08:01 12345 /usr/lib/libc.so.6
7f1234002000-7f1234003000 rwxp 00000000 00:00 0                          [heap]
`
	if got := countAnonRWX(sample); got != 1 {
		t.Fatalf("countAnonRWX = %d, want 1", got)
	}
}
