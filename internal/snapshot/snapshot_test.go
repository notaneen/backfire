//go:build linux

package snapshot

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectBackendFromMounts(t *testing.T) {
	mounts := `
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p3 /home btrfs rw,relatime,subvol=/@home 0 0
tank/data /mnt/zfs zfs rw,xattr 0 0
`
	if got := DetectBackendFromMounts("/home/alice/Documents", mounts); got != BackendBtrfs {
		t.Fatalf("got %s, want btrfs", got)
	}
	if got := DetectBackendFromMounts("/mnt/zfs/wallet", mounts); got != BackendZFS {
		t.Fatalf("got %s, want zfs", got)
	}
	if got := DetectBackendFromMounts("/var/log", mounts); got != BackendNone {
		t.Fatalf("got %s, want none", got)
	}
}

func TestRestoreFilePreservesDamaged(t *testing.T) {
	snap := t.TempDir()
	target := t.TempDir()

	if err := os.WriteFile(filepath.Join(snap, "notes.txt"), []byte("clean-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "notes.txt"), []byte("encrypted-junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RestoreFile(snap, target, "notes.txt"); err != nil {
		t.Fatalf("RestoreFile failed: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(target, "notes.txt"))
	if string(got) != "clean-data" {
		t.Fatalf("restored = %q, want clean-data", got)
	}
	damaged, _ := os.ReadFile(filepath.Join(target, "notes.txt.damaged"))
	if string(damaged) != "encrypted-junk" {
		t.Fatalf("damaged = %q, want encrypted-junk", damaged)
	}
}
