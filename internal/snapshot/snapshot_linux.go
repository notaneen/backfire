//go:build linux

// Package snapshot provides Linux Ransomware Undo using Btrfs or ZFS
// copy-on-write snapshots, allowing pre-incident file restoration without
// overwriting newer user edits.
package snapshot

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Backend identifies the copy-on-write filesystem backing a path.
type Backend string

const (
	BackendBtrfs Backend = "btrfs"
	BackendZFS   Backend = "zfs"
	BackendNone  Backend = "none"
)

// Info describes a created point-in-time snapshot.
type Info struct {
	Backend   Backend `json:"backend"`
	Source    string  `json:"source"`
	SnapPath  string  `json:"snap_path"`
	CreatedAt string  `json:"created_at"`
}

// DetectBackend inspects /proc/mounts to determine whether path resides on
// Btrfs or ZFS.
func DetectBackend(path string) Backend {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return BackendNone
	}
	return DetectBackendFromMounts(path, string(raw))
}

// DetectBackendFromMounts parses mount lines and matches the longest mountpoint
// prefix for path.
func DetectBackendFromMounts(path, mounts string) Backend {
	clean := filepath.Clean(path)
	bestLen := -1
	bestFS := ""
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mnt := fields[1]
		fsType := fields[2]
		if clean == mnt || mnt == "/" || strings.HasPrefix(clean, mnt+"/") {
			if len(mnt) > bestLen {
				bestLen = len(mnt)
				bestFS = fsType
			}
		}
	}
	switch bestFS {
	case "btrfs":
		return BackendBtrfs
	case "zfs":
		return BackendZFS
	default:
		return BackendNone
	}
}

// Create creates a read-only Btrfs snapshot of subvolDir inside snapRoot.
func Create(subvolDir, snapRoot string) (*Info, error) {
	b := DetectBackend(subvolDir)
	if b != BackendBtrfs {
		return nil, fmt.Errorf("snapshot creation requires btrfs (detected: %s)", b)
	}
	if err := os.MkdirAll(snapRoot, 0o700); err != nil {
		return nil, err
	}
	name := "backfire-" + time.Now().UTC().Format("20060102-150405")
	dest := filepath.Join(snapRoot, name)
	out, err := exec.Command("btrfs", "subvolume", "snapshot", "-r", subvolDir, dest).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("btrfs snapshot: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return &Info{
		Backend:   BackendBtrfs,
		Source:    subvolDir,
		SnapPath:  dest,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// RestoreFile restores relPath from snapDir into targetDir, preserving any
// damaged version alongside it as "<name>.damaged".
func RestoreFile(snapDir, targetDir, relPath string) error {
	src := filepath.Join(snapDir, relPath)
	dst := filepath.Join(targetDir, relPath)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("snapshot file missing: %w", err)
	}
	if _, err := os.Stat(dst); err == nil {
		damaged := dst + ".damaged"
		if err := os.Rename(dst, damaged); err != nil {
			return fmt.Errorf("preserve damaged copy: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return errors.New("copy failed: " + err.Error())
	}
	return nil
}
