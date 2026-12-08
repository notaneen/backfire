//go:build linux

// Package provenance determines whether a Linux executable is vouched for
// by the system: root-owned along its entire resolved path and owned by
// a system package manager (dpkg, rpm, pacman, apk), a read-only snap/flatpak,
// or an immutable /nix/store path.
package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Result describes the trust status of an executable on disk.
type Result struct {
	Trusted bool   `json:"trusted"`
	Source  string `json:"source,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Verify checks whether path is root-owned end-to-end and backed by a
// system package or immutable store.
func Verify(path string) Result {
	if path == "" || !filepath.IsAbs(path) {
		return Result{Reason: "invalid or relative executable path"}
	}
	if strings.HasPrefix(path, "/memfd:") || strings.Contains(path, "(deleted)") {
		return Result{Reason: "fileless or deleted executable"}
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Result{Reason: "executable cannot be resolved"}
	}
	if ok, why := RootOnly(real); !ok {
		return Result{Reason: why}
	}
	if src := immutableStore(real); src != "" {
		return Result{Trusted: true, Source: src}
	}
	if pkg := packageOwner(real); pkg != "" {
		return Result{Trusted: true, Source: pkg}
	}
	return Result{Reason: "no system package owns this binary"}
}

// RootOnly verifies that path and every parent directory up to "/" are owned
// by root (UID 0) and not writable by group or others.
func RootOnly(path string) (bool, string) {
	cur := filepath.Clean(path)
	for {
		var st syscall.Stat_t
		if err := syscall.Lstat(cur, &st); err != nil {
			return false, "stat failed: " + err.Error()
		}
		if st.Uid != 0 {
			return false, "owned by non-root user: " + cur
		}
		if st.Mode&0o022 != 0 {
			return false, "group or world writable: " + cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return true, ""
}

func immutableStore(real string) string {
	for _, prefix := range []string{"/snap/", "/var/lib/snapd/snap/"} {
		if rest, ok := strings.CutPrefix(real, prefix); ok {
			if name, _, ok := strings.Cut(rest, "/"); ok && name != "bin" {
				return "snap:" + name
			}
		}
	}
	for _, prefix := range []string{"/var/lib/flatpak/app/", "/var/lib/flatpak/runtime/"} {
		if rest, ok := strings.CutPrefix(real, prefix); ok {
			if name, _, ok := strings.Cut(rest, "/"); ok {
				return "flatpak:" + name
			}
		}
	}
	if rest, ok := strings.CutPrefix(real, "/nix/store/"); ok {
		if drv, _, ok := strings.Cut(rest, "/"); ok {
			return "nix:" + drv
		}
	}
	return ""
}

func packageOwner(real string) string {
	if out, err := exec.Command("dpkg-query", "-S", real).Output(); err == nil {
		if pkg, _, ok := strings.Cut(string(out), ":"); ok {
			return "dpkg:" + strings.TrimSpace(pkg)
		}
	}
	if out, err := exec.Command("rpm", "-qf", "--qf", "%{NAME}", real).Output(); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" && !strings.Contains(s, "not owned") {
			return "rpm:" + s
		}
	}
	if out, err := exec.Command("pacman", "-Qoq", real).Output(); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return "pacman:" + s
		}
	}
	if _, err := os.Stat("/sbin/apk"); err == nil {
		if out, err := exec.Command("apk", "info", "--who-owns", real).Output(); err == nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				return "apk:" + s
			}
		}
	}
	return ""
}
