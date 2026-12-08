//go:build linux

// Package memcheck inspects a live Linux process via /proc/<pid> for signs
// of fileless execution (memfd_create), LD_PRELOAD library injection, and
// anonymous RWX memory mappings.
package memcheck

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

// Findings summarizes suspicious in-memory or environment indicators.
type Findings struct {
	FilelessMemfd bool     `json:"fileless_memfd,omitempty"`
	DeletedBinary bool     `json:"deleted_binary,omitempty"`
	LDPreload     string   `json:"ld_preload,omitempty"`
	AnonRWXCount  int      `json:"anon_rwx_count,omitempty"`
	Reasons       []string `json:"reasons,omitempty"`
}

// Suspicious reports whether any injection or fileless indicator was found.
func (f Findings) Suspicious() bool {
	return f.FilelessMemfd || f.DeletedBinary || f.LDPreload != "" || f.AnonRWXCount > 0
}

// Inspect checks /proc/<pid>/exe, /proc/<pid>/environ, and /proc/<pid>/maps.
func Inspect(pid uint32) Findings {
	var f Findings
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		if strings.HasPrefix(exe, "/memfd:") {
			f.FilelessMemfd = true
			f.Reasons = append(f.Reasons, "process running from memfd in RAM: "+exe)
		} else if strings.HasSuffix(exe, " (deleted)") {
			f.DeletedBinary = true
			f.Reasons = append(f.Reasons, "executable deleted from disk while running")
		}
	}

	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil {
		if val := parseLDPreload(raw); val != "" {
			f.LDPreload = val
			f.Reasons = append(f.Reasons, "LD_PRELOAD set: "+val)
		}
	}

	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid)); err == nil {
		f.AnonRWXCount = countAnonRWX(string(raw))
		if f.AnonRWXCount > 0 {
			f.Reasons = append(f.Reasons, fmt.Sprintf("%d anonymous rwxp memory region(s)", f.AnonRWXCount))
		}
	}
	return f
}

func parseLDPreload(environ []byte) string {
	for _, entry := range bytes.Split(environ, []byte{0}) {
		s := string(entry)
		if val, ok := strings.CutPrefix(s, "LD_PRELOAD="); ok && val != "" {
			return val
		}
	}
	return ""
}

func countAnonRWX(maps string) int {
	count := 0
	for _, line := range strings.Split(maps, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		perms := fields[1]
		inode := fields[4]
		if perms == "rwxp" && inode == "0" && len(fields) == 5 {
			count++
		}
	}
	return count
}
