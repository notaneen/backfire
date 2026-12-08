//go:build linux

// Package freezer provides tamper-proof process-tree freezing on Linux
// using the cgroup v2 freezer (/sys/fs/cgroup/backfire.frozen), with a
// SIGSTOP fallback on kernels older than 5.2.
package freezer

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	frozenCgroup = "/sys/fs/cgroup/backfire.frozen"
	rootProcs    = "/sys/fs/cgroup/cgroup.procs"
)

// FreezeTree freezes pid and its child processes. It returns the list of
// frozen PIDs and whether cgroup v2 tamper-proof freezing was used.
func FreezeTree(pid uint32) (pids []uint32, cgroupUsed bool, err error) {
	pids = collectTree(pid)
	if len(pids) == 0 {
		pids = []uint32{pid}
	}

	if err := ensureFrozenGroup(); err == nil {
		for _, p := range pids {
			_ = os.WriteFile(filepath.Join(frozenCgroup, "cgroup.procs"), []byte(strconv.FormatUint(uint64(p), 10)), 0o644)
		}
		if err := os.WriteFile(filepath.Join(frozenCgroup, "cgroup.freeze"), []byte("1"), 0o644); err == nil {
			return pids, true, nil
		}
	}

	// Fallback to SIGSTOP if cgroup v2 freezer is unavailable.
	for _, p := range pids {
		_ = syscall.Kill(int(p), syscall.SIGSTOP)
	}
	return pids, false, nil
}

// Thaw moves pids back to the root cgroup (or sends SIGCONT) so they can resume.
func Thaw(pids []uint32) error {
	for _, p := range pids {
		_ = os.WriteFile(rootProcs, []byte(strconv.FormatUint(uint64(p), 10)), 0o644)
		_ = syscall.Kill(int(p), syscall.SIGCONT)
	}
	return nil
}

// KillTree terminates all processes in pids with SIGKILL after thawing them
// from the freezer if needed.
func KillTree(pids []uint32) error {
	_ = Thaw(pids)
	for _, p := range pids {
		_ = syscall.Kill(int(p), syscall.SIGKILL)
	}
	return nil
}

func ensureFrozenGroup() error {
	if err := os.MkdirAll(frozenCgroup, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", frozenCgroup, err)
	}
	return nil
}

func collectTree(root uint32) []uint32 {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := make(map[uint32][]uint32)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		ppid, ok := readPPID(uint32(p))
		if ok {
			children[ppid] = append(children[ppid], uint32(p))
		}
	}
	var out []uint32
	queue := []uint32{root}
	seen := map[uint32]bool{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		out = append(out, cur)
		queue = append(queue, children[cur]...)
	}
	return out
}

func readPPID(pid uint32) (uint32, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	s := string(raw)
	r := strings.LastIndexByte(s, ')')
	if r < 0 || r+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[r+2:])
	if len(fields) < 2 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}
