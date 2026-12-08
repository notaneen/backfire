//go:build linux

// Package classify evaluates bait access events by inspecting process
// provenance, ancestor chains, in-memory injection indicators, and
// cross-category sweep / multi-folder write behavior.
package classify

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"backfire/internal/baits"
	"backfire/internal/memcheck"
	"backfire/internal/provenance"
)

// Severity indicates how dangerous a bait access is.
type Severity string

const (
	SevInfo     Severity = "info"
	SevWarn     Severity = "warn"
	SevCritical Severity = "critical"
)

// ProcessNode describes a process in the /proc ancestor chain.
type ProcessNode struct {
	PID     uint32            `json:"pid"`
	PPID    uint32            `json:"ppid"`
	Comm    string            `json:"comm"`
	Exe     string            `json:"exe"`
	Cmdline string            `json:"cmdline"`
	Trust   provenance.Result `json:"trust"`
	Memory  memcheck.Findings `json:"memory"`
}

// Verdict is the classifier's decision for a bait access event.
type Verdict struct {
	Severity Severity      `json:"severity"`
	Freeze   bool          `json:"freeze"`
	Isolate  bool          `json:"isolate"`
	Sweep    []string      `json:"sweep,omitempty"`
	Reasons  []string      `json:"reasons"`
	Chain    []ProcessNode `json:"chain"`
}

var goBetweens = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "fish": true,
	"python": true, "python3": true, "node": true, "nodejs": true,
	"perl": true, "ruby": true, "php": true, "deno": true, "bun": true,
	"cat": true, "head": true, "tail": true, "grep": true, "rg": true,
	"cp": true, "tar": true, "zip": true, "curl": true, "wget": true,
	"sqlite3": true, "xxd": true, "base64": true,
}

// Engine maintains short-lived behavioral state (sweeps and write bursts)
// across events.
type Engine struct {
	mu          sync.Mutex
	sweepWindow time.Duration
	sweeps      map[uint32]map[baits.Category]time.Time
	writeDirs   map[uint32]map[string]time.Time
	inspectFn   func(pid uint32) []ProcessNode
}

// NewEngine creates a behavioral classifier with a 2-minute correlation window.
func NewEngine() *Engine {
	return &Engine{
		sweepWindow: 2 * time.Minute,
		sweeps:      make(map[uint32]map[baits.Category]time.Time),
		writeDirs:   make(map[uint32]map[string]time.Time),
		inspectFn:   ReadChain,
	}
}

// Evaluate inspects pid and returns a Verdict for accessing category/path.
func (e *Engine) Evaluate(pid uint32, category baits.Category, baitPath string, isWrite bool) Verdict {
	chain := e.inspectFn(pid)
	return e.EvaluateChain(chain, category, baitPath, isWrite, time.Now())
}

// EvaluateChain runs classification on a pre-collected process chain (also used in tests).
func (e *Engine) EvaluateChain(chain []ProcessNode, category baits.Category, baitPath string, isWrite bool, now time.Time) Verdict {
	v := Verdict{
		Severity: SevInfo,
		Chain:    chain,
	}
	if len(chain) == 0 {
		v.Severity = SevWarn
		v.Reasons = append(v.Reasons, "process exited before inspection")
		return v
	}

	rootPID := chain[len(chain)-1].PID
	for _, node := range chain {
		if node.PID == 1 {
			continue
		}
		if node.Memory.Suspicious() {
			v.Severity = SevCritical
			v.Freeze = true
			v.Isolate = true
			v.Reasons = append(v.Reasons, node.Memory.Reasons...)
		}
		if !node.Trust.Trusted {
			v.Severity = SevCritical
			v.Freeze = true
			v.Isolate = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("unvouched process %s (%s): %s", node.Comm, node.Exe, node.Trust.Reason))
		}
	}

	leaf := chain[0]
	if v.Severity == SevInfo && goBetweens[filepath.Base(leaf.Exe)] {
		v.Severity = SevWarn
		v.Reasons = append(v.Reasons, "shell/interpreter/tool accessed bait: "+filepath.Base(leaf.Exe))
	}

	// Track cross-category sweeps and multi-folder write bursts.
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.sweeps[rootPID] == nil {
		e.sweeps[rootPID] = make(map[baits.Category]time.Time)
	}
	e.sweeps[rootPID][category] = now
	var swept []string
	for cat, ts := range e.sweeps[rootPID] {
		if now.Sub(ts) <= e.sweepWindow {
			swept = append(swept, string(cat))
		} else {
			delete(e.sweeps[rootPID], cat)
		}
	}
	if len(swept) >= 2 {
		v.Severity = SevCritical
		v.Freeze = true
		v.Isolate = true
		v.Sweep = swept
		v.Reasons = append(v.Reasons, fmt.Sprintf("cross-category sweep across %d bait types", len(swept)))
	}

	if isWrite {
		dir := filepath.Dir(baitPath)
		if e.writeDirs[rootPID] == nil {
			e.writeDirs[rootPID] = make(map[string]time.Time)
		}
		e.writeDirs[rootPID][dir] = now
		activeDirs := 0
		for d, ts := range e.writeDirs[rootPID] {
			if now.Sub(ts) <= e.sweepWindow {
				activeDirs++
			} else {
				delete(e.writeDirs[rootPID], d)
			}
		}
		if activeDirs >= 2 {
			v.Severity = SevCritical
			v.Freeze = true
			v.Isolate = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("write burst across %d directories (ransomware behavior)", activeDirs))
		}
	}

	if len(v.Reasons) == 0 {
		v.Reasons = append(v.Reasons, "trusted system package "+leaf.Trust.Source)
	}
	return v
}

// ReadChain walks /proc/<pid> up to PID 1 (max depth 16).
func ReadChain(pid uint32) []ProcessNode {
	var chain []ProcessNode
	seen := make(map[uint32]bool)
	cur := pid
	for i := 0; i < 16 && cur > 0 && !seen[cur]; i++ {
		seen[cur] = true
		node, ok := readProc(cur)
		if !ok {
			break
		}
		chain = append(chain, node)
		if node.PPID == 0 || node.PPID == cur || node.PID == 1 {
			break
		}
		cur = node.PPID
	}
	return chain
}

func readProc(pid uint32) (ProcessNode, bool) {
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return ProcessNode{}, false
	}
	s := string(raw)
	l := strings.IndexByte(s, '(')
	r := strings.LastIndexByte(s, ')')
	if l < 0 || r <= l {
		return ProcessNode{}, false
	}
	comm := s[l+1 : r]
	rest := strings.Fields(s[r+2:])
	var ppid uint32
	if len(rest) >= 2 {
		if v, err := strconv.ParseUint(rest[1], 10, 32); err == nil {
			ppid = uint32(v)
		}
	}
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	cmdBytes, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))

	return ProcessNode{
		PID:     pid,
		PPID:    ppid,
		Comm:    comm,
		Exe:     exe,
		Cmdline: cmdline,
		Trust:   provenance.Verify(exe),
		Memory:  memcheck.Inspect(pid),
	}, true
}
