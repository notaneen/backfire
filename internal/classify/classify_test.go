//go:build linux

package classify

import (
	"testing"
	"time"

	"backfire/internal/baits"
	"backfire/internal/memcheck"
	"backfire/internal/provenance"
)

func TestEvaluateUnvouchedAndSweep(t *testing.T) {
	eng := NewEngine()
	now := time.Now()

	// 1. Unvouched binary in /tmp -> Critical + Freeze + Isolate.
	unvouched := []ProcessNode{
		{
			PID:   200,
			PPID:  1,
			Comm:  "stealer",
			Exe:   "/tmp/stealer",
			Trust: provenance.Result{Trusted: false, Reason: "owned by non-root user"},
		},
	}
	v := eng.EvaluateChain(unvouched, baits.CatCredentials, "/home/u/.ssh/id_ed25519_backup", false, now)
	if v.Severity != SevCritical || !v.Freeze || !v.Isolate {
		t.Fatalf("expected critical+freeze+isolate for unvouched binary, got %+v", v)
	}

	// 2. Trusted package binary doing a cross-category sweep -> escalated to Critical.
	trusted := []ProcessNode{
		{
			PID:   300,
			PPID:  1,
			Comm:  "backup",
			Exe:   "/usr/bin/backup",
			Trust: provenance.Result{Trusted: true, Source: "dpkg:backup"},
		},
	}
	v1 := eng.EvaluateChain(trusted, baits.CatCredentials, "/home/u/.ssh/id_ed25519_backup", false, now)
	if v1.Severity != SevInfo {
		t.Fatalf("expected info on single trusted read, got %+v", v1)
	}
	v2 := eng.EvaluateChain(trusted, baits.CatWallet, "/home/u/Documents/wallet-recovery-backup.txt", false, now.Add(5*time.Second))
	if v2.Severity != SevCritical || !v2.Freeze || len(v2.Sweep) != 2 {
		t.Fatalf("expected critical sweep on second category, got %+v", v2)
	}
}

func TestEvaluateFilelessMemfd(t *testing.T) {
	eng := NewEngine()
	chain := []ProcessNode{
		{
			PID:    400,
			PPID:   1,
			Comm:   "mem",
			Exe:    "/memfd:payload",
			Trust:  provenance.Result{Trusted: true, Source: "mock"},
			Memory: memcheck.Findings{FilelessMemfd: true, Reasons: []string{"running from memfd"}},
		},
	}
	v := eng.EvaluateChain(chain, baits.CatCloud, "/home/u/.aws/credentials.bak", false, time.Now())
	if v.Severity != SevCritical || !v.Freeze {
		t.Fatalf("expected critical+freeze for memfd process, got %+v", v)
	}
}
