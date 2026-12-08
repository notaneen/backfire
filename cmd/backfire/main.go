//go:build linux

// Command backfire is a clean-room Linux behavioral infostealer and ransomware
// backfire combining fanotify bait monitoring, cgroup v2 freezing, nftables
// network isolation, /proc memory/fileless checks, and Btrfs/ZFS snapshots.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"backfire/internal/autopsy"
	"backfire/internal/baits"
	"backfire/internal/classify"
	"backfire/internal/freezer"
	"backfire/internal/netguard"
	"backfire/internal/snapshot"
	"backfire/internal/watcher"
	"backfire/internal/dashboard"
)

func stateDir() string {
	if env := os.Getenv("BACKFIRE_STATE_DIR"); env != "" {
		return env
	}
	if os.Geteuid() == 0 {
		return "/var/lib/backfire"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "backfire")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	dir := stateDir()
	manifestPath := filepath.Join(dir, "baits.json")
	alertDir := filepath.Join(dir, "alerts")

	switch os.Args[1] {
	case "plant":
		home, err := targetHome()
		must(err)
		m, err := baits.Plant(home)
		must(err)
		must(baits.SaveManifest(manifestPath, m))
		fmt.Printf("Planted %d baits in %s (manifest: %s)\n", len(m.Baits), home, manifestPath)

	case "daemon":
		if os.Geteuid() != 0 {
			fatalf("daemon must run as root (for fanotify, cgroup v2, and nftables)")
		}
		m, err := baits.LoadManifest(manifestPath)
		if err != nil {
			home, herr := targetHome()
			must(herr)
			m, err = baits.Plant(home)
			must(err)
			must(baits.SaveManifest(manifestPath, m))
		}
		runDaemon(m, alertDir)

	case "alerts":
		list, err := autopsy.LoadAll(alertDir)
		must(err)
		if len(list) == 0 {
			fmt.Println("No alerts recorded.")
			return
		}
		for _, a := range list {
			exe := "unknown"
			if len(a.Verdict.Chain) > 0 {
				exe = a.Verdict.Chain[0].Exe
			}
			fmt.Printf("[%s] %-8s %-7s bait=%-22s exe=%s\n",
				a.ID, a.Verdict.Severity, a.Status, a.BaitID, exe)
		}

	case "autopsy":
		if len(os.Args) < 3 {
			fatalf("usage: backfire autopsy <alert-id>")
		}
		list, err := autopsy.LoadAll(alertDir)
		must(err)
		for _, a := range list {
			if a.ID == os.Args[2] {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				must(enc.Encode(a))
				return
			}
		}
		fatalf("alert %s not found", os.Args[2])

	case "kill", "thaw":
		if len(os.Args) < 3 {
			fatalf("usage: backfire %s <alert-id>", os.Args[1])
		}
		actAlert(alertDir, os.Args[2], os.Args[1])

	case "release":
		must(netguard.ReleaseAll())
		fmt.Println("Released network isolation rules.")

	case "snapshot":
		home, err := targetHome()
		must(err)
		backend := snapshot.DetectBackend(home)
		fmt.Printf("Home %s filesystem backend: %s\n", home, backend)
		if len(os.Args) >= 3 && os.Args[2] == "create" {
			info, err := snapshot.Create(home, filepath.Join(dir, "snapshots"))
			must(err)
			fmt.Printf("Created snapshot: %s\n", info.SnapPath)
		}

	case "dashboard":
		addr := "127.0.0.1:7433"
		srv := &dashboard.Server{AlertDir: alertDir, ManifestPath: manifestPath}
		fmt.Printf("Backfire dashboard listening on http://%s\n", addr)
		must(http.ListenAndServe(addr, srv.Handler()))

	case "demo":
		runDemo(alertDir, manifestPath)

	default:
		usage()
		os.Exit(1)
	}
}

func runDaemon(m *baits.Manifest, alertDir string) {
	w, err := watcher.New()
	must(err)
	catByID := map[string]baits.Category{}
	for _, b := range m.Baits {
		must(w.Add(b.ID, b.Path))
		catByID[b.ID] = b.Category
	}
	fmt.Printf("Backfire armed: %d baits (fanotify perm_mode=%v)\n", len(m.Baits), w.PermMode())

	eng := classify.NewEngine()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err = w.Run(ctx, func(ev watcher.Event) watcher.Decision {
		v := eng.Evaluate(ev.PID, catByID[ev.BaitID], ev.Path, ev.IsWrite)
		var pids []uint32
		var cgFrozen, netIso bool
		dec := watcher.Allow
		if v.Freeze {
			dec = watcher.Deny
			pids, cgFrozen, _ = freezer.FreezeTree(ev.PID)
			if v.Isolate {
				if err := netguard.BlockProcesses(pids); err == nil {
					netIso = true
				}
			}
		}
		a := autopsy.Build(ev.BaitID, ev.Path, ev.IsWrite, ev.Held, v, pids, cgFrozen, netIso)
		_ = autopsy.Save(alertDir, a)
		fmt.Printf("[%s] %s touched %s -> %s (frozen=%v, net_blocked=%v)\n",
			a.ID, v.Severity, ev.BaitID, a.Status, cgFrozen, netIso)
		return dec
	})
	must(err)
}

func runDemo(alertDir, manifestPath string) {
	tmpHome, err := os.MkdirTemp("", "backfire-demo-home-*")
	must(err)
	defer os.RemoveAll(tmpHome)

	m, err := baits.Plant(tmpHome)
	must(err)
	must(baits.SaveManifest(manifestPath, m))

	// Spawn a harmless sleep process to represent an unvouched script in /tmp.
	cmd := exec.Command("/bin/sh", "-c", "sleep 2")
	must(cmd.Start())
	pid := uint32(cmd.Process.Pid)
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	eng := classify.NewEngine()
	b := m.Baits[0]
	v := eng.Evaluate(pid, b.Category, b.Path, false)
	a := autopsy.Build(b.ID, b.Path, false, false, v, []uint32{pid}, false, false)
	a.Status = "demo-caught"
	must(autopsy.Save(alertDir, a))

	fmt.Printf("Demo catch recorded!\n")
	fmt.Printf("  Alert ID: %s\n", a.ID)
	fmt.Printf("  Bait:     %s (%s)\n", b.ID, b.Path)
	fmt.Printf("  Severity: %s\n", v.Severity)
	fmt.Printf("  Reasons:  %v\n", v.Reasons)
	fmt.Printf("  Saved to: %s\n", filepath.Join(alertDir, a.ID+".json"))
	time.Sleep(100 * time.Millisecond)
}

func actAlert(alertDir, id, action string) {
	list, err := autopsy.LoadAll(alertDir)
	must(err)
	for _, a := range list {
		if a.ID != id {
			continue
		}
		if action == "kill" {
			must(freezer.KillTree(a.FrozenPIDs))
			a.Status = "killed"
		} else {
			must(freezer.Thaw(a.FrozenPIDs))
			a.Status = "thawed"
		}
		must(autopsy.Save(alertDir, a))
		fmt.Printf("Alert %s -> %s\n", id, a.Status)
		return
	}
	fatalf("alert %s not found", id)
}

func targetHome() (string, error) {
	if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
		return filepath.Join("/home", sudoUser), nil
	}
	return os.UserHomeDir()
}

func usage() {
	fmt.Print(`backfire — Linux behavioral infostealer & ransomware detector

Commands:
  plant               Plant decoy credential baits in your home directory
  daemon              Run the fanotify + cgroup v2 + nftables monitor (requires root)
  alerts              List recorded alerts
  autopsy <id>        Print full JSON forensic report for an alert
  kill <id>           Kill the frozen process tree for an alert
  thaw <id>           Thaw a frozen process tree
  release             Remove nftables network isolation rules
  snapshot [create]   Check Btrfs/ZFS snapshot support (or create a snapshot)
  dashboard           Start the local web dashboard on 127.0.0.1:7433
  demo                Run a safe local simulation and record an alert
`)
}

func must(err error) {
	if err != nil {
		fatalf("%v", err)
	}
}

func fatalf(f string, args ...any) {
	fmt.Fprintf(os.Stderr, "backfire: "+f+"\n", args...)
	os.Exit(1)
}
