# Backfire

**A lightweight, zero-dependency Linux behavioral infostealer and ransomware tripwire.**

Backfire plants realistic decoy credentials in high-value user directories, monitors them synchronously in the kernel via `fanotify`, inspects offending processes in `/proc` for fileless execution or injection, freezes entire process trees in a tamper-proof `cgroup v2` freezer, and isolates them with `nftables`.

---

## Architecture

```text
  Process opens a decoy bait
             │
             ▼
     fanotify (FAN_OPEN_PERM) ──► Pauses opener inside open()
             │
             ▼
   Provenance & /proc/memcheck ──► Package owner? Root-only? /memfd:? LD_PRELOAD? rwxp?
             │
             ▼
     Behavioral Classifier ──────► Ancestor chain, cross-category sweep, write burst
             │
     ┌───────┴───────────────────────────┐
     ▼                                   ▼
  Trusted (Info)                   Critical / Suspicious
  Allow open()                     1. Deny open() + Freeze tree (cgroup v2)
                                   2. Block network (cgroup v2 + nftables)
                                   3. Snapshot sockets (/proc/<pid>/net/*)
                                   4. Save forensic autopsy + alert
```

---

## Key Capabilities

| Component | Package | Mechanism |
|---|---|---|
| **Decoy Baits** | `internal/baits` | Plants fake SSH keys, AWS backup creds, `.git-credentials.bak`, Chromium `Login Data`, and wallet seed backups without touching files read by real SDKs. |
| **Kernel Watcher** | `internal/watcher` | Pure-Go `fanotify` syscalls (`amd64`/`arm64`) with `FAN_OPEN_PERM` synchronous holding and automatic `FAN_OPEN` fallback. |
| **Provenance** | `internal/provenance` | Verifies end-to-end root ownership and backing by `dpkg`, `rpm`, `pacman`, `apk`, `snap`, `flatpak`, or `/nix/store`. |
| **Memory & Fileless Checks** | `internal/memcheck` | Inspects `/proc/<pid>` for `/memfd:` fileless execution, deleted binaries, `LD_PRELOAD` injection, and anonymous `rwxp` mappings. |
| **Behavioral Classifier** | `internal/classify` | Walks `/proc` ancestor chains, flags shell/interpreter go-betweens, and escalates cross-category sweeps and multi-directory write bursts. |
| **Tamper-Proof Freezer** | `internal/freezer` | Moves process trees into `/sys/fs/cgroup/backfire.frozen` (un-thawable by non-root `SIGCONT`), with `SIGSTOP` fallback on older kernels. |
| **Network Isolation** | `internal/netguard` | Isolates blocked PIDs via `backfire.blocked` cgroups + atomic `nftables` rules, with optional transparent port-53 DNS redirection. |
| **Ransomware Snapshots** | `internal/snapshot` | Detects Btrfs/ZFS mounts, creates read-only snapshots, and restores files non-destructively (preserving `.damaged` copies). |
| **Network Flight & Autopsy** | `internal/netflight`, `internal/autopsy` | Correlates `/proc/<pid>/fd` socket inodes with `/proc/<pid>/net/{tcp,udp}` and saves JSON forensic reports with SHA-256 hashes. |
| **Web Dashboard** | `internal/dashboard` | Zero-CGo localhost UI (`127.0.0.1:7433`) with live alert cards and `Kill Tree` / `Thaw` controls. |

---

## Quick Start

### Build & Test
```bash
go test -v ./...
go build -o backfire ./cmd/backfire
```

### Safe Local Demo (No Root Required)
```bash
./backfire demo
./backfire alerts
./backfire dashboard
```

### Live Protection (Requires Root)
```bash
sudo ./backfire plant
sudo ./backfire daemon
```

---

## CLI Reference

| Command | Description |
|---|---|
| `backfire plant` | Plant decoy credential baits in your home directory |
| `backfire daemon` | Start the `fanotify` + `cgroup v2` + `nftables` monitor (root required) |
| `backfire alerts` | List recorded alerts |
| `backfire autopsy <id>` | Print the full JSON forensic report for an alert |
| `backfire kill <id>` | Kill the frozen process tree for an alert |
| `backfire thaw <id>` | Thaw a frozen process tree |
| `backfire release` | Remove `nftables` isolation rules |
| `backfire snapshot [create]` | Check Btrfs/ZFS support or create a read-only snapshot |
| `backfire dashboard` | Serve the local web dashboard on `http://127.0.0.1:7433` |
| `backfire demo` | Run a safe local simulation and record an alert |

---

## License

MIT — see [LICENSE](LICENSE).
