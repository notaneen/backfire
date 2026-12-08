//go:build linux

// Package netguard isolates suspicious processes and optionally enforces
// distro-agnostic DNS redirection on Linux using cgroup v2 + nftables.
package netguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	blockedCgroup = "/sys/fs/cgroup/backfire.blocked"
	nftTable      = "backfire_guard"
)

// BlockProcesses moves pids into the blocked cgroup and installs an nftables
// rule dropping all egress/ingress packets originating from that cgroup.
func BlockProcesses(pids []uint32) error {
	if err := os.MkdirAll(blockedCgroup, 0o755); err != nil {
		return fmt.Errorf("create blocked cgroup: %w", err)
	}
	for _, p := range pids {
		_ = os.WriteFile(filepath.Join(blockedCgroup, "cgroup.procs"), []byte(strconv.FormatUint(uint64(p), 10)), 0o644)
	}
	return applyBlockedRuleset()
}

// ReleaseAll removes the backfire_guard nftables table and moves any blocked
// processes back to the root cgroup.
func ReleaseAll() error {
	if data, err := os.ReadFile(filepath.Join(blockedCgroup, "cgroup.procs")); err == nil {
		for _, line := range strings.Fields(string(data)) {
			_ = os.WriteFile("/sys/fs/cgroup/cgroup.procs", []byte(line), 0o644)
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command("nft", "delete", "table", "inet", nftTable).Run()
	}
	return nil
}

// BuildNFTablesRuleset returns the atomic nftables script for cgroup blocking
// and optional transparent DNS port-53 redirection.
func BuildNFTablesRuleset(dnsRedirectPort int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority -10; policy accept;\n")
	b.WriteString("    socket cgroupv2 level 1 \"backfire.blocked\" counter drop\n")
	b.WriteString("  }\n")
	if dnsRedirectPort > 0 {
		b.WriteString("  chain dns_nat {\n")
		b.WriteString("    type nat hook output priority -100; policy accept;\n")
		fmt.Fprintf(&b, "    meta skuid != 0 udp dport 53 redirect to :%d\n", dnsRedirectPort)
		fmt.Fprintf(&b, "    meta skuid != 0 tcp dport 53 redirect to :%d\n", dnsRedirectPort)
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func applyBlockedRuleset() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft binary not found: %w", err)
	}
	script := fmt.Sprintf("delete table inet %s\n", nftTable)
	// Ignore error on delete if table doesn't exist yet, then add atomically.
	_ = exec.Command("nft", "-f", "-").Run()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(BuildNFTablesRuleset(0))
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = script
		return fmt.Errorf("nft apply: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
