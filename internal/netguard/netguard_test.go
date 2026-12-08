//go:build linux

package netguard

import (
	"strings"
	"testing"
)

func TestBuildNFTablesRuleset(t *testing.T) {
	plain := BuildNFTablesRuleset(0)
	if !strings.Contains(plain, `socket cgroupv2 level 1 "backfire.blocked" counter drop`) {
		t.Fatalf("missing cgroupv2 drop rule in %s", plain)
	}
	if strings.Contains(plain, "dns_nat") {
		t.Fatalf("unexpected dns_nat when redirect port is 0")
	}

	withDNS := BuildNFTablesRuleset(5353)
	if !strings.Contains(withDNS, "redirect to :5353") {
		t.Fatalf("missing DNS redirect rule in %s", withDNS)
	}
}
