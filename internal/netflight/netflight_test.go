//go:build linux

package netflight

import "testing"

func TestParseProcNet(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 00000000 100 0 0 10 0
   1: 0A00020F:A1B2 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 2002 1 00000000 20 4 30 10 -1
`
	inodes := map[string]bool{"1001": true, "2002": true}
	conns := ParseProcNet(sample, "tcp", false, inodes)
	if len(conns) != 1 {
		t.Fatalf("got %d conns, want 1 (LISTEN should be skipped)", len(conns))
	}
	if conns[0].RemoteAddr != "8.8.8.8:443" || conns[0].State != "ESTABLISHED" {
		t.Fatalf("unexpected conn: %+v", conns[0])
	}
}
