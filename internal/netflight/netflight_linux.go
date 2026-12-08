//go:build linux

// Package netflight records active outbound TCP/UDP sockets per PID on Linux
// by matching /proc/<pid>/fd socket inodes against /proc/<pid>/net/tcp{,6}
// and udp{,6}, giving post-catch autopsies visibility into external connections.
package netflight

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Connection describes an active network socket held by a process.
type Connection struct {
	Proto      string `json:"proto"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	State      string `json:"state"`
}

// SnapshotPID returns all active non-listening TCP/UDP connections currently
// held by pid.
func SnapshotPID(pid uint32) []Connection {
	inodes := socketInodes(pid)
	if len(inodes) == 0 {
		return nil
	}
	var out []Connection
	for _, spec := range []struct {
		proto string
		file  string
		v6    bool
	}{
		{"tcp", fmt.Sprintf("/proc/%d/net/tcp", pid), false},
		{"tcp6", fmt.Sprintf("/proc/%d/net/tcp6", pid), true},
		{"udp", fmt.Sprintf("/proc/%d/net/udp", pid), false},
		{"udp6", fmt.Sprintf("/proc/%d/net/udp6", pid), true},
	} {
		raw, err := os.ReadFile(spec.file)
		if err != nil {
			continue
		}
		out = append(out, ParseProcNet(string(raw), spec.proto, spec.v6, inodes)...)
	}
	return out
}

// ParseProcNet parses /proc/<pid>/net/{tcp,udp} lines and filters by socket inodes.
func ParseProcNet(content, proto string, v6 bool, inodes map[string]bool) []Connection {
	var conns []Connection
	lines := strings.Split(content, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		inode := fields[9]
		if inodes != nil && !inodes[inode] {
			continue
		}
		stateHex := fields[3]
		if stateHex == "0A" { // TCP_LISTEN
			continue
		}
		local := decodeAddr(fields[1], v6)
		remote := decodeAddr(fields[2], v6)
		conns = append(conns, Connection{
			Proto:      proto,
			LocalAddr:  local,
			RemoteAddr: remote,
			State:      tcpStateName(stateHex),
		})
	}
	return conns
}

func socketInodes(pid uint32) map[string]bool {
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	inodes := make(map[string]bool)
	for _, e := range entries {
		link, err := os.Readlink(fdDir + "/" + e.Name())
		if err != nil {
			continue
		}
		if rest, ok := strings.CutPrefix(link, "socket:["); ok {
			if ino, ok := strings.CutSuffix(rest, "]"); ok {
				inodes[ino] = true
			}
		}
	}
	return inodes
}

func decodeAddr(hexAddr string, v6 bool) string {
	ipHex, portHex, ok := strings.Cut(hexAddr, ":")
	if !ok {
		return hexAddr
	}
	port, _ := strconv.ParseUint(portHex, 16, 16)
	if !v6 && len(ipHex) == 8 {
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err == nil {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(v))
			return fmt.Sprintf("%s:%d", net.IP(b[:]).String(), port)
		}
	}
	return fmt.Sprintf("%s:%d", ipHex, port)
}

func tcpStateName(hexState string) string {
	switch hexState {
	case "01":
		return "ESTABLISHED"
	case "02":
		return "SYN_SENT"
	case "03":
		return "SYN_RECV"
	case "06":
		return "TIME_WAIT"
	case "07":
		return "CLOSE"
	default:
		return hexState
	}
}
