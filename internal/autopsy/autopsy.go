//go:build linux

// Package autopsy builds and persists forensic incident reports, binary
// SHA-256 hashes, network connections, and sanitized IOCs.
package autopsy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"backfire/internal/classify"
	"backfire/internal/netflight"
)

// Alert represents a recorded bait detection and its forensic autopsy.
type Alert struct {
	ID          string                 `json:"id"`
	Timestamp   string                 `json:"timestamp"`
	BaitID      string                 `json:"bait_id"`
	BaitPath    string                 `json:"bait_path"`
	IsWrite     bool                   `json:"is_write"`
	Held        bool                   `json:"held"`
	Status      string                 `json:"status"` // "frozen", "killed", "thawed", "noted"
	FrozenPIDs  []uint32               `json:"frozen_pids,omitempty"`
	CgroupFreez bool                   `json:"cgroup_freeze"`
	NetIsolated bool                   `json:"net_isolated"`
	BinarySHA   string                 `json:"binary_sha256,omitempty"`
	Verdict     classify.Verdict       `json:"verdict"`
	Connections []netflight.Connection `json:"connections,omitempty"`
}

// Build constructs an Alert with binary hash and live socket snapshot.
func Build(baitID, baitPath string, isWrite, held bool, v classify.Verdict, pids []uint32, cgroupFreez, netIso bool) *Alert {
	now := time.Now().UTC()
	status := "noted"
	if v.Freeze {
		status = "frozen"
	}
	var sha string
	if len(v.Chain) > 0 && v.Chain[0].Exe != "" {
		sha = hashFile(v.Chain[0].Exe)
	}
	var conns []netflight.Connection
	for _, p := range pids {
		conns = append(conns, netflight.SnapshotPID(p)...)
	}
	return &Alert{
		ID:          fmt.Sprintf("%d", now.UnixNano()),
		Timestamp:   now.Format(time.RFC3339),
		BaitID:      baitID,
		BaitPath:    baitPath,
		IsWrite:     isWrite,
		Held:        held,
		Status:      status,
		FrozenPIDs:  pids,
		CgroupFreez: cgroupFreez,
		NetIsolated: netIso,
		BinarySHA:   sha,
		Verdict:     v,
		Connections: conns,
	}
}

// Save writes an alert JSON file into alertDir.
func Save(alertDir string, a *Alert) error {
	if err := os.MkdirAll(alertDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(alertDir, a.ID+".json")
	return os.WriteFile(p, data, 0o600)
}

// LoadAll returns all saved alerts sorted newest-first.
func LoadAll(alertDir string) ([]*Alert, error) {
	entries, err := os.ReadDir(alertDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Alert
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(alertDir, e.Name()))
		if err != nil {
			continue
		}
		var a Alert
		if json.Unmarshal(raw, &a) == nil {
			out = append(out, &a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp > out[j].Timestamp })
	return out, nil
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
