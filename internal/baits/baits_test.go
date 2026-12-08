package baits

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPlantAndManifest(t *testing.T) {
	home := t.TempDir()
	m, err := Plant(home)
	if err != nil {
		t.Fatalf("Plant failed: %v", err)
	}
	if len(m.Baits) != 5 {
		t.Fatalf("expected 5 baits, got %d", len(m.Baits))
	}
	for _, b := range m.Baits {
		info, err := os.Stat(b.Path)
		if err != nil {
			t.Fatalf("bait %s missing: %v", b.ID, err)
		}
		if info.Size() == 0 {
			t.Fatalf("bait %s is empty", b.ID)
		}
	}

	manifestPath := filepath.Join(t.TempDir(), "baits.json")
	if err := SaveManifest(manifestPath, m); err != nil {
		t.Fatalf("SaveManifest failed: %v", err)
	}
	loaded, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest failed: %v", err)
	}
	if len(loaded.Baits) != len(m.Baits) {
		t.Fatalf("loaded %d baits, want %d", len(loaded.Baits), len(m.Baits))
	}
}

func TestPlantDoesNotOverwriteExisting(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, ".git-credentials.bak")
	sentinel := []byte("user-custom-data")
	if err := os.WriteFile(target, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Plant(home); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("existing file overwritten: got %q", got)
	}
}
