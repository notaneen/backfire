//go:build linux

package provenance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRootOnlyRejectsTempDir(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "evil")
	if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := RootOnly(f); ok {
		t.Fatalf("expected RootOnly(%s) to be false", f)
	}
}

func TestImmutableStoreDetection(t *testing.T) {
	cases := map[string]string{
		"/snap/firefox/123/usr/lib/firefox/firefox":       "snap:firefox",
		"/var/lib/flatpak/app/org.gnome.gedit/x86_64/bin": "flatpak:org.gnome.gedit",
		"/nix/store/abc123-python3-3.12/bin/python3":      "nix:abc123-python3-3.12",
		"/usr/bin/python3":                                "",
	}
	for path, want := range cases {
		if got := immutableStore(path); got != want {
			t.Errorf("immutableStore(%q) = %q, want %q", path, got, want)
		}
	}
}
