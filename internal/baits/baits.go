// Package baits creates and manages realistic decoy credential files
// on Linux to trap infostealers and ransomware without interfering with
// legitimate developer tools.
package baits

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Category groups baits by target type so the classifier can detect
// cross-app sweeps (e.g. a single process touching SSH + browser + wallet).
type Category string

const (
	CatCredentials Category = "credentials"
	CatBrowser     Category = "browser"
	CatWallet      Category = "wallet"
	CatCloud       Category = "cloud"
)

// Bait describes a single planted decoy file.
type Bait struct {
	ID       string   `json:"id"`
	Category Category `json:"category"`
	Path     string   `json:"path"`
	Created  string   `json:"created"`
}

// Manifest tracks all planted baits for a protected user home directory.
type Manifest struct {
	HomeDir string `json:"home_dir"`
	Baits   []Bait `json:"baits"`
}

// DefaultSpecs returns the default Linux bait definitions relative to homeDir.
// It intentionally avoids files read by legitimate SDKs on startup (such as
// ~/.aws/credentials or ~/.kube/config) and instead uses realistic secondary
// or backup targets that stealers sweep.
func DefaultSpecs(homeDir string) []struct {
	ID       string
	Category Category
	RelPath  string
	Content  func() []byte
} {
	return []struct {
		ID       string
		Category Category
		RelPath  string
		Content  func() []byte
	}{
		{
			ID:       "ssh-backup-key",
			Category: CatCredentials,
			RelPath:  filepath.Join(".ssh", "id_ed25519_backup"),
			Content:  fakeSSHKey,
		},
		{
			ID:       "aws-backup-creds",
			Category: CatCloud,
			RelPath:  filepath.Join(".aws", "credentials.bak"),
			Content:  fakeAWSCreds,
		},
		{
			ID:       "git-creds-decoy",
			Category: CatCredentials,
			RelPath:  ".git-credentials.bak",
			Content:  fakeGitCreds,
		},
		{
			ID:       "browser-decoy-profile",
			Category: CatBrowser,
			RelPath:  filepath.Join(".config", "chromium-decoy", "Default", "Login Data"),
			Content:  fakeBrowserLogins,
		},
		{
			ID:       "wallet-seed-decoy",
			Category: CatWallet,
			RelPath:  filepath.Join("Documents", "wallet-recovery-backup.txt"),
			Content:  fakeWalletSeed,
		},
	}
}

// Plant creates all default bait files under homeDir if they do not already
// exist, returning the resulting Manifest. Existing user files are never overwritten.
func Plant(homeDir string) (*Manifest, error) {
	m := &Manifest{HomeDir: homeDir}
	now := time.Now().UTC()
	for _, spec := range DefaultSpecs(homeDir) {
		full := filepath.Join(homeDir, spec.RelPath)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return nil, fmt.Errorf("create bait dir for %s: %w", spec.ID, err)
		}
		if _, err := os.Stat(full); os.IsNotExist(err) {
			if err := os.WriteFile(full, spec.Content(), 0o600); err != nil {
				return nil, fmt.Errorf("write bait %s: %w", spec.ID, err)
			}
			// Set a realistic past modification time so stealers sorting by mtime don't skip it.
			past := now.Add(-14 * 24 * time.Hour)
			_ = os.Chtimes(full, past, past)
		}
		m.Baits = append(m.Baits, Bait{
			ID:       spec.ID,
			Category: spec.Category,
			Path:     full,
			Created:  now.Format(time.RFC3339),
		})
	}
	return m, nil
}

// SaveManifest atomically writes the manifest to disk with 0600 permissions.
func SaveManifest(path string, m *Manifest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadManifest reads a saved Manifest from disk.
func LoadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func fakeSSHKey() []byte {
	return []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n" +
		randHex(24) + "\n" +
		"-----END OPENSSH PRIVATE KEY-----\n")
}

func fakeAWSCreds() []byte {
	return []byte(fmt.Sprintf("[default]\naws_access_key_id = AKIA%s\naws_secret_access_key = %s\n",
		randHex(8), randHex(20)))
}

func fakeGitCreds() []byte {
	return []byte(fmt.Sprintf("https://deploy-bot:%s@github.com\n", randHex(16)))
}

func fakeBrowserLogins() []byte {
	return []byte("SQLite format 3\x00" + randHex(32))
}

func fakeWalletSeed() []byte {
	return []byte("abandon ability able about above absent absorb abstract absurd abuse access accident " +
		randHex(6) + "\n")
}
