package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newWS(t *testing.T) *Workspace {
	t.Helper()
	dir := t.TempDir()
	for p, body := range map[string]string{
		"src/index.js":  "console.log(1)\n",
		".env":          "DATABASE_URL=postgres://u:p@db/x\nexport SESSION_SECRET=abc\n",
		"certs/tls.key": "-----BEGIN PRIVATE KEY-----\n",
	} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestResolveScope(t *testing.T) {
	w := newWS(t)
	for _, tt := range []struct {
		p       string
		outside bool
	}{
		{"src/../src/index.js", false},
		{"..", true},
		{"../does-not-exist", true}, // refused before anything outside is stat'ed
		{filepath.Dir(w.Root), true},
	} {
		_, err := w.Resolve(tt.p)
		if errors.Is(err, ErrOutside) != tt.outside {
			t.Errorf("Resolve(%q) err = %v, want outside=%v", tt.p, err, tt.outside)
		}
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(w.Root, "escape")); err != nil {
		t.Logf("symlinks unavailable, skipping escape check: %v", err)
		return
	}
	if _, err := w.Resolve("escape"); !errors.Is(err, ErrOutside) {
		t.Errorf("symlink out of the workspace: err = %v", err)
	}
}

func TestReadNeverReturnsSecrets(t *testing.T) {
	w := newWS(t)
	env, _, err := w.Read(".env", 1<<16)
	if err != nil || !strings.Contains(env, "DATABASE_URL, SESSION_SECRET") || strings.Contains(env, "postgres://") || strings.Contains(env, "abc") {
		t.Errorf(".env = %q, %v", env, err)
	}
	if _, _, err := w.Read("certs/tls.key", 1<<16); !errors.Is(err, ErrSecret) {
		t.Errorf("key file err = %v", err)
	}
}

func TestBroad(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	cfg := t.TempDir()
	for _, tt := range []struct {
		dir  string
		want bool
	}{
		{home, true},
		{filepath.VolumeName(home) + string(filepath.Separator), true},
		{cfg, true},
		{filepath.Join(home, "code", "shop"), false},
	} {
		if got, why := Broad(tt.dir, cfg); got != tt.want {
			t.Errorf("Broad(%q) = %v (%s), want %v", tt.dir, got, why, tt.want)
		}
	}
}
