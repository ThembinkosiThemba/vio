package workspace

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// skipDirs are never descended into when listing: they are large, generated,
// or hold version-control internals rather than the project.
var skipDirs = []string{".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "__pycache__",
	".next", ".nuxt", "dist", "build", "target", ".cache", ".idea", ".vscode"}

// SkipDir reports whether a directory name is skipped by List and by uploads.
func SkipDir(name string) bool { return slices.Contains(skipDirs, name) }

// List returns a tree of the files under p, up to depth levels and max
// entries, one per line, directories ending in "/".
func (w *Workspace) List(p string, depth, max int) (string, error) {
	root, err := w.Resolve(p)
	if err != nil {
		return "", err
	}
	if depth <= 0 {
		depth = 2
	}
	if max <= 0 {
		max = 300
	}
	var b strings.Builder
	n := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if path == root {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		level := strings.Count(rel, string(filepath.Separator)) + 1
		if n >= max {
			return fs.SkipAll
		}
		n++
		indent := strings.Repeat("  ", level-1)
		if d.IsDir() {
			if SkipDir(d.Name()) {
				fmt.Fprintf(&b, "%s%s/ (skipped)\n", indent, d.Name())
				return fs.SkipDir
			}
			fmt.Fprintf(&b, "%s%s/\n", indent, d.Name())
			if level >= depth {
				return fs.SkipDir
			}
			return nil
		}
		size := ""
		if info, err := d.Info(); err == nil {
			size = " " + humanSize(info.Size())
		}
		fmt.Fprintf(&b, "%s%s%s\n", indent, d.Name(), size)
		return nil
	})
	if err != nil {
		return "", err
	}
	if n >= max {
		fmt.Fprintf(&b, "… stopped after %d entries; list a subfolder for more\n", max)
	}
	if n == 0 {
		b.WriteString("(empty)\n")
	}
	return b.String(), nil
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%dB", n)
}

// SecretFile reports whether a file's whole content is secret, by name. Such
// files are never read into the model's context; env files return their
// variable names only.
func SecretFile(name string) (secret, envFile bool) {
	base := strings.ToLower(filepath.Base(name))
	switch {
	case base == ".env" || (strings.HasPrefix(base, ".env.") && !envTemplate(base)) || strings.HasSuffix(base, ".env"):
		return true, true
	case strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub"):
		return true, false
	case slices.Contains([]string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"}, filepath.Ext(base)):
		return true, false
	case slices.Contains([]string{"credentials", "credentials.json", "credentials.yaml", ".netrc", ".pgpass", ".htpasswd", "secrets.yaml", "secrets.yml", "secrets.json"}, base):
		return true, false
	}
	return false, false
}

func envTemplate(base string) bool {
	for _, s := range []string{".example", ".sample", ".template", ".dist", ".defaults"} {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

var envLine = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)

// EnvNames returns the variable names assigned in an env file, never values.
func EnvNames(data []byte) []string {
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if m := envLine.FindStringSubmatch(l); m != nil && !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// ErrSecret means a file holds secrets and is not readable by the agent.
var ErrSecret = errors.New("holds secrets; vio doesn't read it into the conversation")

// Read returns up to max bytes of a text file. The caller must still redact
// it. Secret files are refused, except env files, which yield their variable
// names. Binary files are refused.
func (w *Workspace) Read(p string, max int64) (text string, truncated bool, err error) {
	real, err := w.Resolve(p)
	if err != nil {
		return "", false, err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", false, err
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("%s is a folder; list it instead", w.Rel(real))
	}
	f, err := os.Open(real)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	if secret, env := SecretFile(real); secret {
		if !env {
			return "", false, fmt.Errorf("%s %w", w.Rel(real), ErrSecret)
		}
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return "", false, err
		}
		names := EnvNames(data)
		return fmt.Sprintf("%s is an env file. Values are hidden from you; it sets: %s\n", w.Rel(real), strings.Join(names, ", ")), false, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return "", false, err
	}
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return "", false, fmt.Errorf("%s is a binary file", w.Rel(real))
	}
	if int64(len(data)) > max {
		return string(data[:max]), true, nil
	}
	return string(data), false, nil
}
