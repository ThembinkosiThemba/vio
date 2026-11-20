// Package workspace is the local folder the agent may read: the project the
// operator is working on. Access is granted per folder by the operator, and
// every path the agent asks for is scoped to that folder in code. See
// specs/plan.md §5.19.
package workspace

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ThembinkosiThemba/vio/internal/fsutil"
)

// Workspace is a granted folder.
type Workspace struct {
	// Root is absolute with symlinks resolved, so scope checks compare real paths.
	Root string
}

// Open returns the workspace rooted at dir.
func Open(dir string) (*Workspace, error) {
	root, err := Canonical(dir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", dir)
	}
	return &Workspace{Root: root}, nil
}

// Canonical returns dir as an absolute, symlink-free path.
func Canonical(dir string) (string, error) {
	if strings.HasPrefix(dir, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, strings.TrimPrefix(dir, "~"))
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// ErrOutside means a path resolves outside the workspace.
var ErrOutside = errors.New("outside the workspace")

// Resolve maps a path the agent gave (relative to the root, or absolute) to a
// real path inside the workspace. Symlinks are followed before the check, so a
// link pointing out of the folder is rejected.
func (w *Workspace) Resolve(p string) (string, error) {
	if p == "" {
		p = "."
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(w.Root, p)
	}
	// Check the path as written first, so nothing outside the folder is even
	// stat'ed, then again after following symlinks.
	p = filepath.Clean(p)
	if !Within(w.Root, p) {
		return "", fmt.Errorf("%s is %w (%s)", p, ErrOutside, w.Root)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	if !Within(w.Root, real) {
		return "", fmt.Errorf("%s is %w (%s)", p, ErrOutside, w.Root)
	}
	return real, nil
}

// Rel returns p relative to the root, with forward slashes, for display.
func (w *Workspace) Rel(p string) string {
	r, err := filepath.Rel(w.Root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

// Within reports whether p is root or inside it. Both must be clean absolute
// paths. Windows and macOS file systems ignore case, so the check does too.
func Within(root, p string) bool {
	if foldCase {
		root, p = strings.ToLower(root), strings.ToLower(p)
	}
	r, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) && !filepath.IsAbs(r)
}

var foldCase = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

func samePath(a, b string) bool {
	if foldCase {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// Broad reports whether dir is too wide to offer as a workspace, with a
// reason: a filesystem root, the home folder or its parent, a system folder,
// or one of vio's own folders. avoid lists vio's config and state dirs.
func Broad(dir string, avoid ...string) (bool, string) {
	if c, err := Canonical(dir); err == nil {
		dir = c // compare long, real paths (Windows 8.3 names, symlinks)
	}
	if filepath.Dir(dir) == dir {
		return true, "it is the root of a drive"
	}
	if home, err := os.UserHomeDir(); err == nil {
		if h, err := Canonical(home); err == nil {
			if samePath(dir, h) {
				return true, "it is your home folder"
			}
			if samePath(dir, filepath.Dir(h)) {
				return true, "it holds every user's home folder"
			}
		}
	}
	for _, a := range avoid {
		if c, err := Canonical(a); err == nil && Within(c, dir) {
			return true, "it holds vio's own settings or state"
		}
	}
	for _, s := range systemDirs() {
		if samePath(dir, s) {
			return true, "it is a system folder"
		}
	}
	return false, ""
}

func systemDirs() []string {
	if runtime.GOOS == "windows" {
		var out []string
		for _, env := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
			if v := os.Getenv(env); v != "" {
				out = append(out, filepath.Clean(v))
			}
		}
		return out
	}
	return []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys",
		"/tmp", "/usr", "/var", "/Applications", "/Library", "/System", "/Users", "/Volumes", "/private"}
}

// Store is the operator's list of remembered folders, one path per line.
type Store struct{ File string }

func (s Store) load() ([]string, error) {
	data, err := os.ReadFile(s.File)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

func (s Store) save(dirs []string) error {
	var b strings.Builder
	b.WriteString("# Folders vio may read without asking. Remove a line to revoke it.\n")
	for _, d := range dirs {
		b.WriteString(d + "\n")
	}
	return fsutil.WriteFileAtomic(s.File, []byte(b.String()), 0o600)
}

// Covering returns the remembered folder that grants dir (dir itself or a
// parent of it), or "".
func (s Store) Covering(dir string) (string, error) {
	dirs, err := s.load()
	if err != nil {
		return "", err
	}
	for _, d := range dirs {
		if Within(d, dir) {
			return d, nil
		}
	}
	return "", nil
}

// Remember adds dir.
func (s Store) Remember(dir string) error {
	dirs, err := s.load()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(dirs, func(d string) bool { return samePath(d, dir) }) {
		return nil
	}
	return s.save(append(dirs, dir))
}

// Forget removes the entry that grants dir and returns it ("" if none did).
func (s Store) Forget(dir string) (string, error) {
	dirs, err := s.load()
	if err != nil {
		return "", err
	}
	for i, d := range dirs {
		if Within(d, dir) {
			return d, s.save(slices.Delete(dirs, i, i+1))
		}
	}
	return "", nil
}
