// Package deploy turns a project folder into a deterministic deploy recipe:
// what the project is, how to containerise it, which port it listens on and
// which env vars it needs. Detection is code, never a prompt, so the same
// project always yields the same recipe. See specs/plan.md §5.18.
package deploy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Stacks vio recognises.
const (
	StackDocker = "docker" // the project ships its own Dockerfile
	StackNode   = "node"
	StackGo     = "go"
	StackPython = "python"
	StackStatic = "static"
)

// Proxies.
const (
	ProxyNginx = "nginx"
	ProxyCaddy = "caddy"
)

// Recipe is everything vio decided about a project.
type Recipe struct {
	Stack      string
	Port       int    // port the app listens on inside the container
	Dockerfile string // generated Dockerfile; empty when the project has its own
	Proxy      string // nginx unless the project ships a Caddyfile
	EnvNames   []string
	Notes      []string // things the operator should know or decide
}

// defaultPorts is the port each stack listens on unless the project says otherwise.
var defaultPorts = map[string]int{StackNode: 3000, StackGo: 8080, StackPython: 8000, StackStatic: 80}

// Inspect reads a project and returns its recipe. fsys is rooted at the project.
func Inspect(fsys fs.FS) (Recipe, error) {
	r := Recipe{Proxy: ProxyNginx}
	has := func(name string) bool {
		_, err := fs.Stat(fsys, name)
		return err == nil
	}
	read := func(name string) string {
		b, err := fs.ReadFile(fsys, name)
		if err != nil || len(b) > 1<<20 {
			return ""
		}
		return string(b)
	}
	if has("Caddyfile") {
		r.Proxy = ProxyCaddy
	}
	for _, f := range []string{".env.example", ".env.sample", ".env.template", ".env"} {
		for _, n := range envNames(read(f)) {
			if !slices.Contains(r.EnvNames, n) {
				r.EnvNames = append(r.EnvNames, n)
			}
		}
	}
	if has("compose.yaml") || has("docker-compose.yml") || has("compose.yml") || has("docker-compose.yaml") {
		r.Notes = append(r.Notes, "A compose file is present; vio deploys the Dockerfile as one container and ignores compose for now.")
	}

	switch {
	case has("Dockerfile"):
		r.Stack = StackDocker
		r.Port = exposedPort(read("Dockerfile"))
		if r.Port == 0 {
			r.Port = 8080
			r.Notes = append(r.Notes, "The Dockerfile has no EXPOSE line; assuming the app listens on 8080. Tell vio if it's different.")
		}
		return r, nil
	case has("package.json"):
		r.Stack = StackNode
		r.Port = defaultPorts[StackNode]
		df, notes, err := nodeDockerfile(read("package.json"), has("package-lock.json"))
		if err != nil {
			return r, err
		}
		r.Dockerfile, r.Notes = df, append(r.Notes, notes...)
	case has("go.mod"):
		r.Stack = StackGo
		r.Port = defaultPorts[StackGo]
		df, notes := goDockerfile(fsys, read("go.mod"))
		r.Dockerfile, r.Notes = df, append(r.Notes, notes...)
	case has("requirements.txt") || has("pyproject.toml"):
		r.Stack = StackPython
		r.Port = defaultPorts[StackPython]
		df, notes := pythonDockerfile(read("Procfile"), has("requirements.txt"))
		r.Dockerfile, r.Notes = df, append(r.Notes, notes...)
	case has("index.html"):
		r.Stack = StackStatic
		r.Port = defaultPorts[StackStatic]
		r.Dockerfile = "FROM nginx:1.27-alpine\nCOPY . /usr/share/nginx/html\nEXPOSE 80\n"
	default:
		return r, fmt.Errorf("can't tell what this project is: no Dockerfile, package.json, go.mod, requirements.txt, pyproject.toml or index.html at its root")
	}
	return r, nil
}

var exposeRE = regexp.MustCompile(`(?im)^\s*EXPOSE\s+(\d+)`)

func exposedPort(dockerfile string) int {
	if m := exposeRE.FindStringSubmatch(dockerfile); m != nil {
		if p, err := strconv.Atoi(m[1]); err == nil && p > 0 && p < 65536 {
			return p
		}
	}
	return 0
}

var envNameRE = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)

func envNames(s string) []string {
	var out []string
	for _, m := range envNameRE.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

func nodeDockerfile(pkgJSON string, lock bool) (string, []string, error) {
	var pkg struct {
		Main    string            `json:"main"`
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(pkgJSON), &pkg); err != nil {
		return "", nil, fmt.Errorf("package.json: %w", err)
	}
	var notes []string
	install := "npm install"
	if lock {
		install = "npm ci"
	}
	start := `["npm", "start"]`
	if pkg.Scripts["start"] == "" {
		main := pkg.Main
		if main == "" {
			main = "index.js"
			notes = append(notes, "package.json has no start script or main; assuming `node index.js`.")
		}
		start = fmt.Sprintf(`["node", %q]`, main)
	}
	build := ""
	if pkg.Scripts["build"] != "" {
		build = "RUN npm run build\n"
	}
	df := "FROM node:22-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN " + install + "\nCOPY . .\n" + build +
		"RUN npm prune --omit=dev\nENV NODE_ENV=production PORT=3000\nEXPOSE 3000\nUSER node\nCMD " + start + "\n"
	notes = append(notes, "The app must listen on the PORT environment variable (3000).")
	return df, notes, nil
}

var goVersionRE = regexp.MustCompile(`(?m)^go\s+(\d+\.\d+)`)

func goDockerfile(fsys fs.FS, gomod string) (string, []string) {
	ver := "1.26"
	if m := goVersionRE.FindStringSubmatch(gomod); m != nil {
		ver = m[1]
	}
	pkg, notes := goMainPackage(fsys)
	df := "FROM golang:" + ver + "-alpine AS build\nWORKDIR /src\nCOPY go.* ./\nRUN go mod download\nCOPY . .\n" +
		"RUN CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w\" -o /out/app " + pkg + "\n\n" +
		"FROM alpine:3.20\nRUN adduser -D -H app\nCOPY --from=build /out/app /usr/local/bin/app\nENV PORT=8080\nEXPOSE 8080\nUSER app\nCMD [\"app\"]\n"
	return df, append(notes, "The app must listen on the PORT environment variable (8080).")
}

// goMainPackage finds the package to build: the root if it is package main,
// else the only directory under cmd/.
func goMainPackage(fsys fs.FS) (string, []string) {
	if isMain(fsys, ".") {
		return ".", nil
	}
	entries, _ := fs.ReadDir(fsys, "cmd")
	var mains []string
	for _, e := range entries {
		if e.IsDir() && isMain(fsys, path.Join("cmd", e.Name())) {
			mains = append(mains, "./cmd/"+e.Name())
		}
	}
	if len(mains) == 1 {
		return mains[0], nil
	}
	if len(mains) > 1 {
		return mains[0], []string{fmt.Sprintf("Several commands under cmd/ (%s); building %s. Tell vio if it should be another.", strings.Join(mains, ", "), mains[0])}
	}
	return ".", []string{"No main package found at the root or under cmd/; the build will likely fail."}
}

func isMain(fsys fs.FS, dir string) bool {
	entries, _ := fs.ReadDir(fsys, dir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := fsys.Open(path.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if l := strings.TrimSpace(sc.Text()); strings.HasPrefix(l, "package ") {
				f.Close()
				return l == "package main"
			}
		}
		f.Close()
	}
	return false
}

func pythonDockerfile(procfile string, requirements bool) (string, []string) {
	var notes []string
	install := "RUN pip install --no-cache-dir .\n"
	if requirements {
		install = "COPY requirements.txt ./\nRUN pip install --no-cache-dir -r requirements.txt\n"
	}
	cmd := ""
	for _, l := range strings.Split(procfile, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "web:"); ok {
			cmd = strings.TrimSpace(rest)
		}
	}
	if cmd == "" {
		cmd = "python app.py"
		notes = append(notes, "No Procfile `web:` line; assuming `python app.py`. Add a Procfile (e.g. `web: gunicorn app:app -b 0.0.0.0:$PORT`) to change it.")
	}
	df := "FROM python:3.12-slim\nWORKDIR /app\n" + install + "COPY . .\nRUN useradd -M app\nENV PORT=8000 PYTHONUNBUFFERED=1\nEXPOSE 8000\nUSER app\n" +
		"CMD [\"sh\", \"-c\", " + strconv.Quote(cmd) + "]\n"
	return df, append(notes, "The app must listen on the PORT environment variable (8000).")
}

var appRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)

// CheckApp validates an app name; it becomes part of paths, container and
// image names, and proxy file names.
func CheckApp(name string) error {
	if !appRE.MatchString(name) {
		return fmt.Errorf("app name %q must be 2-32 lowercase letters, digits or dashes", name)
	}
	return nil
}

// AppName derives a default app name from a folder name.
func AppName(folder string) string {
	s := strings.ToLower(folder)
	s = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 32 {
		s = strings.Trim(s[:32], "-")
	}
	if CheckApp(s) != nil {
		return "app"
	}
	return s
}

// HostPort is the loopback port the proxy forwards to for app. It is derived
// from the name so that every tool in one plan agrees on it without the host
// having it yet.
func HostPort(app string) int {
	h := fnv.New32a()
	h.Write([]byte(app))
	return 8001 + int(h.Sum32()%998)
}

// Dir is where an app lives on the host.
func Dir(app string) string { return "/srv/" + app }

// Image is the local image tag for a release.
func Image(app, release string) string { return "vio-" + app + ":" + release }

// Container names the running container for a release.
func Container(app, release string) string { return "vio-" + app + "-" + release }
