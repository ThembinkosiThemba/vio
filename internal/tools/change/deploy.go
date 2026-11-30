package change

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ThembinkosiThemba/vio/internal/deploy"
	"github.com/ThembinkosiThemba/vio/internal/plan"
	"github.com/ThembinkosiThemba/vio/internal/tools"
	"github.com/ThembinkosiThemba/vio/internal/workspace"
)

// Deploy tools (specs/plan.md §5.18). Docker, nginx and certbot themselves are
// installed with pkg_install; these tools put a release on the host and wire
// it up. Host layout: /srv/<app>/{releases/<id>/, current, env}.

// maxUpload bounds the compressed project archive carried inside a plan.
const maxUpload = 64 << 20

// releaseSync uploads the open project folder. The archive's bytes are part of
// the approved plan, so exactly what the operator approved is what lands.
type releaseSync struct{ tool }

// WithWorkspace binds the tool to the operator's open folder for planning.
func (r releaseSync) WithWorkspace(w *workspace.Workspace) tools.ChangeTool {
	t := r.tool
	t.plan = func(ctx context.Context, h *tools.Host, raw json.RawMessage) (plan.Action, error) {
		return planSync(ctx, h, raw, w)
	}
	return t
}

var releaseSyncTool = releaseSync{tool{
	name: "release_sync", tier: plan.Change,
	desc: "Upload the operator's open project folder to the server as a new release in /srv/<app>/releases/<id>. " +
		"Adds the Dockerfile from project_inspect when the project has none. Skips .git, node_modules and similar, and never uploads .env or key files (use app_env). " +
		"Returns the release id for release_build and release_activate.",
	schema: `{"type":"object","properties":{
		"app":{"type":"string","description":"Short lowercase app name, e.g. shop"}},
		"required":["app"]}`,
	plan: func(context.Context, *tools.Host, json.RawMessage) (plan.Action, error) {
		return plan.Action{}, errors.New("no project folder is open; ask the operator to use /cd <path>")
	},
}}

func planSync(ctx context.Context, h *tools.Host, raw json.RawMessage, w *workspace.Workspace) (plan.Action, error) {
	if w == nil {
		return plan.Action{}, errors.New("no project folder is open; ask the operator to use /cd <path>")
	}
	var in struct{ App string }
	if err := tools.Decode(raw, &in); err != nil {
		return plan.Action{}, err
	}
	if err := deploy.CheckApp(in.App); err != nil {
		return plan.Action{}, err
	}
	fsys := os.DirFS(w.Root)
	recipe, err := deploy.Inspect(fsys)
	if err != nil {
		return plan.Action{}, err
	}
	archive, files, err := Archive(w.Root, recipe.Dockerfile)
	if err != nil {
		return plan.Action{}, err
	}
	sum := sha256.Sum256(archive)
	rel := "r" + hex.EncodeToString(sum[:4])
	dir := deploy.Dir(in.App) + "/releases/" + rel
	tarball := dir + ".tar.gz"
	a := plan.Action{
		Summary: fmt.Sprintf("upload %s (%d files, %s) as release %s to %s", filepath.Base(w.Root), files, size(len(archive)), rel, dir),
		Steps: []plan.Step{
			plan.Run("create "+dir, "mkdir", "-p", "--", dir),
			{Kind: "write", Desc: "upload archive", Path: tarball, Data: archive, Mode: "0600"},
			plan.Run("unpack release", "tar", "-xzf", tarball, "-C", dir, "--no-same-owner"),
			plan.Run("remove archive", "rm", "-f", "--", tarball),
		},
		Preconditions: []plan.Precondition{plan.FileState(dir, nil, false)},
		Rollback:      &plan.RollbackSpec{Commands: [][]string{{"rm", "-rf", "--", dir, tarball}}},
	}
	if recipe.Dockerfile != "" {
		a.Diff = plan.Diff(dir+"/Dockerfile (generated)", "", recipe.Dockerfile)
	}
	meta(&a, "app", in.App)
	meta(&a, "release", rel)
	if _, err := h.Output(ctx, "test", "!", "-e", dir); err != nil {
		return plan.Action{}, fmt.Errorf("release %s is already on %s; this exact code was uploaded before, so activate it instead", rel, h.Name)
	}
	return a, nil
}

func size(n int) string {
	if n >= 1<<20 {
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KB", max(1, n>>10))
}

// Archive packs root into a gzipped tar, deterministically (sorted, fixed
// times and modes), so the same project gives the same release id. It skips
// generated and VCS folders, symlinks, and secret files. dockerfile, when set,
// is added as ./Dockerfile.
func Archive(root, dockerfile string) ([]byte, int, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := 0
	add := func(name string, mode int64, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		files++
		return err
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		switch {
		case p == root:
			return nil
		case d.IsDir():
			if workspace.SkipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			return nil // symlinks could point outside the project
		}
		if secret, _ := workspace.SecretFile(d.Name()); secret {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		mode := int64(0o644)
		if info, err := d.Info(); err == nil && info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		if err := add(rel, mode, data); err != nil {
			return err
		}
		if buf.Len() > maxUpload {
			return fmt.Errorf("the project is larger than %d MB compressed; vio uploads source, not build output", maxUpload>>20)
		}
		return nil
	})
	if err == nil && dockerfile != "" {
		err = add("Dockerfile", 0o644, []byte(dockerfile))
	}
	if err == nil {
		err = tw.Close()
	}
	if err == nil {
		err = gz.Close()
	}
	return buf.Bytes(), files, err
}

type appRelease struct {
	App, Release string
}

var releaseRE = regexp.MustCompile(`^r[0-9a-f]{8}$`)

func decodeRelease(raw json.RawMessage, v *appRelease) error {
	if err := tools.Decode(raw, v); err != nil {
		return err
	}
	if err := deploy.CheckApp(v.App); err != nil {
		return err
	}
	if !releaseRE.MatchString(v.Release) {
		return fmt.Errorf("release %q is not a release id from release_sync (like r1a2b3c4d)", v.Release)
	}
	return nil
}

var releaseBuild = tool{
	name: "release_build", tier: plan.Change,
	desc: "Build a release's Docker image on the server (docker build). This runs the project's own build steps, inside Docker. Needs Docker (pkg_install docker.io).",
	schema: `{"type":"object","properties":{
		"app":{"type":"string"},
		"release":{"type":"string","description":"Release id from release_sync"}},
		"required":["app","release"]}`,
	plan: func(_ context.Context, _ *tools.Host, raw json.RawMessage) (plan.Action, error) {
		var in appRelease
		if err := decodeRelease(raw, &in); err != nil {
			return plan.Action{}, err
		}
		img := deploy.Image(in.App, in.Release)
		dir := deploy.Dir(in.App) + "/releases/" + in.Release
		a := plan.Action{
			Summary:  "build image " + img + " (runs the project's build in Docker)",
			Steps:    []plan.Step{plan.Run("docker build", "docker", "build", "--pull", "-t", img, dir)},
			Rollback: &plan.RollbackSpec{Commands: [][]string{{"docker", "image", "rm", "-f", img}}},
			Risk:     []plan.Risk{plan.RiskProjectCode},
		}
		meta(&a, "app", in.App)
		return a, nil
	},
}

var releaseActivate = tool{
	name: "release_activate", tier: plan.Change,
	desc: "Run a built release as the app's container, bound to 127.0.0.1 only, replacing the current one. " +
		"An HTTP health check must pass, or vio switches back to the previous release. The env file /srv/<app>/env is passed in.",
	schema: `{"type":"object","properties":{
		"app":{"type":"string"},
		"release":{"type":"string","description":"Release id from release_sync"},
		"port":{"type":"integer","description":"Port the app listens on inside the container (from project_inspect)"},
		"health":{"type":"string","description":"Path for the health check, default /"}},
		"required":["app","release","port"]}`,
	plan: func(ctx context.Context, h *tools.Host, raw json.RawMessage) (plan.Action, error) {
		var in struct {
			appRelease
			Port   int
			Health string
		}
		if err := decodeRelease(raw, &in.appRelease); err != nil {
			return plan.Action{}, err
		}
		if err := tools.Decode(raw, &in); err != nil {
			return plan.Action{}, err
		}
		if in.Port <= 0 || in.Port > 65535 {
			return plan.Action{}, errors.New("port must be the app's port inside the container")
		}
		if in.Health == "" {
			in.Health = "/"
		}
		if !strings.HasPrefix(in.Health, "/") || strings.ContainsAny(in.Health, " \n\r\t") {
			return plan.Action{}, fmt.Errorf("health path %q must start with /", in.Health)
		}
		dir := deploy.Dir(in.App)
		cur, err := readForEdit(ctx, h, dir+"/current")
		if err != nil {
			return plan.Action{}, err
		}
		prev := strings.TrimSpace(string(cur.before))
		if prev == in.Release {
			return plan.Action{}, fmt.Errorf("%s is already the active release of %s", in.Release, in.App)
		}
		hp := deploy.HostPort(in.App)
		if prev == "" {
			out, _ := h.Output(ctx, "ss", "-Htln")
			if strings.Contains(out, ":"+strconv.Itoa(hp)+" ") {
				return plan.Action{}, fmt.Errorf("port %d on %s is already in use by something else", hp, h.Name)
			}
		}
		name := deploy.Container(in.App, in.Release)
		a := plan.Action{Summary: fmt.Sprintf("run %s on 127.0.0.1:%d → container :%d", in.Release, hp, in.Port)}
		if prev != "" {
			a.Summary = fmt.Sprintf("switch %s from %s to %s on 127.0.0.1:%d", in.App, prev, in.Release, hp)
		}
		a.Steps = append(a.Steps, plan.Run("ensure env file", "sh", "-c", `umask 077; mkdir -p "$1"; touch "$1/env"`, "sh", dir))
		rb := rollback(&a)
		rb.Commands = append(rb.Commands, []string{"docker", "rm", "-f", name})
		if prev != "" {
			old := deploy.Container(in.App, prev)
			a.Steps = append(a.Steps, plan.Run("stop "+old, "docker", "stop", old))
			rb.Commands = append(rb.Commands, []string{"docker", "start", old})
		}
		a.Steps = append(a.Steps, plan.Run("start "+name, "docker", "run", "-d", "--name", name, "--restart", "unless-stopped",
			"-p", fmt.Sprintf("127.0.0.1:%d:%d", hp, in.Port), "--env-file", dir+"/env", deploy.Image(in.App, in.Release)))
		cur.write(&a, in.Release+"\n", "0644", "")
		a.Verify = []plan.Probe{{Kind: plan.ProbeCmd, Desc: "app answers HTTP on 127.0.0.1:" + strconv.Itoa(hp),
			Args: []string{"curl", "-sS", "-o", "/dev/null", "--max-time", "5", "--retry", "15", "--retry-connrefused", "--retry-delay", "2",
				fmt.Sprintf("http://127.0.0.1:%d%s", hp, in.Health)}}}
		a.AddRisk(plan.RiskDowntime)
		meta(&a, "app", in.App)
		return a, nil
	},
}

var domainRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func nginxSite(app, domain string, hp int) string {
	listen, name := "    listen 80 default_server;\n    listen [::]:80 default_server;\n", "_"
	if domain != "" {
		listen, name = "    listen 80;\n    listen [::]:80;\n", domain
	}
	return fmt.Sprintf(`# Managed by vio for app %s. vio rewrites this file on deploy.
server {
%s    server_name %s;
    client_max_body_size 25m;

    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
    }
}
`, app, listen, name, hp)
}

const caddyImport = "import /etc/caddy/vio/*.caddy"

var proxySite = tool{
	name: "proxy_site", tier: plan.Change,
	desc: "Put the app behind the web server: nginx by default, or Caddy when the project ships a Caddyfile (project_inspect says which). " +
		"With a domain, the site answers for that name (then use tls_certbot for nginx; Caddy gets HTTPS itself). Without one, it answers on the server's IP over plain HTTP. " +
		"Needs the web server installed (pkg_install nginx or caddy).",
	schema: `{"type":"object","properties":{
		"app":{"type":"string"},
		"domain":{"type":"string","description":"e.g. shop.example.com; omit to serve on the IP"},
		"proxy":{"type":"string","enum":["nginx","caddy"],"description":"Default nginx"}},
		"required":["app"]}`,
	plan: func(ctx context.Context, h *tools.Host, raw json.RawMessage) (plan.Action, error) {
		var in struct{ App, Domain, Proxy string }
		if err := tools.Decode(raw, &in); err != nil {
			return plan.Action{}, err
		}
		if err := deploy.CheckApp(in.App); err != nil {
			return plan.Action{}, err
		}
		if in.Domain != "" && !domainRE.MatchString(in.Domain) {
			return plan.Action{}, fmt.Errorf("%q is not a domain name", in.Domain)
		}
		hp := deploy.HostPort(in.App)
		var a plan.Action
		switch in.Proxy {
		case "", deploy.ProxyNginx:
			path := "/etc/nginx/conf.d/vio-" + in.App + ".conf"
			e, err := readForEdit(ctx, h, path)
			if err != nil {
				return plan.Action{}, err
			}
			a.Summary = fmt.Sprintf("nginx: %s → 127.0.0.1:%d", or(in.Domain, "this server's IP"), hp)
			if in.Domain == "" {
				// The distro's welcome site also claims default_server.
				a.Steps = append(a.Steps, plan.Run("disable nginx's default site", "rm", "-f", "/etc/nginx/sites-enabled/default"))
				rollback(&a).Commands = append(rollback(&a).Commands, []string{"sh", "-c",
					`[ -e /etc/nginx/sites-available/default ] && ln -sf /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default || true`})
			}
			e.write(&a, nginxSite(in.App, in.Domain, hp), "0644", "")
			if err := addFileChecks(h, &a, path, "nginx"); err != nil {
				return plan.Action{}, err
			}
		case deploy.ProxyCaddy:
			site := "/etc/caddy/vio/" + in.App + ".caddy"
			addr := or(in.Domain, ":80")
			e, err := readForEdit(ctx, h, site)
			if err != nil {
				return plan.Action{}, err
			}
			main, err := readForEdit(ctx, h, "/etc/caddy/Caddyfile")
			if err != nil {
				return plan.Action{}, err
			}
			a.Summary = fmt.Sprintf("caddy: %s → 127.0.0.1:%d", addr, hp)
			if !strings.Contains(string(main.before), caddyImport) {
				// Only replace the distro's stock Caddyfile; never someone's own config.
				if main.exists && !strings.Contains(string(main.before), "/usr/share/caddy") {
					return plan.Action{}, fmt.Errorf("/etc/caddy/Caddyfile has its own configuration; add the line %q to it first", caddyImport)
				}
				main.write(&a, "# Managed by vio. Sites live in /etc/caddy/vio/.\n"+caddyImport+"\n", "0644", "")
			}
			e.write(&a, fmt.Sprintf("# Managed by vio for app %s.\n%s {\n\treverse_proxy 127.0.0.1:%d\n}\n", in.App, addr, hp), "0644", "")
			a.Steps = append(a.Steps,
				plan.Run("validate with caddy", "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"),
				plan.Run("reload caddy", "systemctl", "reload-or-restart", "caddy"))
			rollback(&a).Commands = append(rollback(&a).Commands, []string{"systemctl", "reload-or-restart", "caddy"})
			a.AddRisk(plan.RiskDowntime)
		default:
			return plan.Action{}, fmt.Errorf("proxy must be nginx or caddy, got %q", in.Proxy)
		}
		meta(&a, "app", in.App)
		return a, nil
	},
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

var tlsCertbot = tool{
	name: "tls_certbot", tier: plan.Change,
	desc: "Get a Let's Encrypt certificate for an nginx site made by proxy_site, and redirect HTTP to HTTPS. " +
		"The domain's DNS must already point at this server. Needs certbot and python3-certbot-nginx (pkg_install). Not needed with Caddy.",
	schema: `{"type":"object","properties":{
		"app":{"type":"string"},
		"domain":{"type":"string"},
		"email":{"type":"string","description":"For expiry notices; optional"}},
		"required":["app","domain"]}`,
	plan: func(ctx context.Context, h *tools.Host, raw json.RawMessage) (plan.Action, error) {
		var in struct{ App, Domain, Email string }
		if err := tools.Decode(raw, &in); err != nil {
			return plan.Action{}, err
		}
		if err := deploy.CheckApp(in.App); err != nil {
			return plan.Action{}, err
		}
		if !domainRE.MatchString(in.Domain) {
			return plan.Action{}, fmt.Errorf("%q is not a domain name", in.Domain)
		}
		if in.Email != "" && !regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`).MatchString(in.Email) {
			return plan.Action{}, fmt.Errorf("%q is not an email address", in.Email)
		}
		if _, err := h.Output(ctx, "getent", "ahosts", in.Domain); err != nil {
			return plan.Action{}, fmt.Errorf("%s doesn't resolve yet; point its DNS A record at %s first", in.Domain, h.Name)
		}
		argv := []string{"certbot", "--nginx", "-d", in.Domain, "--non-interactive", "--agree-tos", "--redirect"}
		if in.Email != "" {
			argv = append(argv, "-m", in.Email)
		} else {
			argv = append(argv, "--register-unsafely-without-email")
		}
		a := plan.Action{
			Summary: "HTTPS for " + in.Domain + " (Let's Encrypt, auto-renews)",
			Steps:   []plan.Step{plan.Run("certbot", argv...)},
			Rollback: &plan.RollbackSpec{
				// certbot edits the site file; restoring it undoes the redirect.
				Restore: []string{"/etc/nginx/conf.d/vio-" + in.App + ".conf"},
				Commands: [][]string{
					{"certbot", "delete", "--cert-name", in.Domain, "--non-interactive"},
					{"systemctl", "reload", "nginx"},
				},
			},
			Verify: []plan.Probe{{Kind: plan.ProbeCmd, Desc: "https://" + in.Domain + " answers",
				Args: []string{"curl", "-sS", "-o", "/dev/null", "--max-time", "10", "--resolve", in.Domain + ":443:127.0.0.1", "https://" + in.Domain + "/"}}},
			Risk: []plan.Risk{plan.RiskDowntime},
		}
		meta(&a, "app", in.App)
		return a, nil
	},
}

var envVarRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

var appEnv = tool{
	name: "app_env", tier: plan.Change,
	desc: "Write the app's environment file /srv/<app>/env (mode 0600) with the given variable names. You never see or send values: " +
		"each NAME is filled at apply time from the operator's VIO_SECRET_NAME, which they set privately with /secret NAME. Replaces the whole file.",
	schema: `{"type":"object","properties":{
		"app":{"type":"string"},
		"names":{"type":"array","items":{"type":"string"},"description":"Variable names, e.g. DATABASE_URL"}},
		"required":["app","names"]}`,
	plan: func(ctx context.Context, h *tools.Host, raw json.RawMessage) (plan.Action, error) {
		var in struct {
			App   string
			Names []string
		}
		if err := tools.Decode(raw, &in); err != nil {
			return plan.Action{}, err
		}
		if err := deploy.CheckApp(in.App); err != nil {
			return plan.Action{}, err
		}
		if len(in.Names) == 0 {
			return plan.Action{}, errors.New("names is empty")
		}
		var b strings.Builder
		for _, n := range in.Names {
			if !envVarRE.MatchString(n) {
				return plan.Action{}, fmt.Errorf("%q is not an environment variable name", n)
			}
			fmt.Fprintf(&b, "%s=secret://%s\n", n, strings.ToUpper(n))
		}
		path := deploy.Dir(in.App) + "/env"
		// The old file holds secrets: hash it for the precondition, never diff it.
		old, exists, err := h.ReadFile(ctx, path)
		if err != nil {
			return plan.Action{}, err
		}
		a := plan.Action{
			Summary:       fmt.Sprintf("write %s with %s (values from VIO_SECRET_*)", path, strings.Join(in.Names, ", ")),
			Diff:          plan.Diff(path+" (names only)", "", b.String()),
			Steps:         []plan.Step{{Kind: "write", Desc: "write " + path, Path: path, Content: b.String(), Mode: "0600"}},
			Preconditions: []plan.Precondition{plan.FileState(path, old, exists)},
			Rollback:      &plan.RollbackSpec{Restore: []string{path}},
		}
		meta(&a, "app", in.App)
		return a, nil
	},
}
