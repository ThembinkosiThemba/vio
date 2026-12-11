package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ThembinkosiThemba/vio/internal/deploy"
	"github.com/ThembinkosiThemba/vio/internal/llm"
	"github.com/ThembinkosiThemba/vio/internal/redact"
	"github.com/ThembinkosiThemba/vio/internal/workspace"
)

// localHost labels workspace reads in output tags and the audit log.
const localHost = "workspace"

// localTools read the operator's project folder. They exist only while the
// operator has granted a workspace; the agent can never grant one itself.
var localTools = []llm.Tool{
	{
		Name:        "local_list",
		Description: "List files in the operator's project folder (the workspace) on their own machine, as a tree. Large generated folders such as node_modules and .git are skipped.",
		Schema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {"type": "string", "description": "Folder relative to the workspace root, default the root"},
				"depth": {"type": "integer", "description": "Levels to show, default 2"}
			}
		}`),
	},
	{
		Name:        "local_read",
		Description: "Read a text file from the operator's project folder (the workspace). Env files return variable names only; keys and credential files are refused.",
		Schema: json.RawMessage(`{
			"type": "object",
			"properties": {"path": {"type": "string", "description": "File path relative to the workspace root"}},
			"required": ["path"]
		}`),
	},
	{
		Name: "project_inspect",
		Description: "Work out how to deploy the operator's project folder: its stack, the port it listens on, the Dockerfile vio would generate when it has none, " +
			"the proxy to use, env var names it references, and a suggested app name. Detection is deterministic code; use its answer rather than guessing.",
		Schema: json.RawMessage(`{"type": "object", "properties": {}}`),
	},
}

func (s *Session) projectInspect() (string, error) {
	if s.ws == nil {
		return "", errNoWorkspace
	}
	label := "inspect project"
	s.ui.ToolStart(localHost, label)
	r, err := deploy.Inspect(os.DirFS(s.ws.Root))
	if err != nil {
		return s.localResult(label, "", false, err)
	}
	app := deploy.AppName(filepath.Base(s.ws.Root))
	var b strings.Builder
	fmt.Fprintf(&b, "stack: %s\nport in container: %d\nproxy: %s\nsuggested app name: %s\nloopback port on the server: %d\n",
		r.Stack, r.Port, r.Proxy, app, deploy.HostPort(app))
	if len(r.EnvNames) > 0 {
		fmt.Fprintf(&b, "env vars referenced: %s\n", strings.Join(r.EnvNames, ", "))
	}
	for _, n := range r.Notes {
		b.WriteString("note: " + n + "\n")
	}
	if r.Dockerfile != "" {
		b.WriteString("generated Dockerfile (release_sync adds it):\n" + r.Dockerfile)
	} else {
		b.WriteString("the project has its own Dockerfile\n")
	}
	return s.localResult(label, b.String(), false, nil)
}

// SetWorkspace grants (or with nil, revokes) the folder the agent may read.
// Only the operator's side calls this.
func (s *Session) SetWorkspace(w *workspace.Workspace) error {
	s.ws = w
	return s.refreshSystem()
}

// Workspace returns the granted folder, or nil.
func (s *Session) Workspace() *workspace.Workspace { return s.ws }

var errNoWorkspace = errors.New("no project folder is open. Ask the operator to run vio in the project folder or use /cd <path> to open one")

func (s *Session) localList(raw json.RawMessage) (string, error) {
	if s.ws == nil {
		return "", errNoWorkspace
	}
	var in struct {
		Path  string
		Depth int
	}
	if err := decode(raw, &in); err != nil {
		return "", err
	}
	label := "list " + displayPath(in.Path)
	s.ui.ToolStart(localHost, label)
	out, err := s.ws.List(in.Path, in.Depth, 300)
	return s.localResult(label, out, false, err)
}

func (s *Session) localRead(raw json.RawMessage) (string, error) {
	if s.ws == nil {
		return "", errNoWorkspace
	}
	var in struct{ Path string }
	if err := decode(raw, &in); err != nil {
		return "", err
	}
	label := "read " + displayPath(in.Path)
	s.ui.ToolStart(localHost, label)
	out, trunc, err := s.ws.Read(in.Path, int64(s.opts.MaxOutput)*4)
	return s.localResult(label, out, trunc, err)
}

// localResult redacts, audits and wraps a workspace read like host output:
// project files are data from outside vio, so they also feed taint checks.
func (s *Session) localResult(label, out string, trunc bool, err error) (string, error) {
	s.ui.ToolDone(err)
	if err != nil {
		return "", err
	}
	text := redact.String(out)
	if err := s.audit(localHost, "local", label, text, 0); err != nil {
		return "", err
	}
	s.hostData.WriteString(text)
	return s.wrap(localHost, label, 0, text, trunc), nil
}

func displayPath(p string) string {
	if p == "" {
		return "."
	}
	return p
}
