package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ThembinkosiThemba/vio/internal/llm"
	"github.com/ThembinkosiThemba/vio/internal/transport"
	"github.com/ThembinkosiThemba/vio/internal/workspace"
)

func toolNames(s *Session) []string {
	var out []string
	for _, t := range s.specs() {
		out = append(out, t.Name)
	}
	return out
}

func TestLocalReadRedactsAndAudits(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.js"), []byte("module.exports = {apiKey: 'sk-ant-abcdefghijklmnopqrstuvwxyz'}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, ".env"), []byte("DATABASE_URL=postgres://u:hunter2@db/x\n"), 0o644)
	ws, err := workspace.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	model := &scripted{turns: []llm.Response{
		call("c1", "local_read", `{"path":"config.js"}`),
		call("c2", "local_read", `{"path":".env"}`),
		call("c3", "local_read", `{"path":"../outside"}`),
		answer("done"),
	}}
	s, ui, recs, _ := newTestSession(t, model, &transport.Fake{})
	if err := s.SetWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(toolNames(s), "local_list") || !strings.Contains(s.system, ws.Root) {
		t.Fatal("workspace not offered to the model")
	}
	if err := s.Send(context.Background(), "look at my project"); err != nil {
		t.Fatal(err)
	}
	cfg := lastToolResult(model.seen[1]).Content
	if strings.Contains(cfg, "sk-ant-") || !strings.Contains(cfg, `trust="untrusted"`) {
		t.Errorf("config.js result not redacted/wrapped: %s", cfg)
	}
	env := lastToolResult(model.seen[2]).Content
	if strings.Contains(env, "hunter2") || !strings.Contains(env, "DATABASE_URL") {
		t.Errorf(".env result = %s", env)
	}
	if r := lastToolResult(model.seen[3]); !r.IsError || !strings.Contains(r.Content, "outside the workspace") {
		t.Errorf("escape result = %+v", r)
	}
	if len(ui.tools) < 2 || ui.tools[0] != "workspace: read config.js" {
		t.Errorf("ui tools = %v", ui.tools)
	}
	audited := 0
	for _, r := range *recs {
		if r.Host == localHost {
			audited++
		}
	}
	if audited != 2 {
		t.Errorf("audited %d workspace reads, want 2", audited)
	}
}
