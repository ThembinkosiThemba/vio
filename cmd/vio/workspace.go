package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/charmbracelet/huh"

	"github.com/ThembinkosiThemba/vio/internal/audit"
	"github.com/ThembinkosiThemba/vio/internal/workspace"
)

func (a *app) workspaces() workspace.Store {
	return workspace.Store{File: a.paths.WorkspacesFile()}
}

// startDir is where the chat looks for a project: `vio -C <dir>`, else the
// current directory.
func (a *app) startDir() string {
	if a.workdir != "" {
		return a.workdir
	}
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return wd
}

// openFolder decides whether the agent may read dir, asking the operator
// unless dir is already remembered. Only the operator can grant access; the
// agent can only suggest /cd. quiet skips the notice when nothing is granted
// (used at startup in an unremarkable folder).
func (c *chat) openFolder(dir string, quiet bool) error {
	real, err := workspace.Canonical(dir)
	if err != nil {
		return fmt.Errorf("can't open %s: %w", dir, err)
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	if broad, why := workspace.Broad(real, c.a.paths.ConfigDir, c.a.paths.StateDir); broad {
		if !quiet {
			c.ui.Notice(fmt.Sprintf("Not opening %s as a project folder: %s. Use /cd <project folder>.", real, why))
		}
		return nil
	}
	store := c.a.workspaces()
	covering, err := store.Covering(real)
	if err != nil {
		return err
	}
	if covering != "" {
		return c.grant(real, "remembered")
	}
	if !c.tty {
		return nil // never prompt without a terminal
	}

	c.a.pause()
	choice := "session"
	if err := runForm(huh.NewGroup(huh.NewSelect[string]().
		Title("Let vio read files in "+tildePath(real)+"?").
		Description("vio uses them to understand and deploy your project. Nothing there changes without your approval,\nand secrets in .env files stay on your machine.").
		Options(
			huh.NewOption("Yes, for this session", "session"),
			huh.NewOption("Yes, and remember this folder", "remember"),
			huh.NewOption("No", "no"),
		).
		Value(&choice))); err != nil && err != errCancelled {
		return err
	}
	switch choice {
	case "remember":
		if err := store.Remember(real); err != nil {
			return err
		}
		return c.grant(real, "remember")
	case "session":
		return c.grant(real, "session")
	}
	return nil
}

// grant opens dir for the agent and records it.
func (c *chat) grant(dir, how string) error {
	ws, err := workspace.Open(dir)
	if err != nil {
		return err
	}
	if err := c.s.SetWorkspace(ws); err != nil {
		return err
	}
	return c.a.record(audit.Record{Kind: audit.KindWorkspace, Tool: "workspace.open", Msg: how + " " + ws.Root})
}

// closeFolder revokes the agent's access for the rest of the session.
func (c *chat) closeFolder() error {
	ws := c.s.Workspace()
	if ws == nil {
		return nil
	}
	if err := c.s.SetWorkspace(nil); err != nil {
		return err
	}
	return c.a.record(audit.Record{Kind: audit.KindWorkspace, Tool: "workspace.close", Msg: ws.Root})
}

// folderCommand handles /cd and /workspace.
func (c *chat) folderCommand(name string, args []string) error {
	out := c.a.stdout
	switch {
	case name == "cd" && len(args) > 0:
		dir := filepath.Join(args...)
		if !filepath.IsAbs(dir) && dir[0] != '~' {
			base := c.a.startDir()
			if ws := c.s.Workspace(); ws != nil {
				base = ws.Root
			}
			dir = filepath.Join(base, dir)
		}
		prev := c.s.Workspace()
		if err := c.openFolder(dir, false); err != nil {
			return err
		}
		if c.s.Workspace() == prev && prev != nil {
			// Declined the new folder: don't silently keep reading the old one.
			if err := c.closeFolder(); err != nil {
				return err
			}
		}
	case len(args) == 1 && args[0] == "forget":
		ws := c.s.Workspace()
		if ws == nil {
			fmt.Fprintf(out, "  %s\n\n", sMuted.Render("No folder is open."))
			return nil
		}
		was, err := c.a.workspaces().Forget(ws.Root)
		if err != nil {
			return err
		}
		if err := c.closeFolder(); err != nil {
			return err
		}
		if was != "" {
			fmt.Fprintf(out, "  %s %s\n\n", sAccent.Render("✓"), sMuted.Render("Closed "+tildePath(ws.Root)+" and stopped remembering "+tildePath(was)+"."))
		} else {
			fmt.Fprintf(out, "  %s %s\n\n", sAccent.Render("✓"), sMuted.Render("Closed "+tildePath(ws.Root)+"."))
		}
		return nil
	case len(args) == 1 && args[0] == "close":
		return c.closeFolder()
	}
	c.showFolder()
	return nil
}

func (c *chat) showFolder() {
	out := c.a.stdout
	ws := c.s.Workspace()
	if ws == nil {
		fmt.Fprintf(out, "  %s\n\n", sMuted.Render("No project folder is open. Use /cd <path> to open one."))
		return
	}
	note := "this session only"
	if d, _ := c.a.workspaces().Covering(ws.Root); d != "" {
		note = "remembered"
	}
	fmt.Fprintf(out, "  %s  %s\n", sBold.Render(tildePath(ws.Root)), sFaint.Render(note))
	fmt.Fprintf(out, "  %s\n\n", sFaint.Render("/cd <path> to switch · /workspace close · /workspace forget"))
}

// folderLabel is the short folder name shown in the banner and footer.
func (c *chat) folderLabel() string {
	if ws := c.s.Workspace(); ws != nil {
		return tildePath(ws.Root)
	}
	return ""
}

// tildePath shortens paths under the home folder to ~/...
func tildePath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	if h, err := workspace.Canonical(home); err == nil && workspace.Within(h, p) {
		if rel, err := filepath.Rel(h, p); err == nil {
			if rel == "." {
				return "~"
			}
			return "~" + string(filepath.Separator) + rel
		}
	}
	return p
}
