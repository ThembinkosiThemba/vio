<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/img/logo-white.png">
    <img src="site/img/logo-black.png" height="64" alt="vio">
  </picture>
</p>

<p align="center">
  <b>A tiny agent that deploys your projects to your own servers, and keeps them secure.</b><br>
  Single Go binary · agentless over SSH · plans before it touches anything
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-7c3aed"></a>
  <img alt="Status: pre-alpha" src="https://img.shields.io/badge/status-pre--alpha-orange">
  <img alt="Go 1.26+" src="https://img.shields.io/badge/go-1.26+-00ADD8">
</p>

---

> **Status: pre-alpha.** vio is being built in the open. The architecture is in
> [specs/plan.md](specs/plan.md). Phases 0–4 are implemented and unit-tested, but the
> integration and lockout test suites against real hosts don't exist yet: try it on a
> server you can rebuild before trusting it with production.

## What is vio?

vio is a command-line agent for Linux servers you own. Run `vio` in your project,
say "deploy this to web-1", and it works out the rest: it detects the stack,
containerises it, puts nginx (or Caddy) and TLS in front, hardens the host, and checks
the app is live. Afterwards you can ask it questions, have it audit the box, and let it
fix what it finds. It always shows you a reviewable plan first, and it can undo every
step.

> **Deploying is in development** ([#4](https://github.com/ThembinkosiThemba/vio/issues/4),
> [#5](https://github.com/ThembinkosiThemba/vio/issues/5)). Today vio investigates,
> audits and hardens servers; the design for deploys is in
> [specs/plan.md §5.18](specs/plan.md).

Coding agents work in a git repo, so any mistake can be reverted. Live servers can't
be reverted that way, so vio is built around one rule:

**The model proposes, the code disposes.**

The LLM investigates using read-only tools. Every change is a typed action with a
diff, a rollback, and risk flags. Changes go through a deterministic policy engine and
need your approval. They run under a guard that auto-reverts if you lose access, and
every step is recorded in a tamper-evident audit log.

```text
$ cd ~/code/shop && vio
› deploy this to web-1 at shop.example.com
  ● local   node 22 app · no Dockerfile (will generate) · listens on $PORT
  ● web-1   ubuntu 24.04 · no docker · ufw inactive
plan p-2c81 · 9 actions · risk: lockout, downtime · build runs project code
  docker · firewall 22,80,443 · key-only SSH · release r1 · nginx · certbot
approve? [y/N] y
✓ live at https://shop.example.com
```

Hardening works on its own too:

```text
$ vio check web-1 --fix
● web-1  ubuntu 24.04 · systemd · apt · ufw (inactive)
  ✗ high     VIO-SSH-002  PasswordAuthentication yes
  ✗ high     VIO-FW-001   firewall inactive; 4 ports listening publicly
  ✗ medium   VIO-PKG-001  23 security updates pending
plan p-7f3a91 · 3 actions · risk: lockout, downtime
  1  sshd.set PasswordAuthentication=no         guard 120s · rollback ✓
  2  fw.allow 22,80,443/tcp + fw.enable          guard 120s · rollback ✓
  3  pkg.upgrade --security                      rollback: version pins
approve plan p-7f3a91? [y/N] y
● guard armed · applying 1/3 … sshd -t ✓ · fresh login ✓ · disarmed
● guard armed · applying 2/3 … fresh login ✓ · :443 reachable ✓ · disarmed
● applying 3/3 … 23 packages upgraded
✓ applied p-7f3a91 · audit seq 1042–1061
```

## Features

- **Zero-config deploys** *(in development)*. Point it at a folder or repo. It picks a
  sensible stack (Docker, plus nginx and certbot when you have a domain, or Caddy when
  the project uses it), unless you name your own.
- **Just talk to it.** Every capability is something the agent can do from a sentence;
  commands are shortcuts.
- **Agentless.** Works on any Linux host you can SSH into. Nothing to install on the host.
- **Plan → approve → apply.** Changes are typed, diffed, hashed, and approved as a whole plan.
- **Lockout protection.** SSH and firewall changes arm a dead-man switch. If a *fresh*
  SSH login fails afterwards, the host reverts itself.
- **Policy as code.** Hard rules (e.g. "never close the port I'm connected on") are
  enforced in code, not in a prompt.
- **Secrets stay local.** Output is redacted before it reaches the model.
- **Prompt-injection aware.** Host data is treated as data. Change arguments that came
  from host output are flagged and need explicit confirmation.
- **Deterministic baseline.** `vio check` runs a security baseline with no LLM, so it
  also works offline and in CI.
- **Audit log.** Every observation, approval, and command is written to an append-only,
  hash-chained log.
- **Any model.** Local models through Ollama, Anthropic, OpenAI, OpenRouter, or any
  OpenAI-compatible server (vLLM, LM Studio).
- **Small and fast.** One static binary for Linux, macOS, and Windows.

## Install

**macOS / Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/ThembinkosiThemba/vio/main/site/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/ThembinkosiThemba/vio/main/site/install.ps1 | iex
```

Then run `vio`. The installers download the latest release, verify its SHA-256
checksum, and put the binary on your PATH. Set `VIO_VERSION=v0.1.1` to pin a version.

> No release is tagged yet. Until then, build from source (Go 1.26+):
> `go install github.com/ThembinkosiThemba/vio/cmd/vio@latest`

## Usage

```sh
vio                                        # chat: deploy, ask, investigate, approve fixes
vio -C ~/code/shop                         # chat with a project folder open
vio init                                   # config, policy, inventory
vio attach                                 # manage the machine vio runs on
vio hosts add web-1                        # details from ~/.ssh/config
vio hosts import --yes                     # every Host in ~/.ssh/config
vio hosts add web-1 --addr 203.0.113.10 --user deploy --trust
vio ask "why is disk usage at 95% on web-1?"   # one read-only question
vio check web-1                            # security baseline, no LLM
vio check web-1 --fix                      # baseline + proposed fix plan
vio plan -H web-1 "install fail2ban for sshd" -o plan.json
vio apply plan.json
vio rollback <apply-id>
vio watch prod --every 1h --webhook <url>  # drift alerts
vio mcp                                    # read-only tools for other agents
vio log --verify
```

Full documentation: [site/docs.html](site/docs.html).

## How it works

```text
prompt ─▶ agent loop ⇄ model         (observe tools only)
              │
              ▼ proposed changes
            plan ─▶ policy ─▶ your approval ─▶ apply engine
                                               backup → guard → apply → validate
                                               → verify (fresh login) → disarm
                                               └─▶ audit log
```

Read the full design in [specs/plan.md](specs/plan.md).

## Roadmap

| Phase | Focus |
|-------|-------|
| 0 | Foundations: CLI, config, inventory, SSH transport, audit log |
| 1 | Read-only agent: `vio ask`, `vio check`, redaction |
| 2 | Plan & apply: typed change tools, lockout guard, rollback |
| 3 | Policy files, fleets, JSON output, more distros |
| 4 | Docker, Caddy/nginx, TLS, MCP, scheduled drift checks |
| 5 | Zero-config deploys and workspace grants (in progress) |
| 6 | Optional on-host mode |

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the safety
invariants in [AGENTS.md](AGENTS.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
