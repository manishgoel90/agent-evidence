# 🧾 agent-evidence

**A tamper-evident audit trail for AI coding agents, and the evidence pack your auditor will ask for.**

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

> Built by **[@manishgoel90](https://github.com/manishgoel90) · AIMM Consulting**. Preparing for SOC 2, ISO 27001/42001 or the EU AI Act with AI agents in your engineering team? **[Readiness Check $750 · Setup from $4,000 →](SERVICES.md)** · [sample client report (PDF)](docs/sample-client-report.pdf) · 📩 [info@aimmconsulting.in](mailto:info@aimmconsulting.in?subject=AI%20agent%20readiness%20check)

## In plain English

**The problem.** Many companies now let AI assistants write and change their software. These "AI coding agents" (Claude Code, Cursor, Codex) don't just suggest code: they open files, run commands, change live systems and send messages in Slack or GitHub, often while nobody is watching. When an auditor, a big customer or your own boss asks *"what exactly did the AI do last week, and can you prove it?"*, most companies have no answer. The only record is the AI's own chat history, which the AI itself can edit or delete.

**What agent-evidence does.** It's a **flight recorder for AI agents**. Every time the AI reads a file, runs a command, touches a server or sends a message, it writes one line in a logbook: who, what, when and where. Each line is sealed to the one before it, so if anyone (including the AI) later changes or deletes a line, the seal breaks and you can see exactly where. It also highlights the moments that matter: the AI reading passwords, changing live systems, deleting things, or sending data outside the company. Then it produces a report your auditor can read, showing which compliance rules (SOC 2, ISO 27001, ISO 42001, EU AI Act) you can already prove and which you can't yet.

**Who it's for.** Any company where engineers use AI coding tools *and* someone asks about security: customers sending security questionnaires, SOC 2 or ISO audits, regulated industries such as finance and health, or simply a CTO who wants to know what the AI did.

**Why it matters now.** AI agents are being adopted far faster than the rules around them. Auditors and enterprise customers are starting to ask about them, and "we didn't record it" is a finding nobody wants.

### Free tool, or done for you by AIMM?

The tool is **free and open source**. A skilled engineer can install it in minutes. Most companies still choose to have **AIMM Consulting** do it, for the same reason they hire accountants even though tax software exists:

| You do it yourself (free) | AIMM does it for you (paid) |
|---|---|
| Install on your own machine | Rolled out to every developer so it can't be switched off |
| Logs stored on each laptop | Logs kept in tamper-proof storage for 6–12 months |
| You work out what the findings mean | We review them with you and tell you what to fix first |
| You guess what auditors want | We write the control descriptions auditors accept and support you during the audit |
| Your engineers spend weeks on it | Done in days, by the people who built the tool |

**AIMM offers:** a **Readiness Check ($750)** that shows where you stand in one week, an **Audit-Ready Setup (from $4,000)**, and an **Evidence Retainer (from $1,000/month)**. See [SERVICES.md](SERVICES.md), the [sample client report](docs/sample-client-report.pdf), or email **[info@aimmconsulting.in](mailto:info@aimmconsulting.in?subject=AI%20agent%20readiness%20check)**.

## For engineers

Claude Code, Cursor and Codex now read your code, run shell commands, push to git and call external systems. When an auditor, a customer's security questionnaire or your own incident review asks **"what did the AI agent do, and can you prove it?"**, most teams have nothing but chat history the agent itself can edit.

agent-evidence records every agent action through Claude Code hooks into a **hash-chained ledger**, flags the moments that matter (secrets, production, force-pushes, data leaving the building, approvals switched off) and produces a report that maps the evidence to **EU AI Act, SOC 2, ISO 27001 and ISO 42001** controls.

![Sample evidence report](docs/report-screenshot.png)

<sub>Sample report from a demo session: [`docs/sample-report.html`](docs/sample-report.html). The agent read `.env`, posted a log file to a paste site and restarted a production deployment, and each one is flagged with the ledger record it came from.</sub>

## Quick start

**As a Claude Code plugin** (recording starts as soon as it's installed):

```text
/plugin marketplace add manishgoel90/agent-evidence
/plugin install agent-evidence@agent-evidence
```

**Or with pip:**

```bash
pipx install git+https://github.com/manishgoel90/agent-evidence
agent-evidence install --write          # adds the hooks to ~/.claude/settings.json (keeps a .bak)
```

Then work as usual, and when you need answers:

```bash
agent-evidence findings --since 7d               # what happened that matters
agent-evidence report --since 30d -o report.html # the evidence pack (also -f md / -f json)
agent-evidence verify                            # has anyone tampered with the log?
```

Zero dependencies, Python 3.10+, about 50 ms per hook call. Nothing leaves your machine.

## What gets recorded

One record per event (session start and end, prompt submitted, tool attempted, completed or failed) with: UTC time, user, host, session, working directory, git branch and commit, permission mode, tool, target files, URLs, commands, outcome and duration.

**Privacy by design:**
- **Secrets are redacted before they're written:** API keys, tokens, JWTs, passwords, private keys and `user:pass@` URLs.
- **Prompts and tool output are fingerprinted, not stored:** you get a SHA-256 hash and length. Opt in with `AGENT_EVIDENCE_LOG_PROMPTS=1` if your policy needs the text.
- **Transcripts are sealed at session end:** their hash is recorded, and `AGENT_EVIDENCE_ARCHIVE_TRANSCRIPTS=1` also keeps a copy.

## What gets flagged

| Rule | Severity | When |
|---|---|---|
| AE-INTEGRITY-001 | critical | The agent touched the evidence ledger itself |
| AE-OVERSIGHT-001 | high | A session ran with permission prompts disabled (`bypassPermissions`) |
| AE-SECRETS-001 | high | `.env`, SSH keys, cloud credentials, kubeconfig, `.netrc`, `.pem` … read, copied or uploaded |
| AE-PROD-001 | high | `kubectl apply`, `terraform apply`, `--context prod`, deploy commands, production hosts |
| AE-DESTRUCT-001 | high | `rm -rf ~`, `git push --force`, `git reset --hard`, `DROP TABLE` … |
| AE-NET-002 | high | Data sent to request-capture, paste or tunnel services (webhook.site, paste sites, ngrok …) |
| AE-CHANGE-001 | low–medium | The agent committed, pushed or merged (confirm review) |
| AE-EXT-001 | medium | The agent acted in an external system via MCP (sent a Slack message, merged a PR …) |
| AE-NET-001 | low / medium | Network access; medium when outside your `--allow-domain` list |
| AE-ERR-001 | info | A tool call failed |

Built to stay quiet on normal work: heredoc script bodies, commit messages, `echo` strings and file *contents* aren't treated as actions, and every rule has false-positive tests taken from real sessions.

## Control coverage

Each report rates every control **Evidence present**, **Needs attention** or **Gap**, and explains why:

| Framework | Controls |
|---|---|
| EU AI Act | Art. 12 record-keeping · Art. 14 human oversight · Art. 19 / 26(6) log retention (≥ 6 months) |
| SOC 2 | CC6.1 logical access · CC6.6 boundary protection · CC7.2 monitoring · CC8.1 change management |
| ISO/IEC 27001:2022 | A.8.15 logging · A.8.16 monitoring activities · A.8.32 change management |
| ISO/IEC 42001:2023 | A.6.2.8 AI system event logs · A.9 use of AI systems |

> **Evidence support, not certification or legal advice.** The EU AI Act's logging, oversight and retention duties apply to *high-risk* AI systems; most coding-agent use isn't high-risk, so for most teams those rows are good practice that auditors and customers increasingly expect.

## How tamper-evidence works, and its limits

Every record stores the hash of the record before it. Edit, delete, reorder or truncate anything and `verify` names the exact record:

```text
❌ Ledger integrity FAILED: 6 records
   - seq 2: contents altered after it was written
```

**The honest limit:** something with write access to the ledger could rebuild the *entire* chain consistently. So:

1. **Publish anchors.** `agent-evidence anchor` prints `SEQ:HASH`. Paste it into a ticket, a commit or an email, somewhere the agent can't edit. `verify --anchor SEQ:HASH` then catches any rewrite.
2. **Mirror off the machine.** `AGENT_EVIDENCE_MIRROR=/mnt/audit` writes a second copy. Point it at write-once storage (S3 Object Lock, a SIEM drop folder) for real immutability.
3. **Deploy hooks via managed settings,** so agents and users can't remove them.
4. **Know the gap:** tool calls Claude Code rejects *before* running (permission denials) never reach hooks. Enable Claude Code's OpenTelemetry `tool_decision` events if you need those too.

## Backfill past sessions

```bash
agent-evidence import   # reads ~/.claude/projects/*/*.jsonl
```

Useful for "what happened last week?", but imported records are marked **lower assurance**: Claude Code's transcript format is internal and the agent can edit those files. Controls that depend on logging stay at "Gap" until live hooks are recorded.

## Commands

| Command | Does |
|---|---|
| `install [--scope user\|project\|local] [--write]` | Print or merge the hook configuration (idempotent, keeps other hooks) |
| `status` | Ledger location, size, integrity, where hooks are installed |
| `findings [--since 7d] [--min-severity medium] [--allow-domain D]` | Terminal list of findings |
| `report [--since 30d] [-f html\|md\|json] [-o FILE] [--allow-domain D]` | Evidence pack (exit 1 if integrity fails) |
| `verify [--anchor SEQ:HASH] [--json]` | Check the chain |
| `anchor` | Print the current head to publish |
| `import [--root DIR]` | Backfill from transcripts |

`AGENT_EVIDENCE_HOME` moves the ledger (default `~/.agent-evidence`).

## Who uses it

Using agent-evidence? **[Add your company to ADOPTERS.md](ADOPTERS.md)**.

## 👋 Need help passing the audit?

agent-evidence is free and open source. **AIMM Consulting** helps teams roll out AI coding agents in regulated environments: hook deployment via managed settings, immutable log shipping, control narratives your auditor accepts, and reviews of agent permissions, skills and MCP servers.

| Offer | Price |
|---|---|
| **AI Agent Readiness Check**: one week on your team, findings report, control gap list, fix plan | **$750** (credited towards Setup) |
| **Audit-Ready Setup**: managed-settings deployment, write-once log storage / SIEM, tuned policies, control narratives | **from $4,000** |
| **Evidence Retainer**: monthly reviewed evidence, high-risk triage, audit fieldwork support | **from $1,000 / month** |

Details: **[SERVICES.md](SERVICES.md)** · what you receive: **[sample client report (PDF)](docs/sample-client-report.pdf)** · one-pager: [PDF](docs/agent-evidence-one-pager.pdf)

**📩 [info@aimmconsulting.in](mailto:info@aimmconsulting.in?subject=AI%20agent%20readiness%20check)**

Also by the same author: **[skill-shield](https://github.com/manishgoel90/skill-shield)**, a security scanner and token auditor for Agent Skills and MCP servers.

MIT licensed.
