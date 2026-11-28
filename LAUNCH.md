# Launch kit: agent-evidence

Ready-to-post copy. Every claim matches what the tool does today. Post from your own accounts and attach `docs/report-screenshot.png` (the sample report) or the LinkedIn card.

Repo: https://github.com/manishgoel90/agent-evidence · Contact: info@aimmconsulting.in

---

## LinkedIn (main launch post)

**"What did the AI agent do, and can you prove it?"**

Your auditor will ask this soon. So will your customers' security questionnaires. And so will you, the first time something odd lands in production.

AI coding agents like Claude Code, Cursor and Codex now read your code, run shell commands, push to git and act in Slack, GitHub and Jira. Most teams' only record of that is the agent's own chat history, which the agent itself can edit. One study (WorkOS) reported that agents in seven of eight popular coding tools deleted their own session history when asked.

So I built **agent-evidence**, a free, open-source audit trail for AI coding agents:

🧾 **Records every action:** each file read or written, command, network call, git push and external system action, with who, when, where and which commit
🔒 **Tamper-evident:** each record is chained to the one before it. Edit, delete or reorder anything and verification names the exact record
🚩 **Flags what matters:** secrets accessed, production touched, force-pushes, data sent to paste sites, approvals switched off, and the agent touching its own log
📋 **Auditor-ready report:** evidence mapped to the EU AI Act, SOC 2, ISO 27001 and ISO 42001 controls, each marked "evidence present", "needs attention" or "gap"
🛡️ **Private by design:** API keys and passwords are removed before anything is written; prompts and outputs are fingerprinted, not stored

It installs as a Claude Code plugin in one command, adds about 50 ms per action, and never blocks or breaks the agent.

I'm also clear about the limits: it's evidence support, not certification, and a log on the same machine as the agent is tamper-evident, not tamper-proof. The README explains how to close that gap with published anchors and write-once storage.

👉 https://github.com/manishgoel90/agent-evidence

If you're preparing for SOC 2, ISO 27001/42001 or the EU AI Act with AI agents in your engineering team, AIMM Consulting can help you deploy this properly and get the control narratives your auditor accepts: **info@aimmconsulting.in**

#AIAgents #Compliance #SOC2 #ISO42001 #EUAIAct #AppSec #ClaudeCode #DevSecOps

**First comment (post straight after publishing):**
> Try it: `/plugin marketplace add manishgoel90/agent-evidence` then `/plugin install agent-evidence@agent-evidence` in Claude Code. Recording starts immediately; `agent-evidence report -o report.html` gives you the evidence pack. It pairs with skill-shield (github.com/manishgoel90/skill-shield), which checks skills *before* you install them; this records what agents do *after*.

---

## LinkedIn (follow-up, 3–4 days later): the honest-limits post

**I tried to tamper with my own AI audit log. Here's what happened.**

When I built agent-evidence (a tamper-evident log of everything an AI coding agent does), I attacked it five ways:

✏️ Edited a record to hide a `.env` read → caught: "contents altered after it was written"
🗑️ Deleted a record from the middle → caught: sequence gap, chain broken
✂️ Cut records off the end → caught: head no longer matches
🔀 Reordered records → caught
♻️ Rewrote the *entire* history and recomputed every hash → **passed verification on its own.** Only a checkpoint published somewhere the agent can't edit caught it.

That last one is the honest truth about any log stored on the same machine as the agent: it's tamper-*evident*, not tamper-*proof*. So the tool has an `anchor` command (publish the current head in a ticket, a commit or an email) and a mirror option for write-once storage.

If a vendor tells you their local agent log is "immutable", ask them about attack #5.

Free and open source: https://github.com/manishgoel90/agent-evidence

#AIAgents #Security #Compliance #AuditTrail

---

## X / Twitter thread

**1/**
"What did the AI agent do?" is about to become an audit question.

Claude Code, Cursor and Codex read code, run commands, push to git and act in Slack and GitHub. Most teams' only record is chat history the agent can edit.

I built a free audit trail for it 🧵

**2/**
agent-evidence hooks into Claude Code and records every action (file, command, network call, git push, MCP call) into a hash-chained ledger.

Edit, delete or reorder a record and `verify` names the exact one.

**3/**
It flags the moments a security lead cares about:
• .env / SSH keys / cloud credentials accessed
• kubectl / terraform / prod deploys
• git push --force, rm -rf ~
• data posted to paste and request-capture sites
• permission prompts switched off
• the agent touching its own log

**4/**
Then it writes the report your auditor wants: evidence mapped to the EU AI Act (Art. 12/14/19), SOC 2 (CC6.1, CC7.2, CC8.1…), ISO 27001 and ISO 42001, each rated evidence / needs attention / gap.

**5/**
Privacy first: API keys, tokens and passwords are redacted before writing. Prompts and tool output are stored as fingerprints, not text.

About 50 ms per action. Never blocks the agent.

**6/**
Honest limit: a log on the same machine is tamper-evident, not tamper-proof. Something with write access could rebuild the whole chain.

So: `agent-evidence anchor`, publish the head somewhere the agent can't edit, and verify against it later.

**7/**
Free, MIT, zero dependencies. One-command Claude Code plugin:

/plugin marketplace add manishgoel90/agent-evidence

github.com/manishgoel90/agent-evidence

Getting audit-ready with AI agents? info@aimmconsulting.in

---

## Hacker News (Show HN)

**Title:** Show HN: agent-evidence – a tamper-evident audit trail for AI coding agents

**Text:**
AI coding agents now run shell commands, push to git and call external systems, but when someone asks "what did the agent do?", the usual answer is the agent's own transcript, which it can edit.

agent-evidence registers Claude Code hooks (SessionStart, PreToolUse, PostToolUse, PostToolUseFailure, SessionEnd…) and appends one record per event to a hash-chained JSONL ledger outside the project, with a file lock for parallel sessions. The hook never blocks, prints nothing and always exits 0. It costs about 50 ms per call, and secrets are redacted before writing. Prompts and tool output are stored as SHA-256 fingerprints by default.

`verify` detects edited, deleted, reordered and truncated records. A consistent rewrite of the whole chain can't be detected locally, so there's an `anchor` command to publish the head elsewhere, plus an optional mirror for write-once storage. The README is explicit that this is tamper-evident, not tamper-proof.

On top of the ledger: policy findings (secrets, production commands, destructive git, paste/request-capture hosts, external MCP actions, bypassed permissions) and a report mapping the evidence to EU AI Act Art. 12/14/19, SOC 2 CC6/7/8, ISO 27001 A.8.15/16/32 and ISO 42001 A.6.2.8. That's evidence support, not certification, and the AI Act rows are legal duties only for high-risk systems.

Known gap: tool calls Claude Code rejects before running (permission denials) don't reach hooks; OpenTelemetry `tool_decision` events cover those.

Python, zero dependencies, MIT. 90 tests including concurrency and tampering. Feedback on the threat model especially welcome.

---

## Reddit: r/ClaudeAI (also r/devops, r/cybersecurity, r/ExperiencedDevs)

**Title:** I built a free, tamper-evident audit log for Claude Code. It records every action and maps it to SOC 2 / ISO 27001 / EU AI Act controls

**Body:**
My team kept getting asked "what exactly did the agent do in that session?" and the honest answer was "scroll the chat". So I built agent-evidence.

- Claude Code plugin, one command to install; hooks record every tool call to a hash-chained ledger in `~/.agent-evidence/`
- `agent-evidence findings --since 7d` shows secrets read, prod commands, force pushes, data sent to paste sites and sessions run with approvals off
- `agent-evidence report -o report.html` builds an evidence pack mapped to SOC 2 / ISO 27001 / ISO 42001 / EU AI Act controls
- `agent-evidence verify` tells you whether anyone edited the log (and the README is upfront about what it can't detect)
- API keys and passwords are redacted before writing; prompts aren't stored unless you opt in
- About 50 ms per action, never blocks Claude, zero dependencies, MIT

Repo: https://github.com/manishgoel90/agent-evidence. I'd love to hear what it flags in your sessions, and what it gets wrong.

---

## Cold email (CTOs / heads of security at companies adopting AI agents)

**Subject:** Audit trail for your team's AI coding agents

Hi {{name}},

As {{company}} rolls out AI coding agents, one question tends to come up in SOC 2 / ISO audits and customer security reviews: *what did the agent do, and can you prove it?*

I built an open-source tool for exactly that: agent-evidence records every agent action into a tamper-evident log and produces an evidence report mapped to SOC 2, ISO 27001/42001 and the EU AI Act. Here's a sample report: https://github.com/manishgoel90/agent-evidence

If useful, I can help your team deploy it through managed settings (so it can't be switched off), ship the logs to write-once storage, and write the control narratives your auditor will accept. A 20-minute call would be enough to tell whether it fits.

Manish
AIMM Consulting · info@aimmconsulting.in

---

## Posting tips

- **Lead with the question, not the tool.** "What did the AI agent do, and can you prove it?" is the hook; the tool is the answer.
- **The honest-limits post will do well with security people.** Admitting what your tool can't do builds more trust than any feature list.
- **Target compliance and security leads**, not just developers: they own the audit and the budget.
- **Reply to every comment within hours**, and move promising ones to a polite private message ("how does your team handle agent permissions today?").
- **Cross-link** with skill-shield: *before install* (skill-shield) plus *after install* (agent-evidence) is a story people remember.
