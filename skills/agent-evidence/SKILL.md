---
name: agent-evidence
description: Produce audit and compliance evidence of what AI coding agents did - files touched, commands run, network and production access - from a tamper-evident ledger, mapped to EU AI Act, SOC 2, ISO 27001 and ISO 42001. Use when the user asks what the agent did, needs an audit trail or evidence report, is preparing for an audit, or wants to check the log hasn't been tampered with.
---

# agent-evidence

Every Claude Code action is recorded by hooks into a hash-chained ledger at `~/.agent-evidence/ledger.jsonl`. This skill turns that ledger into answers and reports. Commands are relative to this plugin's folder: `python3 bin/agent-evidence <command>` (or `agent-evidence <command>` if installed with pip).

## Answer "what did the agent do?"

```bash
python3 bin/agent-evidence findings --since 7d --min-severity medium
python3 bin/agent-evidence status
```

Summarise by severity, and cite record numbers (`#seq`) so every claim traces back to the ledger.

## Produce an evidence report for an auditor

```bash
python3 bin/agent-evidence report --since 30d -o agent-evidence-report.html
```

Use `-f md` for something pasteable, or `-f json` for GRC tools. Add `--allow-domain <domain>` for each approved network destination so only unexpected network access is flagged. Tell the user where the file was written and the headline numbers: sessions, actions, findings and integrity status.

## Check the log hasn't been tampered with

```bash
python3 bin/agent-evidence verify
python3 bin/agent-evidence anchor      # print the current head
```

Recommend that the user publishes the anchor somewhere the agent can't edit (a ticket, a commit message, an email) and later runs `verify --anchor SEQ:HASH`. A consistent rewrite of the whole ledger is only detectable against a published anchor. Be honest about that.

## Rules

- Never edit, delete or "fix" anything under `~/.agent-evidence/`. Reporting on the ledger is fine; changing it is exactly what this tool exists to detect, and doing it raises a critical finding.
- If `verify` fails, say so plainly and show the problems. Do not try to repair the chain.
- Imported transcript records (`source: transcript-import`) are lower assurance than live hook records; say so when they make up the evidence.
- This is evidence support, not legal advice or certification. The EU AI Act logging rows are legal duties only for high-risk AI systems.

Source and docs: https://github.com/manishgoel90/agent-evidence (MIT). Help preparing for an audit: info@aimmconsulting.in
