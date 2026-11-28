"""agent-evidence: tamper-evident audit trail and compliance evidence for AI coding agents.

    agent-evidence install [--scope user|project|local] [--write]   wire up Claude Code hooks
    agent-evidence status                                            where the ledger is, how much it holds
    agent-evidence verify [--anchor SEQ:HASH]                        check the hash chain (exit 1 on tampering)
    agent-evidence anchor                                            print the current head to publish elsewhere
    agent-evidence import [--root DIR]                               backfill past sessions from transcripts
    agent-evidence findings [--since 7d] [--min-severity medium]     quick terminal view
    agent-evidence report [--since 30d] [-f html|md|json] [-o FILE]  the evidence pack for auditors
    agent-evidence hook                                              (called by Claude Code; reads stdin)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shutil
import sys
from typing import Any, Dict, List, Optional

from . import __version__, controls, hook, importer, report
from .ledger import Ledger, anchor, home, verify
from .policy import SEVERITY_ORDER, check_all

HOOK_EVENTS = ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop", "SessionEnd"]
TOOL_EVENTS = {"PreToolUse", "PostToolUse", "PostToolUseFailure"}


def _parse_when(value: Optional[str]) -> Optional[str]:
    """Accept 7d / 12h / 2026-11-01 / full ISO; return an ISO UTC string for comparison."""
    if not value:
        return None
    m = re.fullmatch(r"(\d+)([dhw])", value.strip())
    now = _dt.datetime.now(_dt.timezone.utc)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"d": _dt.timedelta(days=n), "h": _dt.timedelta(hours=n), "w": _dt.timedelta(weeks=n)}[unit]
        return (now - delta).isoformat().replace("+00:00", "Z")
    try:
        dt = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SystemExit(f"agent-evidence: cannot parse date '{value}' (use 7d, 12h, 2w or YYYY-MM-DD)") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _norm_ts(ts: str) -> str:
    try:
        dt = _dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt.astimezone(_dt.timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return str(ts)


def _select(args: argparse.Namespace) -> List[Dict[str, Any]]:
    since, until = _parse_when(getattr(args, "since", None)), _parse_when(getattr(args, "until", None))
    out = []
    for r in Ledger().records():
        if "_corrupt" in r:
            continue
        ts = _norm_ts(r.get("ts", ""))
        if since and ts < since:
            continue
        if until and ts > until:
            continue
        if getattr(args, "session", None) and not str(r.get("session", "")).startswith(args.session):
            continue
        out.append(r)
    return out


def hook_command() -> str:
    """The command Claude Code runs. Uses this interpreter and this package, so it works without PATH setup."""
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return f'"{sys.executable}" "{os.path.join(pkg_parent, "bin", "agent-evidence-hook")}"' \
        if os.path.exists(os.path.join(pkg_parent, "bin", "agent-evidence-hook")) else f'"{sys.executable}" -m agent_evidence hook'


def hooks_config(command: str) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {}
    for ev in HOOK_EVENTS:
        entry: Dict[str, Any] = {"hooks": [{"type": "command", "command": command, "timeout": 10}]}
        if ev in TOOL_EVENTS:
            entry = {"matcher": "*", **entry}
        cfg[ev] = [entry]
    return {"hooks": cfg}


def settings_path(scope: str) -> str:
    if scope == "user":
        return os.path.join(os.environ.get("CLAUDE_CONFIG_DIR", os.path.expanduser("~/.claude")), "settings.json")
    return os.path.join(os.getcwd(), ".claude", "settings.local.json" if scope == "local" else "settings.json")


def merge_hooks(existing: Dict[str, Any], add: Dict[str, Any]) -> Dict[str, Any]:
    """Add our hook entries without touching anyone else's; idempotent."""
    out = json.loads(json.dumps(existing))
    hooks = out.setdefault("hooks", {})
    for ev, entries in add["hooks"].items():
        current = hooks.setdefault(ev, [])
        for entry in entries:
            cmd = entry["hooks"][0]["command"]
            if not any(h.get("command") == cmd for e in current for h in e.get("hooks", [])):
                current.append(entry)
    return out


def cmd_install(args: argparse.Namespace) -> int:
    cfg = hooks_config(hook_command())
    path = settings_path(args.scope)
    if not args.write:
        print(f"# Add this to {path} (or re-run with --write to merge it in automatically):")
        print(json.dumps(cfg, indent=2))
        return 0
    existing: Dict[str, Any] = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                existing = json.load(fh)
        except ValueError:
            print(f"agent-evidence: {path} is not valid JSON; not touching it.", file=sys.stderr)
            return 2
        shutil.copyfile(path, path + ".bak")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(merge_hooks(existing, cfg), fh, indent=2)
        fh.write("\n")
    print(f"Hooks installed in {path}" + (" (previous version saved as .bak)" if existing else ""))
    print(f"Evidence ledger: {os.path.join(home(), 'ledger.jsonl')}")
    print("Tip: for the strongest evidence, deploy these hooks through managed settings so the agent cannot remove them.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    led = Ledger()
    v = verify(led)
    print(f"agent-evidence {__version__}")
    print(f"ledger:   {led.path}")
    print(f"records:  {v.records}  ({v.first_ts[:19] or '-'} → {v.last_ts[:19] or '-'})")
    print(f"chain:    {'intact' if v.ok else 'BROKEN - run: agent-evidence verify'}")
    for scope in ("user", "project", "local"):
        p = settings_path(scope)
        installed = os.path.exists(p) and "agent-evidence" in open(p, encoding="utf-8").read()
        print(f"hooks ({scope:7}): {'installed' if installed else 'not installed'}  {p}")
    if os.environ.get("AGENT_EVIDENCE_MIRROR"):
        print(f"mirror:   {os.environ['AGENT_EVIDENCE_MIRROR']}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    v = verify(Ledger(), args.anchor)
    if args.json:
        print(json.dumps(v.to_dict(), indent=2))
    else:
        print(("✅ Ledger intact" if v.ok else "❌ Ledger integrity FAILED") + f": {v.records} records, head {v.head[:16]}…")
        for p in v.problems:
            print(f"   - {p}")
    return 0 if v.ok else 1


def cmd_anchor(args: argparse.Namespace) -> int:
    a = anchor(Ledger())
    print(a)
    print("Publish this somewhere the agent cannot edit (ticket, commit message, email, chat). "
          "Later: agent-evidence verify --anchor " + a, file=sys.stderr)
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    led = Ledger()
    known = {r.get("tool_use_id") for r in led.records() if r.get("tool_use_id")}
    files = transcript_files = importer.transcript_files(args.root)
    added = 0
    for path in files:
        for rec in importer.parse_transcript(path):
            if rec.get("tool_use_id") and rec["tool_use_id"] in known:
                continue
            rec["recorder"] = f"agent-evidence/{__version__}"
            led.append(rec)
            known.add(rec.get("tool_use_id"))
            added += 1
    print(f"Imported {added} tool call(s) from {len(transcript_files)} transcript(s) into {led.path}")
    print("Note: imported records are lower assurance (the agent can edit transcripts); live hooks are the real evidence.")
    return 0


def _pack(args: argparse.Namespace) -> Dict[str, Any]:
    records = _select(args)
    findings = check_all(records, args.allow_domain or None)
    ver = verify(Ledger())
    ctrls = controls.evaluate(records, findings, ver)
    return report.build(records, findings, ctrls, ver, {"since": args.since or "", "until": args.until or ""})


def cmd_findings(args: argparse.Namespace) -> int:
    records = _select(args)
    floor = SEVERITY_ORDER[args.min_severity]
    fs = [f for f in check_all(records, args.allow_domain or None) if SEVERITY_ORDER[f.severity] >= floor]
    if not fs:
        print(f"No findings at {args.min_severity} or above in {len(records)} record(s).")
        return 0
    for f in fs:
        print(f"{f.severity.upper():8} {f.rule:16} #{f.seq:<6} {f.ts[:19]}  {f.title}")
        print(f"{'':26}↳ {f.detail[:140]}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    pack = _pack(args)
    fmt = args.format or ("html" if (args.output or "").endswith(".html") else "md" if (args.output or "").endswith(".md") else "json" if (args.output or "").endswith(".json") else "md")
    text = {"html": report.to_html, "md": report.to_markdown, "json": report.to_json}[fmt](pack)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        s = pack["summary"]
        print(f"Wrote {args.output}: {s['sessions']} sessions, {s['actions']} actions, "
              f"{sum(s['findings_by_severity'].values())} findings, ledger {'intact' if pack['integrity']['ok'] else 'FAILED'}")
    else:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))
    return 0 if pack["integrity"]["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-evidence", description="Tamper-evident audit trail and compliance evidence for AI coding agents.")
    p.add_argument("--version", action="version", version=f"agent-evidence {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("install", help="register the Claude Code hooks")
    s.add_argument("--scope", choices=["user", "project", "local"], default="user")
    s.add_argument("--write", action="store_true", help="merge into the settings file (a .bak copy is kept)")
    s.set_defaults(func=cmd_install)

    sub.add_parser("status", help="ledger location, size, integrity and hook status").set_defaults(func=cmd_status)

    s = sub.add_parser("verify", help="verify the hash chain")
    s.add_argument("--anchor", help="a previously published SEQ:HASH that must still be in the ledger")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_verify)

    sub.add_parser("anchor", help="print the current head to publish outside the agent's reach").set_defaults(func=cmd_anchor)

    s = sub.add_parser("import", help="backfill from Claude Code transcripts (lower assurance)")
    s.add_argument("--root", help="transcripts root (default ~/.claude/projects)")
    s.set_defaults(func=cmd_import)

    for name, fn, helptext in (("findings", cmd_findings, "list policy findings"), ("report", cmd_report, "write the evidence pack")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--since", help="7d, 12h, 2w or a date (default: everything)")
        s.add_argument("--until")
        s.add_argument("--session", help="only this session id (prefix ok)")
        s.add_argument("--allow-domain", action="append", default=[], metavar="DOMAIN", help="approved network domain (repeatable)")
        if name == "findings":
            s.add_argument("--min-severity", default="low", choices=list(SEVERITY_ORDER))
        else:
            s.add_argument("-f", "--format", choices=["html", "md", "json"])
            s.add_argument("-o", "--output")
        s.set_defaults(func=fn)

    sub.add_parser("hook", help="(internal) handle one Claude Code hook event from stdin").set_defaults(func=lambda a: hook.main())
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except BrokenPipeError:  # output piped into `head` etc.
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
