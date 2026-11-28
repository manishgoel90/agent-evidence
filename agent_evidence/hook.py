"""Claude Code hook handler: one event on stdin -> one redacted, hash-chained ledger record.

Contract: never block, never print to stdout, always exit 0, finish fast. A broken audit logger must
never break the developer's agent. Failures are written to `errors.log` in the evidence home instead.
"""

from __future__ import annotations

import datetime as _dt
import getpass
import hashlib
import json
import os
import shutil
import socket
import sys
from typing import Any, Dict, Optional

from . import __version__
from .classify import classify, summarize
from .ledger import Ledger, home
from .redact import fingerprint, redact, scrub

TOOL_EVENTS = {"PreToolUse", "PostToolUse", "PostToolUseFailure"}


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _git_info(cwd: str) -> Dict[str, str]:
    """Branch and HEAD commit read straight from .git (no subprocess: hooks must be fast)."""
    d = os.path.abspath(cwd or ".")
    for _ in range(25):
        g = os.path.join(d, ".git")
        if os.path.isdir(g):
            try:
                with open(os.path.join(g, "HEAD"), encoding="utf-8") as fh:
                    head = fh.read().strip()
                if head.startswith("ref: "):
                    ref = head[5:]
                    sha = ""
                    ref_file = os.path.join(g, ref)
                    if os.path.exists(ref_file):
                        sha = open(ref_file, encoding="utf-8").read().strip()
                    else:
                        packed = os.path.join(g, "packed-refs")
                        if os.path.exists(packed):
                            for line in open(packed, encoding="utf-8"):
                                if line.strip().endswith(" " + ref):
                                    sha = line.split()[0]
                    return {"branch": ref.rsplit("refs/heads/", 1)[-1], "head": sha[:12]}
                return {"branch": "(detached)", "head": head[:12]}
            except OSError:
                return {}
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return {}


def _actor() -> Dict[str, str]:
    try:
        user = os.environ.get("AGENT_EVIDENCE_USER") or getpass.getuser()
    except Exception:  # noqa: BLE001
        user = "unknown"
    return {"user": user, "host": socket.gethostname()}


def build_record(ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    event = str(ev.get("hook_event_name", ""))
    if not event:
        return None
    rec: Dict[str, Any] = {
        "v": 1,
        "ts": _utc_now(),
        "source": "hook",
        "agent": "claude-code",
        "event": event,
        "session": str(ev.get("session_id", "")),
        "cwd": str(ev.get("cwd", "")),
        "permission_mode": ev.get("permission_mode", ""),
        **_actor(),
    }
    if ev.get("agent_type"):
        rec["subagent"] = str(ev.get("agent_type"))
    git = _git_info(rec["cwd"])
    if git:
        rec["git"] = git

    if event in TOOL_EVENTS:
        tool = str(ev.get("tool_name", ""))
        tool_input = ev.get("tool_input") or {}
        category, targets, extra = classify(tool, tool_input)
        rec.update({
            "tool": tool,
            "tool_use_id": str(ev.get("tool_use_id", "")),
            "category": category,
            "targets": [scrub(t)[:300] for t in targets],
            "summary": scrub(summarize(tool, tool_input))[:400],
            "input": redact(tool_input),
            "extra": redact(extra),
        })
        if ev.get("mcp_server"):
            rec["extra"]["mcp_server"] = str(ev["mcp_server"])
        if ev.get("duration_ms") is not None:
            rec["duration_ms"] = ev.get("duration_ms")
        if event == "PostToolUse":
            resp = ev.get("tool_response")
            rec["outcome"] = "ok"
            rec["response"] = {"bytes": len(json.dumps(resp, default=str)) if resp is not None else 0,
                               "sha256": fingerprint(json.dumps(resp, default=str, sort_keys=True))}
            if isinstance(resp, dict) and (resp.get("is_error") or resp.get("isError")):
                rec["outcome"] = "error"
        elif event == "PostToolUseFailure":
            rec["outcome"] = "interrupted" if ev.get("is_interrupt") else "error"
            rec["error"] = scrub(str(ev.get("error", "")))[:500]
        else:
            rec["outcome"] = "attempted"
    elif event == "UserPromptSubmit":
        prompt = str(ev.get("prompt", ""))
        rec["prompt"] = {"chars": len(prompt), "sha256": fingerprint(prompt)}
        if os.environ.get("AGENT_EVIDENCE_LOG_PROMPTS") == "1":
            rec["prompt"]["text"] = redact(prompt)
    elif event == "SessionStart":
        rec["start_source"] = str(ev.get("source", ""))
        if ev.get("model"):
            rec["model"] = str(ev.get("model"))
    elif event == "SessionEnd":
        rec["end_reason"] = str(ev.get("reason", ""))
        tp = str(ev.get("transcript_path", ""))
        if tp and os.path.isfile(tp):
            rec["transcript"] = _seal_transcript(tp, rec["session"])
    elif event == "Stop":
        msg = str(ev.get("last_assistant_message", ""))
        rec["final_message"] = {"chars": len(msg), "sha256": fingerprint(msg)}
    return rec


def _seal_transcript(path: str, session: str) -> Dict[str, Any]:
    """Hash the session transcript at session end; optionally archive a copy outside the project."""
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    info: Dict[str, Any] = {"sha256": h.hexdigest(), "bytes": size}
    if os.environ.get("AGENT_EVIDENCE_ARCHIVE_TRANSCRIPTS") == "1":
        dest_dir = os.path.join(home(), "transcripts")
        os.makedirs(dest_dir, mode=0o700, exist_ok=True)
        dest = os.path.join(dest_dir, f"{session or 'session'}-{info['sha256'][:12]}.jsonl")
        shutil.copyfile(path, dest)
        info["archived"] = dest
    return info


def _mirror(line_rec: Dict[str, Any]) -> None:
    target = os.environ.get("AGENT_EVIDENCE_MIRROR")
    if not target:
        return
    os.makedirs(target, exist_ok=True)
    with open(os.path.join(target, "ledger.mirror.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line_rec, sort_keys=True, ensure_ascii=False) + "\n")


def main(stdin=None) -> int:
    stream = stdin or sys.stdin
    try:
        raw = stream.read()
        ev = json.loads(raw) if raw.strip() else {}
        rec = build_record(ev)
        if rec is not None:
            rec["recorder"] = f"agent-evidence/{__version__}"
            written = Ledger().append(rec)
            _mirror(written)
    except Exception as exc:  # noqa: BLE001 - observer must never fail the agent
        try:
            os.makedirs(home(), mode=0o700, exist_ok=True)
            with open(os.path.join(home(), "errors.log"), "a", encoding="utf-8") as fh:
                fh.write(f"{_utc_now()} {type(exc).__name__}: {exc}\n")
        except Exception:  # noqa: BLE001
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
