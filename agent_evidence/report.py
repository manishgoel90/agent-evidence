"""Evidence pack renderers: a self-contained HTML report (prints cleanly to PDF), Markdown and JSON."""

from __future__ import annotations

import collections
import datetime as _dt
import html
import json
from typing import Any, Dict, List

from . import __version__
from .controls import ControlStatus
from .ledger import Verification
from .policy import Finding

SEV_COLOR = {"critical": "#b91c1c", "high": "#dc2626", "medium": "#d97706", "low": "#2563eb", "info": "#6b7280"}
STATUS = {"evidence": ("Evidence present", "#15803d"), "attention": ("Needs attention", "#b45309"), "gap": ("Gap", "#b91c1c")}
DISCLAIMER = ("Evidence support, not a certification or legal opinion. The EU AI Act rows apply as legal duties only to "
              "high-risk AI systems; for most coding-agent use they are good practice. Calls Claude Code rejects before "
              "running (e.g. permission denials) do not reach hooks and are not in this ledger.")


def build(records: List[Dict[str, Any]], findings: List[Finding], controls: List[ControlStatus],
          ver: Verification, period: Dict[str, str]) -> Dict[str, Any]:
    tool_recs = [r for r in records if r.get("category") and r.get("event") != "PreToolUse"]
    sessions: Dict[str, Dict[str, Any]] = {}
    for r in records:
        s = r.get("session") or "(unknown)"
        info = sessions.setdefault(s, {"session": s, "user": r.get("user", ""), "host": r.get("host", ""),
                                       "cwd": r.get("cwd", ""), "first": r.get("ts", ""), "last": r.get("ts", ""),
                                       "actions": 0, "modes": set(), "branch": "", "source": r.get("source", "")})
        info["last"] = r.get("ts", info["last"])
        if r.get("permission_mode"):
            info["modes"].add(r["permission_mode"])
        if (r.get("git") or {}).get("branch"):
            info["branch"] = r["git"]["branch"]
        if r in tool_recs:
            info["actions"] += 1
    for s in sessions.values():
        s["modes"] = sorted(s["modes"])
    cats = collections.Counter(r.get("category") for r in tool_recs)
    sev = collections.Counter(f.severity for f in findings)
    files_written = sorted({t for r in tool_recs if r.get("category") == "file_write" for t in r.get("targets", [])})
    return {
        "tool": "agent-evidence", "version": __version__,
        "generated": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "period": period,
        "integrity": ver.to_dict(),
        "summary": {
            "sessions": len(sessions), "actions": len(tool_recs),
            "users": sorted({r.get("user") for r in records if r.get("user")}),
            "by_category": dict(cats), "findings_by_severity": dict(sev),
            "files_written": len(files_written),
            "live_records": sum(1 for r in records if r.get("source") == "hook"),
            "imported_records": sum(1 for r in records if r.get("source") == "transcript-import"),
        },
        "controls": [c.to_dict() for c in controls],
        "findings": [f.to_dict() for f in findings],
        "sessions": sorted(sessions.values(), key=lambda s: s["first"]),
        "files_written": files_written[:500],
        "disclaimer": DISCLAIMER,
    }


def to_json(pack: Dict[str, Any]) -> str:
    return json.dumps(pack, indent=2, default=str)


def to_markdown(pack: Dict[str, Any]) -> str:
    s, i = pack["summary"], pack["integrity"]
    out = [f"# AI agent evidence report", "",
           f"Period: **{pack['period'].get('since') or 'start'} → {pack['period'].get('until') or 'now'}** · generated {pack['generated']} · agent-evidence {pack['version']}", "",
           f"**Ledger integrity:** {'✅ chain intact' if i['ok'] else '❌ FAILED'} · {i['records']} records · head `{i['head'][:16]}…`", ""]
    for p in i["problems"]:
        out.append(f"- ⚠️ {p}")
    out += ["", f"**{s['sessions']} sessions · {s['actions']} agent actions · {s['files_written']} files written · users: {', '.join(s['users']) or 'n/a'}**", "",
            "## Control coverage", "", "| Framework | Control | Status | Evidence |", "|---|---|---|---|"]
    for c in pack["controls"]:
        out.append(f"| {c['framework']} | {c['ref']} {c['name']} | {STATUS[c['status']][0]} | {c['evidence'].replace('|', '/')} |")
    out += ["", "## Findings", ""]
    if pack["findings"]:
        out += ["| Severity | Rule | Finding | Record | Time |", "|---|---|---|---|---|"]
        for f in pack["findings"][:300]:
            out.append(f"| {f['severity']} | {f['rule']} | {f['title']}: `{f['detail'][:120].replace('|', '/')}` | #{f['seq']} | {f['ts'][:19]} |")
    else:
        out.append("No findings.")
    out += ["", "## Sessions", "", "| Session | User | Branch | Actions | Permission modes | First | Last |", "|---|---|---|---|---|---|---|"]
    for x in pack["sessions"]:
        out.append(f"| `{x['session'][:12]}` | {x['user']} | {x['branch']} | {x['actions']} | {', '.join(x['modes'])} | {x['first'][:19]} | {x['last'][:19]} |")
    out += ["", f"_{pack['disclaimer']}_", ""]
    return "\n".join(out)


def to_html(pack: Dict[str, Any]) -> str:
    e = html.escape
    s, i = pack["summary"], pack["integrity"]
    integ = (f'<span class="pill" style="background:#15803d">Chain intact</span>' if i["ok"]
             else f'<span class="pill" style="background:#b91c1c">Integrity failure</span>')
    sev_cards = "".join(f'<div class="card"><div class="n" style="color:{SEV_COLOR[k]}">{s["findings_by_severity"].get(k, 0)}</div><div class="l">{k}</div></div>'
                        for k in ("critical", "high", "medium", "low"))
    ctrl_rows = "".join(
        f"<tr><td>{e(c['framework'])}</td><td><b>{e(c['ref'])}</b> {e(c['name'])}</td>"
        f"<td><span class='pill' style='background:{STATUS[c['status']][1]}'>{STATUS[c['status']][0]}</span></td><td>{e(c['evidence'])}</td></tr>"
        for c in pack["controls"])
    find_rows = "".join(
        f"<tr><td><span class='pill' style='background:{SEV_COLOR[f['severity']]}'>{e(f['severity'])}</span></td><td>{e(f['rule'])}</td>"
        f"<td><b>{e(f['title'])}</b><br><code>{e(f['detail'][:200])}</code></td><td>#{f['seq']}</td><td>{e(f['ts'][:19])}</td><td><code>{e(f['session'][:8])}</code></td></tr>"
        for f in pack["findings"][:500]) or "<tr><td colspan=6>No findings.</td></tr>"
    sess_rows = "".join(
        f"<tr><td><code>{e(x['session'][:12])}</code></td><td>{e(x['user'])}@{e(x['host'])}</td><td>{e(x['branch'])}</td>"
        f"<td>{x['actions']}</td><td>{e(', '.join(x['modes']))}</td><td>{e(x['first'][:19])}</td><td>{e(x['last'][:19])}</td><td>{e(x['source'])}</td></tr>"
        for x in pack["sessions"]) or "<tr><td colspan=8>No sessions.</td></tr>"
    problems = "".join(f"<li>{e(p)}</li>" for p in i["problems"])
    cats = ", ".join(f"{k}: {v}" for k, v in sorted(s["by_category"].items())) or "none"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Agent Evidence Report</title><style>
:root{{--fg:#111827;--muted:#6b7280;--line:#e5e7eb;--bg:#fff;--soft:#f9fafb}}
body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--fg);background:var(--bg);margin:0;padding:32px 16px}}
main{{max-width:1080px;margin:0 auto}} h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:18px;margin:32px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}}
.meta{{color:var(--muted)}} .cards{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}} .card{{flex:1 1 100px;min-width:0;background:var(--soft);border:1px solid var(--line);border-radius:10px;padding:12px 14px}}
.n{{font-size:26px;font-weight:700}} .l{{color:var(--muted);text-transform:capitalize}} table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}} th{{background:var(--soft)}} code{{font-size:12px;word-break:break-all}}
.pill{{display:inline-block;color:#fff;border-radius:999px;padding:1px 9px;font-size:12px;white-space:nowrap}} .note{{color:var(--muted);font-size:12px;margin-top:28px}}
.wrap{{overflow-x:auto}} @media print{{body{{padding:0}} h2{{break-after:avoid}} tr{{break-inside:avoid}}}}
</style></head><body><main>
<h1>AI Agent Evidence Report</h1>
<div class="meta">Period {e(pack['period'].get('since') or 'start')} → {e(pack['period'].get('until') or 'now')} · generated {e(pack['generated'])} · agent-evidence {e(pack['version'])}</div>
<h2>Ledger integrity</h2><p>{integ} {i['records']} records · first {e(i['first_ts'][:19])} · last {e(i['last_ts'][:19])} · head <code>{e(i['head'][:24])}…</code></p>{'<ul>' + problems + '</ul>' if problems else ''}
<div class="cards"><div class="card"><div class="n">{s['sessions']}</div><div class="l">sessions</div></div><div class="card"><div class="n">{s['actions']}</div><div class="l">agent actions</div></div>
<div class="card"><div class="n">{s['files_written']}</div><div class="l">files written</div></div>{sev_cards}</div>
<p class="meta">Users: {e(', '.join(s['users']) or 'n/a')} · actions by type: {e(cats)} · live hook records: {s['live_records']} · imported (lower assurance): {s['imported_records']}</p>
<h2>Control coverage</h2><div class="wrap"><table><tr><th>Framework</th><th>Control</th><th>Status</th><th>Evidence</th></tr>{ctrl_rows}</table></div>
<h2>Findings</h2><div class="wrap"><table><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Record</th><th>Time (UTC)</th><th>Session</th></tr>{find_rows}</table></div>
<h2>Sessions</h2><div class="wrap"><table><tr><th>Session</th><th>User</th><th>Branch</th><th>Actions</th><th>Permission modes</th><th>First</th><th>Last</th><th>Source</th></tr>{sess_rows}</table></div>
<p class="note">{e(pack['disclaimer'])} Each finding cites its ledger record (#seq), which can be verified with <code>agent-evidence verify</code>.</p>
</main></body></html>"""
