"""Map the ledger to the controls auditors test, and say for each one: evidence present, needs attention, or gap.

This is evidence *support*, not a certification or legal opinion. Note in particular that the EU AI Act's
logging, retention and oversight duties (Art. 12, 14, 19, 26) apply to *high-risk* AI systems; most
coding-agent use is not high-risk, so for most teams these rows are good practice, not a legal requirement.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import asdict, dataclass
from typing import Any, Dict, List

from .ledger import Verification
from .policy import Finding

CATALOG: Dict[str, Dict[str, str]] = {
    "EU-AIA-12": {"framework": "EU AI Act", "ref": "Art. 12", "name": "Record-keeping: automatic logging of events"},
    "EU-AIA-14": {"framework": "EU AI Act", "ref": "Art. 14", "name": "Human oversight"},
    "EU-AIA-19": {"framework": "EU AI Act", "ref": "Art. 19 / Art. 26(6)", "name": "Keep automatically generated logs for at least six months"},
    "SOC2-CC6.1": {"framework": "SOC 2", "ref": "CC6.1", "name": "Logical access to protected information assets"},
    "SOC2-CC6.6": {"framework": "SOC 2", "ref": "CC6.6", "name": "Protection against threats from outside the system boundary"},
    "SOC2-CC7.2": {"framework": "SOC 2", "ref": "CC7.2", "name": "Monitoring system components for anomalies"},
    "SOC2-CC8.1": {"framework": "SOC 2", "ref": "CC8.1", "name": "Change management: changes are authorised and reviewed"},
    "ISO27001-A.8.15": {"framework": "ISO/IEC 27001:2022", "ref": "A.8.15", "name": "Logging"},
    "ISO27001-A.8.16": {"framework": "ISO/IEC 27001:2022", "ref": "A.8.16", "name": "Monitoring activities"},
    "ISO27001-A.8.32": {"framework": "ISO/IEC 27001:2022", "ref": "A.8.32", "name": "Change management"},
    "ISO42001-A.6.2.8": {"framework": "ISO/IEC 42001:2023", "ref": "A.6.2.8", "name": "AI system recording of event logs"},
    "ISO42001-A.9": {"framework": "ISO/IEC 42001:2023", "ref": "A.9", "name": "Use of AI systems"},
}

SIX_MONTHS_DAYS = 183


@dataclass
class ControlStatus:
    id: str
    framework: str
    ref: str
    name: str
    status: str  # evidence | attention | gap
    evidence: str
    findings: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _days(first: str, last: str) -> float:
    try:
        a = _dt.datetime.fromisoformat(first.replace("Z", "+00:00"))
        b = _dt.datetime.fromisoformat(last.replace("Z", "+00:00"))
        return (b - a).total_seconds() / 86400
    except ValueError:
        return 0.0


def evaluate(records: List[Dict[str, Any]], findings: List[Finding], ver: Verification) -> List[ControlStatus]:
    hook_recs = [r for r in records if r.get("source") == "hook"]
    tool_recs = [r for r in records if r.get("category")]
    sessions = {r.get("session") for r in records if r.get("session")}
    modes = {r.get("permission_mode") for r in records if r.get("permission_mode")}
    by_control: Dict[str, List[Finding]] = {}
    for f in findings:
        for c in f.controls:
            by_control.setdefault(c, []).append(f)

    def serious(cid: str) -> List[Finding]:
        return [f for f in by_control.get(cid, []) if f.severity in ("critical", "high", "medium")]

    integrity = "chain intact" if ver.ok else f"INTEGRITY FAILURE ({len(ver.problems)} problem(s))"
    span = _days(ver.first_ts, ver.last_ts) if ver.records else 0.0
    out: List[ControlStatus] = []

    def add(cid: str, status: str, evidence: str) -> None:
        meta = CATALOG[cid]
        out.append(ControlStatus(cid, meta["framework"], meta["ref"], meta["name"], status, evidence, len(by_control.get(cid, []))))

    logging_status = "evidence" if hook_recs and ver.ok else ("gap" if not hook_recs else "attention")
    logging_ev = (f"{len(hook_recs)} live hook records across {len(sessions)} session(s), hash-chained ({integrity})"
                  if hook_recs else "No live hook records: only imported transcripts, which the agent can edit. Install the hooks.")
    for cid in ("EU-AIA-12", "ISO27001-A.8.15", "ISO42001-A.6.2.8"):
        add(cid, "attention" if serious(cid) and logging_status == "evidence" else logging_status,
            logging_ev + (f"; {len(serious(cid))} related finding(s) to review" if serious(cid) else ""))

    add("EU-AIA-19", "evidence" if span >= SIX_MONTHS_DAYS else ("attention" if ver.records else "gap"),
        f"Ledger covers {span:.0f} day(s) ({ver.first_ts[:10] or 'n/a'} to {ver.last_ts[:10] or 'n/a'}); "
        f"keep it, and an off-machine mirror, for at least {SIX_MONTHS_DAYS} days.")

    bypass = [m for m in modes if m in ("bypassPermissions", "dontAsk")]
    add("EU-AIA-14", "attention" if bypass or serious("EU-AIA-14") else ("evidence" if modes else "gap"),
        (f"Permission modes seen: {', '.join(sorted(modes)) or 'none recorded'}. ")
        + (f"Sessions ran with approvals disabled ({', '.join(bypass)}). " if bypass else "")
        + (f"{len(serious('EU-AIA-14'))} action(s) on production, external systems or git history to confirm were reviewed."
           if serious("EU-AIA-14") else ""))
    add("ISO42001-A.9", "attention" if bypass else ("evidence" if tool_recs else "gap"),
        f"{len(tool_recs)} agent actions recorded with who, where and what; "
        + ("approvals were disabled in some sessions." if bypass else "usage is attributable per user and session."))

    for cid, label in (("SOC2-CC6.1", "access to secrets/credentials or external systems"),
                       ("SOC2-CC6.6", "network access")):
        s = serious(cid)
        add(cid, "attention" if s else ("evidence" if tool_recs else "gap"),
            f"{len(s)} finding(s) for {label}." if s else f"No {label} findings in {len(tool_recs)} recorded actions.")

    for cid in ("SOC2-CC7.2", "ISO27001-A.8.16"):
        add(cid, "evidence" if ver.ok and tool_recs else ("attention" if tool_recs else "gap"),
            f"Every action checked against {len({f.rule for f in findings}) or 'all'} policy rule(s); "
            f"{len(findings)} finding(s) raised; ledger {integrity}.")

    for cid in ("SOC2-CC8.1", "ISO27001-A.8.32"):
        s = serious(cid)
        changes = [r for r in tool_recs if r.get("category") == "file_write" or (r.get("extra") or {}).get("git")]
        add(cid, "attention" if s else ("evidence" if changes else "gap"),
            f"{len(changes)} change action(s) recorded (file writes, git operations)"
            + (f"; {len(s)} need review evidence (pushes, production, destructive commands)." if s else "."))
    return out
