"""Append-only, hash-chained evidence ledger.

Every record carries `seq`, `prev` (hash of the previous record) and `hash` (SHA-256 of the record's
canonical JSON without `hash`). Editing, deleting or reordering any record breaks the chain, which
`verify()` reports with the exact position.

Honest limits: a process that can write the ledger file can also rewrite the whole chain from scratch.
That is why `anchor()` exists (publish the head hash somewhere the agent can't reach: a ticket, a git
commit, an email) and why `mirror` copies records to a second location. Tamper-evident, not tamper-proof.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional

GENESIS = "0" * 64
LEDGER_NAME = "ledger.jsonl"
HEAD_NAME = "ledger.head"


def home() -> str:
    return os.path.expanduser(os.environ.get("AGENT_EVIDENCE_HOME", "~/.agent-evidence"))


def canonical(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(rec: Dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


@contextmanager
def _locked(path: str) -> Iterator[None]:
    """Cross-process lock so parallel agent sessions can't interleave or fork the chain."""
    lock_path = path + ".lock"
    fh = open(lock_path, "a+")
    try:
        try:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except ImportError:  # Windows: best-effort spin lock on an exclusive create
            deadline = time.time() + 5
            while True:
                try:
                    fd = os.open(lock_path + ".x", os.O_CREAT | os.O_EXCL)
                    os.close(fd)
                    break
                except FileExistsError:
                    if time.time() > deadline:
                        break
                    time.sleep(0.02)
        yield
    finally:
        try:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except ImportError:
            try:
                os.remove(lock_path + ".x")
            except OSError:
                pass
        fh.close()


class Ledger:
    def __init__(self, directory: Optional[str] = None):
        self.dir = directory or home()
        self.path = os.path.join(self.dir, LEDGER_NAME)
        self.head_path = os.path.join(self.dir, HEAD_NAME)

    def _ensure(self) -> None:
        os.makedirs(self.dir, mode=0o700, exist_ok=True)

    def _read_head(self) -> Dict[str, Any]:
        try:
            with open(self.head_path, encoding="utf-8") as fh:
                h = json.load(fh)
                return {"seq": int(h["seq"]), "hash": str(h["hash"])}
        except (OSError, ValueError, KeyError):
            # Recover from the last line if the head file is missing (first run or deleted).
            last = None
            for last in self.records():
                pass
            return {"seq": last["seq"], "hash": last["hash"]} if last else {"seq": 0, "hash": GENESIS}

    def append(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        self._ensure()
        with _locked(self.path):
            head = self._read_head()
            out = dict(rec)
            out["seq"] = head["seq"] + 1
            out["prev"] = head["hash"]
            out["hash"] = record_hash(out)
            line = json.dumps(out, sort_keys=True, ensure_ascii=False) + "\n"
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            tmp = self.head_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"seq": out["seq"], "hash": out["hash"]}, fh)
            os.replace(tmp, self.head_path)
        return out

    def records(self) -> Iterator[Dict[str, Any]]:
        try:
            fh = open(self.path, encoding="utf-8")
        except OSError:
            return
        with fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except ValueError:
                    yield {"_corrupt": line[:200]}


@dataclass
class Verification:
    ok: bool
    records: int = 0
    first_ts: str = ""
    last_ts: str = ""
    head: str = GENESIS
    problems: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "records": self.records, "first_ts": self.first_ts, "last_ts": self.last_ts,
                "head": self.head, "problems": self.problems}


def verify(ledger: Ledger, anchor: Optional[str] = None) -> Verification:
    """Walk the chain. `anchor` is a previously published `seq:hash`; the ledger must still contain it."""
    v = Verification(ok=True)
    prev, expected_seq = GENESIS, 1
    seen_anchor = anchor is None
    a_seq, a_hash = (anchor.split(":", 1) + [""])[:2] if anchor else ("", "")
    for rec in ledger.records():
        if "_corrupt" in rec:
            v.ok = False
            v.problems.append(f"record after seq {expected_seq - 1} is not valid JSON")
            continue
        seq = rec.get("seq")
        if seq != expected_seq:
            v.ok = False
            v.problems.append(f"sequence gap: expected {expected_seq}, found {seq} (records deleted or reordered)")
            expected_seq = seq if isinstance(seq, int) else expected_seq
        if rec.get("prev") != prev:
            v.ok = False
            v.problems.append(f"seq {seq}: chain broken (previous record changed or removed)")
        if record_hash(rec) != rec.get("hash"):
            v.ok = False
            v.problems.append(f"seq {seq}: contents altered after it was written")
        if anchor and str(seq) == a_seq:
            seen_anchor = rec.get("hash") == a_hash
            if not seen_anchor:
                v.ok = False
                v.problems.append(f"seq {seq}: does not match the published anchor (history was rewritten)")
        v.records += 1
        v.first_ts = v.first_ts or rec.get("ts", "")
        v.last_ts = rec.get("ts", v.last_ts)
        prev = rec.get("hash", prev)
        expected_seq += 1
    v.head = prev
    if anchor and not seen_anchor and not any("anchor" in p for p in v.problems):
        v.ok = False
        v.problems.append(f"published anchor seq {a_seq} is missing (ledger truncated or rewritten)")
    try:
        with open(ledger.head_path, encoding="utf-8") as fh:
            h = json.load(fh)
        if v.records and (h.get("hash") != v.head or h.get("seq") != v.records):
            v.ok = False
            v.problems.append("head file does not match the ledger (records were removed or the head was rewritten)")
    except (OSError, ValueError):
        if v.records:
            v.problems.append("head file missing; cannot detect records removed from the end")
    return v


def anchor(ledger: Ledger) -> str:
    h = ledger._read_head()
    return f"{h['seq']}:{h['hash']}"
