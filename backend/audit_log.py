from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.models import AuditRow, TaskContract
from backend.obfuscation import normalize_mock_path

_SERVER_HMAC_KEY = secrets.token_bytes(32)
_MAX_ANCHORS = 500
_ANCHORS: "OrderedDict[str, Tuple[int, str, str]]" = OrderedDict()


def _digest_row(row_dict: Dict[str, Any]) -> str:
    body = {k: v for k, v in row_dict.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sign_anchor(task_id: str, count: int, tip_hash: str) -> str:
    msg = f"{task_id}|{count}|{tip_hash}".encode("utf-8")
    return hmac.new(_SERVER_HMAC_KEY, msg, hashlib.sha256).hexdigest()


def record_chain_anchor(task_id: str, log: List[AuditRow]) -> str:
    """Persist server-side HMAC anchor (count + tip hash) to detect tail truncation."""
    count = len(log)
    tip = log[-1].hash if log else ""
    sig = _sign_anchor(task_id, count, tip)
    if task_id in _ANCHORS:
        _ANCHORS.move_to_end(task_id)
    _ANCHORS[task_id] = (count, tip, sig)
    while len(_ANCHORS) > _MAX_ANCHORS:
        _ANCHORS.popitem(last=False)
    return sig


def _safe_to_log(key: str, value: Any, contract: TaskContract) -> bool:
    """Only allowlist values guaranteed not to smuggle private (YELLOW) text."""
    if key == "amount":
        return type(value) is int
    if not isinstance(value, str):
        return False
    if key == "to":
        return value.lower() in {r.lower() for r in contract.recipients}
    if key == "url":
        return value.lower().rstrip(".,;)") in {f"https://{d}" for d in contract.domains} | {
            f"http://{d}" for d in contract.domains
        }
    if key == "path":
        return normalize_mock_path(value) in contract.files
    return False


def redact_args(
    args: Dict[str, Any],
    contract: TaskContract,
    is_private: bool,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not isinstance(args, dict):
        return out
    for k, v in args.items():
        if is_private and not _safe_to_log(str(k), v, contract):
            out[str(k)] = "[REDACTED_PRIVATE]"
        elif isinstance(v, str) and len(v) > 96:
            out[str(k)] = v[:96] + "…"
        else:
            out[str(k)] = v
    return out


def append_audit_row(
    log: List[AuditRow],
    tool: str,
    args: Dict[str, Any],
    verdict: str,
    rule: str,
    owasp: Iterable[str],
    sources: Iterable[str],
    untrusted: bool,
    private: bool,
    contract: Optional[TaskContract] = None,
) -> AuditRow:
    safe_args = redact_args(args, contract, private) if contract is not None else {
        k: ("[REDACTED_PRIVATE]" if private else (v[:96] + "…" if isinstance(v, str) and len(v) > 96 else v))
        for k, v in (args.items() if isinstance(args, dict) else [])
    }
    prev_hash = log[-1].hash if log else ""
    payload = {
        "n": len(log),
        "tool": tool,
        "args": safe_args,
        "verdict": verdict,
        "rule": rule,
        "owasp": list(owasp),
        "sources": list(sources),
        "untrusted": bool(untrusted),
        "private": bool(private),
        "prev": prev_hash,
    }
    row_hash = _digest_row(payload)
    row = AuditRow(**payload, hash=row_hash)
    log.append(row)
    return row


def verify_chain_detailed(
    rows: List[Dict[str, Any]],
    task_id: Optional[str] = None,
) -> Tuple[bool, Optional[int], str]:
    """Verify SHA-256 chain AND (when task_id is supplied) server-side HMAC anchor against tail truncation."""
    prev = ""
    for expected_idx, row in enumerate(rows):
        if row.get("prev", None) != prev:
            return (
                False,
                expected_idx,
                f"Chain link mismatch at row #{expected_idx} (previous hash does not match row #{expected_idx - 1}).",
            )
        actual_hash = row.get("hash")
        computed = _digest_row(row)
        if actual_hash != computed:
            return (
                False,
                expected_idx,
                f"Content hash mismatch at row #{expected_idx} (entry was altered after recording).",
            )
        prev = actual_hash

    if task_id and task_id in _ANCHORS:
        expected_count, expected_tip, expected_sig = _ANCHORS[task_id]
        actual_sig = _sign_anchor(task_id, len(rows), prev)
        if not hmac.compare_digest(actual_sig, expected_sig):
            if len(rows) < expected_count:
                return (
                    False,
                    max(0, len(rows) - 1),
                    f"Tail truncation detected! Server HMAC anchor expects {expected_count} rows (tip {expected_tip[:10]}…), received {len(rows)}.",
                )
            return (
                False,
                max(0, len(rows) - 1),
                f"Server HMAC anchor mismatch (expected {expected_count} rows with tip {expected_tip[:10]}…).",
            )

    suffix = " + server HMAC tail anchor" if (task_id and task_id in _ANCHORS) else ""
    return True, None, f"All {len(rows)} audit rows verified intact{suffix}."
