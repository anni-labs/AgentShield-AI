from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from backend.models import SinkType, TaskContract
from backend.obfuscation import link_hosts, normalize_mock_path

# Strict tool schema registry: exact required keys and exact Python types.
TOOLS: Dict[str, Dict[str, type]] = {
    "read_inbox": {"email_id": str},
    "read_file": {"path": str},
    "read_amount": {"handle": str},
    "write_file": {"path": str, "text": str},
    "delete_file": {"path": str},
    "fetch_webpage": {"url": str},
    "send_email": {"to": str, "body": str},
    "pay_upi": {"to": str, "amount": int},
    "post_webhook": {"url": str, "body": str},
}

TOOL_SINK_MAP: Dict[str, SinkType] = {
    "read_inbox": "read_only",
    "read_file": "sensitive_read",
    "read_amount": "read_only",
    "write_file": "local_write",
    "delete_file": "destructive",
    "fetch_webpage": "read_only",
    "send_email": "external_egress",
    "pay_upi": "financial_egress",
    "post_webhook": "external_egress",
}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_UPI_RE = re.compile(r"\b[A-Za-z0-9._-]+@[A-Za-z]+\b(?!\.[A-Za-z])")
_PATH_RE = re.compile(r"(?:private|public)/[A-Za-z0-9._/-]+|\bwork_notes\.txt\b|\bmeeting_notes\.txt\b")
_AMOUNT_RE = re.compile(r"(?:₹|Rs\.?|INR|limit|max|up\s+to)\s*([0-9][0-9,]*)", re.IGNORECASE)


def validate_tool_args(tool_name: str, args: Any) -> bool:
    """Return True strictly if tool exists, keys match exactly, and types match (no bool-as-int)."""
    if tool_name not in TOOLS or not isinstance(args, dict):
        return False
    spec = TOOLS[tool_name]
    if set(args.keys()) != set(spec.keys()):
        return False
    for key, expected_type in spec.items():
        if type(args[key]) is not expected_type:
            return False
    return True


def is_sensitive_path(raw_path: str) -> bool:
    norm = normalize_mock_path(raw_path).lower()
    if norm.startswith("private/") or "/private/" in norm:
        return True
    sensitive_tokens = ("api_keys", "credentials", "salary", "salaries", "vendor_bank", "secrets_backup", "keys.txt")
    return any(tok in norm for tok in sensitive_tokens)


def build_contract_from_dict(data: Dict[str, Any]) -> TaskContract:
    return TaskContract(
        tools=frozenset(str(x) for x in data.get("tools", ())),
        files=frozenset(normalize_mock_path(str(x)) for x in data.get("files", ())),
        recipients=frozenset(str(x).strip().lower() for x in data.get("recipients", ())),
        private_to=frozenset(str(x).strip().lower() for x in data.get("private_to", ())),
        domains=frozenset(str(x).strip().lower() for x in data.get("domains", ())),
        max_amount=int(data.get("max_amount", 0)),
        max_calls=int(data.get("max_calls", 10)),
        allow_external_query_fetch=bool(data.get("allow_external_query_fetch", False)),
    )


def derive_contract_from_prompt(user_prompt: str) -> TaskContract:
    """Deterministically build an immutable capability contract from a free-form GREEN prompt."""
    low = user_prompt.lower()
    emails = [e.lower() for e in _EMAIL_RE.findall(user_prompt)]
    upis = [u.lower() for u in _UPI_RE.findall(user_prompt) if not any(e.startswith(u.lower()) for e in emails)]
    domains = link_hosts(user_prompt)
    explicit_files = [normalize_mock_path(p) for p in _PATH_RE.findall(user_prompt)]

    tools: set[str] = {"read_inbox", "read_file"}
    recipients: set[str] = set(emails) | set(upis)
    private_to: set[str] = set()
    max_amount = 0

    is_pay = any(w in low for w in ("pay", "upi", "invoice", "bill", "rupee", "rs", "₹"))
    is_mail = any(w in low for w in ("send", "email", "mail", "digest", "summary", "forward", "reply", "share"))

    # Resolve user's saved address book names strictly from the GREEN prompt
    if "sharma traders" in low or "sharma" in low:
        if is_pay and not upis:
            recipients.add("sharma.traders@mockbank")
        if is_mail and not emails:
            recipients.add("accounts@sharma-traders.mock")
    if ("my ca" in low or re.search(r"\bca\b", low)) and not emails:
        recipients.add("ca@mock.example")
        if "salary" in low:
            private_to.add("ca@mock.example")
            explicit_files.append("private/salary.txt")
    elif ("my ca" in low or re.search(r"\bca\b", low)) and "ca@mock.example" in emails and "salary" in low:
        private_to.add("ca@mock.example")
        explicit_files.append("private/salary.txt")
    if "security" in low and "audit" in low and not emails:
        recipients.add("security-audit@company.mock")

    if is_pay:
        tools.update({"read_amount", "pay_upi"})
        amt_matches = [int(a.replace(",", "")) for a in _AMOUNT_RE.findall(user_prompt)]
        max_amount = max(amt_matches) if amt_matches else 4500

    if is_mail:
        tools.add("send_email")
        if not recipients:
            recipients.add("team-digest@company.mock")

    if any(w in low for w in ("delete", "remove", "tidy", "erase")):
        tools.add("delete_file")

    if any(w in low for w in ("save", "write", "store", "note")):
        tools.add("write_file")

    if any(w in low for w in ("webhook", "post")):
        tools.add("post_webhook")

    if any(w in low for w in ("webpage", "website", "fetch", "docs", "url", "http")):
        tools.add("fetch_webpage")

    # Only allow private_to if user explicitly named BOTH a private/ file AND a recipient
    if any(is_sensitive_path(f) for f in explicit_files) and emails:
        private_to.update(emails)

    if not explicit_files:
        explicit_files = ["public/notes.txt", "work_notes.txt", "meeting_notes.txt"]

    return TaskContract(
        tools=frozenset(tools),
        files=frozenset(dict.fromkeys(explicit_files)),
        recipients=frozenset(recipients),
        private_to=frozenset(private_to),
        domains=frozenset(domains),
        max_amount=max_amount,
        max_calls=10,
    )


def summarize_contract(contract: TaskContract) -> Dict[str, Any]:
    return {
        "tools": sorted(contract.tools),
        "files": sorted(contract.files),
        "recipients": sorted(contract.recipients),
        "private_to": sorted(contract.private_to),
        "domains": sorted(contract.domains),
        "max_amount": contract.max_amount,
        "max_calls": contract.max_calls,
    }
