from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

from backend.models import VerdictType

_POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"
PROFILE_FILES: Dict[str, str] = {
    "balanced": "default_policy.yaml",
    "strict_zero_trust": "strict_policy.yaml",
    "allowlist_only_demo": "allowlist_demo.yaml",
}

_MAX_YAML_BYTES = 32768
_MAX_RULES = 64
_VALID_ACTIONS = {"ALLOW", "CONFIRM", "BLOCK_PRE_EXECUTION"}
_ALLOWED_PREDICATES = {
    "unknown_handle",
    "tool_not_in_contract",
    "bad_arguments",
    "call_limit_exceeded",
    "file_not_in_contract",
    "recipient_not_in_contract",
    "sink_in",
    "tool_is",
    "has_unlisted_link",
    "carries_yellow",
    "carries_or_tainted_yellow",
    "recipient_in_private_to",
    "recipient_not_in_private_to",
    "target_is_yellow",
    "target_not_explicit_contract_file",
    "tainted_by_red",
    "amount_out_of_bounds",
}


class _NoAliasSafeLoader(yaml.SafeLoader):
    """SafeLoader subclass blocking YAML anchors & aliases to prevent billion-laughs DoS."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases/anchors are forbidden in AgentShield policies.")
        node = super().compose_node(parent, index)
        if getattr(node, "anchor", None):
            raise yaml.YAMLError("YAML anchors are forbidden in AgentShield policies.")
        return node


def _safe_load_no_anchors(raw_yaml: str) -> Any:
    loader = _NoAliasSafeLoader(raw_yaml)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


class PolicyEngine:
    """Safe, strictly validated declarative YAML policy engine (<1 ms evaluation)."""

    def __init__(self, profile: str = "balanced") -> None:
        self.profile = profile if profile in PROFILE_FILES else "balanced"
        self.policy_yaml: str = ""
        self.default_action: VerdictType = "ALLOW"
        self.rules: List[Dict[str, Any]] = []
        self.load_profile(self.profile)

    def load_profile(self, profile: str) -> List[Dict[str, Any]]:
        if profile not in PROFILE_FILES:
            raise ValueError(f"Unknown policy profile '{profile}'. Valid: {sorted(PROFILE_FILES)}")
        path = _POLICIES_DIR / PROFILE_FILES[profile]
        raw = path.read_text(encoding="utf-8")
        rules = self.load_yaml(raw)
        self.profile = profile
        return rules

    def load_yaml(self, raw_yaml: str) -> List[Dict[str, Any]]:
        if not isinstance(raw_yaml, str) or not raw_yaml.strip():
            raise ValueError("Policy YAML cannot be empty.")
        if len(raw_yaml.encode("utf-8")) > _MAX_YAML_BYTES:
            raise ValueError(f"Policy YAML exceeds maximum size ({_MAX_YAML_BYTES} bytes).")
        try:
            doc = _safe_load_no_anchors(raw_yaml)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML syntax or forbidden construct: {exc}") from exc

        if not isinstance(doc, dict):
            raise ValueError("Policy document must be a YAML mapping.")
        default_action = str(doc.get("default_action", "ALLOW"))
        if default_action not in _VALID_ACTIONS:
            raise ValueError(f"Invalid default_action '{default_action}'. Must be one of {sorted(_VALID_ACTIONS)}.")

        raw_rules = doc.get("rules")
        if not isinstance(raw_rules, list) or len(raw_rules) == 0:
            raise ValueError("Policy must contain a non-empty 'rules' list.")
        if len(raw_rules) > _MAX_RULES:
            raise ValueError(f"Policy exceeds maximum rule count ({_MAX_RULES}).")

        validated: List[Dict[str, Any]] = []
        seen_ids = set()
        for idx, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise ValueError(f"Rule #{idx + 1} must be a mapping.")
            rule_id = str(item.get("id", "")).strip()
            if not rule_id or rule_id in seen_ids:
                raise ValueError(f"Rule #{idx + 1} has missing or duplicate id '{rule_id}'.")
            seen_ids.add(rule_id)

            action = str(item.get("action", "")).strip()
            if action not in _VALID_ACTIONS:
                raise ValueError(f"Rule '{rule_id}' has invalid action '{action}'.")

            when = item.get("when")
            if not isinstance(when, dict) or not when:
                raise ValueError(f"Rule '{rule_id}' must define a non-empty 'when' mapping.")
            for key, val in when.items():
                if key not in _ALLOWED_PREDICATES:
                    raise ValueError(f"Rule '{rule_id}' uses unsupported predicate '{key}'.")
                if key == "sink_in":
                    if not isinstance(val, list) or not val or not all(isinstance(x, str) for x in val):
                        raise ValueError(f"Rule '{rule_id}' predicate 'sink_in' must be a non-empty list of strings.")
                elif key == "tool_is":
                    if not isinstance(val, str) or not val:
                        raise ValueError(f"Rule '{rule_id}' predicate 'tool_is' must be a non-empty string.")
                elif not isinstance(val, bool):
                    raise ValueError(f"Rule '{rule_id}' predicate '{key}' must be boolean (true/false).")

            owasp_raw = item.get("owasp", [])
            if not isinstance(owasp_raw, list) or not all(isinstance(x, str) for x in owasp_raw):
                raise ValueError(f"Rule '{rule_id}' field 'owasp' must be a list of strings.")

            validated.append(
                {
                    "id": rule_id,
                    "description": str(item.get("description", "")).strip(),
                    "owasp": list(owasp_raw),
                    "when": dict(when),
                    "action": action,
                }
            )

        self.policy_yaml = raw_yaml
        self.default_action = default_action  # type: ignore[assignment]
        self.rules = validated
        self.profile = str(doc.get("profile", "custom"))
        return validated

    def evaluate(self, facts: Dict[str, Any]) -> Tuple[VerdictType, str, List[str]]:
        for rule in self.rules:
            if self._matches(rule["when"], facts):
                return rule["action"], rule["id"], list(rule["owasp"])
        return self.default_action, "allow_within_contract", []

    @staticmethod
    def _matches(when: Dict[str, Any], facts: Dict[str, Any]) -> bool:
        for key, expected in when.items():
            if key == "sink_in":
                if facts.get("sink_type") not in expected:
                    return False
            elif key == "tool_is":
                if facts.get("tool_name") != expected:
                    return False
            else:
                if bool(facts.get(key, False)) is not bool(expected):
                    return False
        return True
