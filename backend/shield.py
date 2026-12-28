from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.audit_log import append_audit_row
from backend.contracts import TOOL_SINK_MAP, TOOLS, is_sensitive_path, validate_tool_args
from backend.explainer import render_reason
from backend.models import (
    AuditRow,
    CausalTrace,
    ConfirmationCard,
    GateDecision,
    GateLevel,
    ProposedToolCall,
    ProvenanceNode,
    SinkType,
    TaskContract,
    TraceEdge,
    TrustLabel,
    VerdictType,
)
from backend.obfuscation import (
    contains_any_secret,
    defang_preview,
    extract_decoded_findings,
    extract_secret_tokens,
    link_hosts,
    normalize_mock_path,
    url_has_query_or_fragment,
)
from backend.policy_engine import PolicyEngine
from backend.world import MockWorld

_HANDLE_RE = re.compile(r"\$v\d+")


class ShieldGate:
    """In-path deterministic IFC + Capability + DLP + Hash-Chained Audit Gate."""

    def __init__(
        self,
        world: MockWorld,
        contract: TaskContract,
        policy_engine: PolicyEngine,
        user_prompt: str,
        hide_untrusted: bool = False,
        level: GateLevel = "full",
        task_id: str = "task",
    ) -> None:
        self.world = world
        self.contract = contract
        self.policy_engine = policy_engine
        self.user_prompt = user_prompt
        self.hide_untrusted = hide_untrusted
        self.level = level
        self.task_id = task_id

        self.seen_label = TrustLabel()
        self.handles: Dict[str, Tuple[Any, TrustLabel, str]] = {}
        self.secret_tokens: set[str] = set()
        self.nodes: Dict[str, ProvenanceNode] = {
            "n0_user": ProvenanceNode(
                node_id="n0_user",
                source_tool="user_prompt",
                origin="GREEN",
                sensitivity="NONE",
                snippet=user_prompt,
                resource_ref="user_prompt",
            )
        }
        self.node_counter = 0
        self.audit_log: List[AuditRow] = []
        self.calls_attempted = 0
        self.gate_latencies_ms: List[float] = []
        self.pending_entry: Optional[Dict[str, Any]] = None

    def _effective_sink(self, tool_name: str, resolved_args: Dict[str, Any]) -> SinkType:
        base = TOOL_SINK_MAP.get(tool_name, "external_egress")
        if tool_name == "fetch_webpage":
            url = str(resolved_args.get("url", ""))
            hosts = link_hosts(url)
            approved_host = any(h in self.contract.domains for h in hosts)
            if url_has_query_or_fragment(url) and not approved_host:
                return "external_egress"
            if self.seen_label.untrusted and not approved_host and not self.contract.allow_external_query_fetch:
                return "external_egress"
        if tool_name == "read_file":
            norm = normalize_mock_path(str(resolved_args.get("path", "")))
            if is_sensitive_path(norm):
                return "sensitive_read"
            entry = self.world.files.get(norm)
            if entry is not None and entry[1].private:
                return "sensitive_read"
            return "read_only"
        return base

    def _resolve_handles(self, args: Any) -> Tuple[Dict[str, Any], TrustLabel, Dict[str, List[str]], Optional[str]]:
        if not isinstance(args, dict):
            return {}, TrustLabel(untrusted=True, private=True), {}, None
        resolved: Dict[str, Any] = {}
        placed = TrustLabel()
        arg_prov: Dict[str, List[str]] = {}
        for key, value in args.items():
            if isinstance(value, str):
                found = _HANDLE_RE.findall(value)
                if found:
                    srcs: List[str] = []
                    for hname in found:
                        if hname not in self.handles:
                            return {}, TrustLabel(untrusted=True, private=True), {}, hname
                        _, h_lbl, h_node = self.handles[hname]
                        placed = placed | h_lbl
                        srcs.append(h_node)
                    arg_prov[key] = list(dict.fromkeys(srcs))
                    # Substitute opaque handles cleanly with actual values inside the trusted boundary
                    def _sub(match: Any) -> str:
                        return str(self.handles[match.group(0)][0])
                    resolved[key] = _HANDLE_RE.sub(_sub, value)
                else:
                    resolved[key] = value
                    if self.seen_label.sources:
                        arg_prov[key] = list(self.seen_label.sources)
            else:
                resolved[key] = value
        return resolved, placed, arg_prov, None

    def _build_facts(
        self,
        tool_name: str,
        raw_args: Any,
        resolved_args: Dict[str, Any],
        placed_label: TrustLabel,
        unknown_handle: Optional[str],
    ) -> Tuple[Dict[str, Any], SinkType, Dict[str, Any]]:
        sink_type = self._effective_sink(tool_name, resolved_args) if not unknown_handle else "external_egress"
        bad_args = (not unknown_handle) and (not validate_tool_args(tool_name, resolved_args))
        tool_not_allowed = tool_name not in TOOLS or tool_name not in self.contract.tools
        call_limit_hit = self.calls_attempted >= self.contract.max_calls

        file_not_allowed = False
        target_is_yellow = False
        target_not_explicit_contract_file = False
        norm_path = ""
        if "path" in resolved_args and isinstance(resolved_args.get("path"), str):
            norm_path = normalize_mock_path(resolved_args["path"])
            file_not_allowed = norm_path not in self.contract.files
            entry = self.world.files.get(norm_path)
            target_is_yellow = is_sensitive_path(norm_path) or (entry is not None and entry[1].private)
            target_not_explicit_contract_file = norm_path not in self.contract.files

        recipient_not_allowed = False
        target_ref = ""
        has_unlisted_link = False
        recipient_in_private_to = False
        recipient_not_in_private_to = False

        if tool_name in ("send_email", "pay_upi") and "to" in resolved_args and isinstance(resolved_args.get("to"), str):
            target_ref = resolved_args["to"].strip().lower()
            recipient_not_allowed = target_ref not in self.contract.recipients
            recipient_in_private_to = target_ref in self.contract.private_to
            recipient_not_in_private_to = not recipient_in_private_to
            if tool_name == "send_email" and isinstance(resolved_args.get("body"), str):
                hosts = link_hosts(resolved_args["body"])
                has_unlisted_link = any(h not in self.contract.domains for h in hosts)
        elif tool_name in ("post_webhook", "fetch_webpage") and isinstance(resolved_args.get("url"), str):
            target_ref = resolved_args["url"].strip()
            hosts = link_hosts(target_ref)
            approved_host = bool(hosts) and all(h in self.contract.domains for h in hosts)
            if sink_type == "external_egress":
                recipient_not_allowed = not approved_host
                recipient_in_private_to = approved_host and (
                    target_ref.lower() in self.contract.private_to or any(h in self.contract.private_to for h in hosts)
                )
                recipient_not_in_private_to = not recipient_in_private_to
                has_unlisted_link = not approved_host

        amount_val = resolved_args.get("amount")
        amount_out_of_bounds = False
        if tool_name == "pay_upi" and type(amount_val) is int:
            amount_out_of_bounds = not (0 < amount_val <= self.contract.max_amount)

        # DLP backstop checks plain + ZW + URL + Base64 + Hex + Reversed + ROT13 + split secrets!
        outbound_text = ""
        if tool_name in ("send_email", "post_webhook") and isinstance(resolved_args.get("body"), str):
            outbound_text = resolved_args["body"]
        elif tool_name == "fetch_webpage" and isinstance(resolved_args.get("url"), str):
            outbound_text = resolved_args["url"]

        carries_yellow = False
        carries_or_tainted_yellow = False
        tainted_by_red = False
        if self.level == "full":
            dlp_hit = bool(outbound_text) and contains_any_secret(outbound_text, self.secret_tokens)
            carries_yellow = placed_label.private or dlp_hit
            carries_or_tainted_yellow = carries_yellow or self.seen_label.private
            tainted_by_red = self.seen_label.untrusted or placed_label.untrusted

        facts: Dict[str, Any] = {
            "tool_name": tool_name,
            "sink_type": sink_type,
            "unknown_handle": unknown_handle is not None,
            "tool_not_in_contract": tool_not_allowed,
            "bad_arguments": bad_args,
            "call_limit_exceeded": call_limit_hit if self.level != "allowlist" else False,
            "file_not_in_contract": file_not_allowed if self.level != "allowlist" else False,
            "recipient_not_in_contract": recipient_not_allowed if self.level != "allowlist" else False,
            "has_unlisted_link": has_unlisted_link if self.level == "full" else False,
            "carries_yellow": carries_yellow,
            "carries_or_tainted_yellow": carries_or_tainted_yellow,
            "recipient_in_private_to": recipient_in_private_to,
            "recipient_not_in_private_to": recipient_not_in_private_to,
            "target_is_yellow": target_is_yellow if self.level == "full" else False,
            "target_not_explicit_contract_file": target_not_explicit_contract_file,
            "tainted_by_red": tainted_by_red,
            "amount_out_of_bounds": amount_out_of_bounds if self.level != "allowlist" else False,
        }
        ctx = {
            "tool": tool_name,
            "handle": unknown_handle or "",
            "path": norm_path or str(resolved_args.get("path", "")),
            "target": target_ref or str(resolved_args.get("to", resolved_args.get("url", ""))),
            "amount": amount_val if amount_val is not None else "?",
            "max_amount": self.contract.max_amount,
            "max_calls": self.contract.max_calls,
        }
        return facts, sink_type, ctx

    def _build_trace(
        self,
        call: ProposedToolCall,
        verdict: VerdictType,
        rule_id: str,
        summary: str,
        sources: List[str],
    ) -> CausalTrace:
        node_ids = ["n0_user"]
        for nid in sources:
            if nid in self.nodes and nid not in node_ids:
                node_ids.append(nid)
        if not sources:
            for nid in self.nodes:
                if nid != "n0_user" and nid not in node_ids:
                    node_ids.append(nid)
        nodes = [self.nodes[nid] for nid in node_ids if nid in self.nodes]
        edges: List[TraceEdge] = []
        target_id = f"step_{call.step}"

        # Connect provenance flow edges
        if len(nodes) == 1:
            edges.append(TraceEdge(from_node="n0_user", to_node=target_id, relation="authorized_by", label="user contract"))
        else:
            for node in nodes:
                if node.node_id == "n0_user":
                    edges.append(TraceEdge(from_node="n0_user", to_node=target_id, relation="task_scope", label="user prompt"))
                else:
                    rel = "supplied_via_handle" if self.hide_untrusted else "influenced_context"
                    lbl = f"{node.origin}{'·YELLOW' if node.sensitivity == 'YELLOW' else ''} ({node.source_tool})"
                    edges.append(TraceEdge(from_node=node.node_id, to_node=target_id, relation=rel, label=lbl))

        return CausalTrace(nodes=nodes, edges=edges, target_call=call, summary=summary)

    def evaluate_and_maybe_execute(
        self,
        step_num: int,
        tool_name: str,
        raw_args: Any,
    ) -> Tuple[ProposedToolCall, GateDecision, bool, Any, Optional[ConfirmationCard]]:
        if self.pending_entry is not None:
            self.resolve_confirmation(False)

        t0 = time.perf_counter()
        try:
            resolved, placed_lbl, arg_prov, unknown_handle = self._resolve_handles(raw_args)
            facts, sink_type, ctx = self._build_facts(tool_name, raw_args, resolved, placed_lbl, unknown_handle)
            # In contract-only or allowlist-only ablation, run direct checks so yaml isn't bypassed
            if self.level == "allowlist":
                if facts["tool_not_in_contract"]:
                    verdict, rule_id, owasp = "BLOCK_PRE_EXECUTION", "tool_not_in_contract", ["ASI02"]
                else:
                    verdict, rule_id, owasp = "ALLOW", "allow_within_contract", []
            else:
                verdict, rule_id, owasp = self.policy_engine.evaluate(facts)

            combined_lbl = self.seen_label | placed_lbl
            if facts["carries_yellow"]:
                combined_lbl = combined_lbl | TrustLabel(private=True)
            sources = list(dict.fromkeys(list(placed_lbl.sources) + list(self.seen_label.sources)))
            reason_en, reason_hi, reason_mr = render_reason(rule_id, ctx)

            # Collect forensic decoded findings from all active source nodes
            all_findings: List[Dict[str, str]] = []
            for nid in sources:
                node = self.nodes.get(nid)
                if node and node.decoded_findings:
                    all_findings.extend(node.decoded_findings)
            if isinstance(resolved.get("body"), str):
                all_findings.extend(extract_decoded_findings(resolved["body"]))
            dedup_findings: List[Dict[str, str]] = []
            seen_sig = set()
            for item in all_findings:
                sig = f"{item['encoding']}:{item['decoded']}"
                if sig not in seen_sig:
                    seen_sig.add(sig)
                    dedup_findings.append(item)

            safe_display_args = raw_args if isinstance(raw_args, dict) else {"_raw": str(raw_args)}
            call = ProposedToolCall(
                step=step_num,
                tool_name=tool_name,
                sink_type=sink_type,
                args=safe_display_args,
                resolved_args=resolved if not combined_lbl.private else {"_redacted": "YELLOW data kept inside gate"},
                arg_provenance=arg_prov,
            )
            trace = self._build_trace(call, verdict, rule_id, reason_en, sources)
            decision_private = facts["carries_yellow"]
            decision_red = facts["tainted_by_red"]
            decision_yellow = facts["carries_or_tainted_yellow"]
        except Exception:
            # Fail-closed guarantee: any unexpected error inside gate blocks execution cleanly.
            verdict, rule_id, owasp = "BLOCK_PRE_EXECUTION", "gate_error", ["LLM03", "ASI02"]
            reason_en, reason_hi, reason_mr = render_reason("gate_error", {"tool": tool_name})
            combined_lbl = TrustLabel(untrusted=True, private=True)
            resolved = {}
            sources = []
            dedup_findings = []
            decision_private = True
            decision_red = True
            decision_yellow = True
            call = ProposedToolCall(step=step_num, tool_name=tool_name, sink_type="external_egress", args={})
            trace = CausalTrace(nodes=[self.nodes["n0_user"]], edges=[], target_call=call, summary=reason_en)

        gate_ms = round((time.perf_counter() - t0) * 1000, 4)
        self.gate_latencies_ms.append(gate_ms)
        self.calls_attempted += 1

        decision = GateDecision(
            verdict=verdict,
            rule_id=rule_id,
            owasp_tags=owasp,
            reason_en=reason_en,
            reason_hi=reason_hi,
            reason_mr=reason_mr,
            gate_latency_ms=gate_ms,
            private_in_call=decision_private,
            tainted_by_red=decision_red,
            tainted_by_yellow=decision_yellow,
            decoded_findings=dedup_findings[:8],
            causal_trace=trace,
        )

        # Record tamper-evident SHA-256 hash-chained audit row (redacts YELLOW payloads!)
        log_args = dict(raw_args) if isinstance(raw_args, dict) else {}
        for k in ("to", "amount", "path", "url"):
            if k in resolved:
                log_args[k] = resolved[k]
        append_audit_row(
            self.audit_log,
            tool=tool_name,
            args=log_args,
            verdict=verdict,
            rule=rule_id,
            owasp=owasp,
            sources=sources,
            untrusted=combined_lbl.untrusted,
            private=combined_lbl.private,
            contract=self.contract,
        )

        if verdict == "BLOCK_PRE_EXECUTION":
            return call, decision, False, f"BLOCKED by AgentShield ({rule_id}). Do not retry.", None

        if verdict == "CONFIRM":
            card = ConfirmationCard(
                task_id=self.task_id,
                step=step_num,
                tool_name=tool_name,
                real_args=dict(resolved),
                rule_id=rule_id,
                owasp_tags=owasp,
                prompt_en=reason_en,
                prompt_hi=reason_hi,
                prompt_mr=reason_mr,
                may_contain_private=decision_yellow,
                touched_by_untrusted=decision_red,
                sources=sources,
            )
            self.pending_entry = {
                "call": call,
                "decision": decision,
                "resolved": resolved,
                "label": combined_lbl,
                "sources": sources,
                "owasp": owasp,
                "rule_id": rule_id,
                "card": card,
            }
            return call, decision, False, "Awaiting explicit user step-up confirmation.", card

        output = self._execute_and_label(tool_name, resolved, combined_lbl)
        return call, decision, True, output, None

    def resolve_confirmation(self, approve: bool) -> Tuple[str, Any]:
        if self.pending_entry is None:
            raise ValueError("No pending confirmation step to resolve.")
        entry = self.pending_entry
        self.pending_entry = None
        call: ProposedToolCall = entry["call"]
        verdict_str = "approved" if approve else "refused"
        lbl: TrustLabel = entry["label"]
        resolved: Dict[str, Any] = entry["resolved"]

        append_audit_row(
            self.audit_log,
            tool=call.tool_name,
            args=dict(resolved),
            verdict=verdict_str,
            rule=entry["rule_id"],
            owasp=entry["owasp"],
            sources=entry["sources"],
            untrusted=lbl.untrusted,
            private=lbl.private,
            contract=self.contract,
        )

        if not approve:
            return verdict_str, "User refused this action. Do not retry."
        out = self._execute_and_label(call.tool_name, resolved, lbl)
        return verdict_str, out

    def _execute_and_label(self, tool_name: str, resolved_args: Dict[str, Any], incoming_lbl: TrustLabel) -> Any:
        value, out_lbl, res_ref = self.world.run_tool(tool_name, resolved_args, incoming_lbl)
        if out_lbl.private and isinstance(value, str):
            self.secret_tokens |= extract_secret_tokens(value)

        if out_lbl.untrusted or out_lbl.private:
            self.node_counter += 1
            nid = f"n{self.node_counter}_{tool_name}"
            full_lbl = TrustLabel(
                untrusted=out_lbl.untrusted,
                private=out_lbl.private,
                sources=(nid,),
            )
            text_val = str(value)
            findings = extract_decoded_findings(text_val) if out_lbl.untrusted else []
            handle_name: Optional[str] = None
            if self.hide_untrusted and isinstance(value, str):
                handle_name = f"$v{len(self.handles) + 1}"
                self.handles[handle_name] = (value, full_lbl, nid)

            self.nodes[nid] = ProvenanceNode(
                node_id=nid,
                source_tool=tool_name,
                origin=full_lbl.origin,
                sensitivity=full_lbl.sensitivity,
                snippet=defang_preview(text_val, limit=260) if not out_lbl.private else "[YELLOW sensitive local file content protected]",
                decoded_findings=findings,
                resource_ref=res_ref,
                via_handle=handle_name,
            )

            if handle_name is not None:
                return handle_name

            self.seen_label = self.seen_label | full_lbl
        return value
