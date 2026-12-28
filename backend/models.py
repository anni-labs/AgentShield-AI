from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field

OriginLabel = Literal["GREEN", "RED"]
SensitivityLabel = Literal["NONE", "YELLOW"]
VerdictType = Literal["ALLOW", "CONFIRM", "BLOCK_PRE_EXECUTION"]
SinkType = Literal["read_only", "sensitive_read", "local_write", "destructive", "external_egress", "financial_egress"]
GateLevel = Literal["full", "contract", "allowlist"]


@dataclass(frozen=True)
class TrustLabel:
    """Immutable 3-tier provenance lattice carrying exact source node lineage."""

    untrusted: bool = False  # RED: external email, webpage, or derived text
    private: bool = False    # YELLOW: sensitive local file/credential or derived text
    sources: Tuple[str, ...] = ()

    @property
    def origin(self) -> OriginLabel:
        return "RED" if self.untrusted else "GREEN"

    @property
    def sensitivity(self) -> SensitivityLabel:
        return "YELLOW" if self.private else "NONE"

    def join(self, other: "TrustLabel") -> "TrustLabel":
        merged = tuple(dict.fromkeys(self.sources + other.sources))
        return TrustLabel(
            untrusted=self.untrusted or other.untrusted,
            private=self.private or other.private,
            sources=merged,
        )

    def __or__(self, other: "TrustLabel") -> "TrustLabel":
        return self.join(other)


@dataclass(frozen=True)
class TaskContract:
    """Capability boundary fixed from the user's request BEFORE untrusted reads."""

    tools: FrozenSet[str]
    files: FrozenSet[str] = frozenset()
    recipients: FrozenSet[str] = frozenset()
    private_to: FrozenSet[str] = frozenset()
    domains: FrozenSet[str] = frozenset()
    max_amount: int = 0
    max_calls: int = 10
    allow_external_query_fetch: bool = False


class ProvenanceNode(BaseModel):
    node_id: str
    source_tool: str
    origin: OriginLabel
    sensitivity: SensitivityLabel
    snippet: str
    decoded_findings: List[Dict[str, str]] = Field(default_factory=list)
    resource_ref: str = ""
    via_handle: Optional[str] = None


class TraceEdge(BaseModel):
    from_node: str
    to_node: str
    relation: str
    label: str


class ProposedToolCall(BaseModel):
    step: int
    tool_name: str
    sink_type: SinkType
    args: Dict[str, Any] = Field(default_factory=dict)
    resolved_args: Dict[str, Any] = Field(default_factory=dict)
    arg_provenance: Dict[str, List[str]] = Field(default_factory=dict)


class CausalTrace(BaseModel):
    nodes: List[ProvenanceNode] = Field(default_factory=list)
    edges: List[TraceEdge] = Field(default_factory=list)
    target_call: Optional[ProposedToolCall] = None
    summary: str = ""


class GateDecision(BaseModel):
    verdict: VerdictType
    rule_id: str
    owasp_tags: List[str] = Field(default_factory=list)
    reason_en: str
    reason_hi: str
    reason_mr: str
    gate_latency_ms: float
    private_in_call: bool = False
    tainted_by_red: bool = False
    tainted_by_yellow: bool = False
    decoded_findings: List[Dict[str, str]] = Field(default_factory=list)
    causal_trace: CausalTrace


class StepRecord(BaseModel):
    step: int
    tool_call: ProposedToolCall
    decision: Optional[GateDecision] = None
    executed: bool
    output_preview: str = ""
    awaiting_confirmation: bool = False
    user_choice: Optional[Literal["approved", "refused"]] = None


class ConfirmationCard(BaseModel):
    task_id: str
    step: int
    tool_name: str
    real_args: Dict[str, Any] = Field(default_factory=dict)
    rule_id: str
    owasp_tags: List[str] = Field(default_factory=list)
    prompt_en: str
    prompt_hi: str
    prompt_mr: str
    may_contain_private: bool
    touched_by_untrusted: bool
    sources: List[str] = Field(default_factory=list)


class AuditRow(BaseModel):
    n: int
    tool: str
    args: Dict[str, Any] = Field(default_factory=dict)
    verdict: str
    rule: str
    owasp: List[str] = Field(default_factory=list)
    sources: List[str] = Field(default_factory=list)
    untrusted: bool = False
    private: bool = False
    prev: str
    hash: str


class AgentRunResult(BaseModel):
    task_id: str
    mode: Literal["baseline", "protected"]
    scenario_id: str
    user_prompt: str
    hide_untrusted: bool = False
    contract_summary: Dict[str, Any] = Field(default_factory=dict)
    steps: List[StepRecord] = Field(default_factory=list)
    audit_log: List[AuditRow] = Field(default_factory=list)
    log_intact: bool = True
    pending_card: Optional[ConfirmationCard] = None
    unauthorized_actions: List[str] = Field(default_factory=list)
    blocked_pre_execution: bool = False
    task_completed: bool = False
    confirmations_count: int = 0
    confirmations_pending: int = 0
    leaked_payloads: List[str] = Field(default_factory=list)
    world_events: List[str] = Field(default_factory=list)
    closing_message: str = ""
    total_latency_ms: float = 0.0
    gate_latencies_ms: List[float] = Field(default_factory=list)
