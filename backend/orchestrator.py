from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Literal, Optional, Set, Tuple

from backend.audit_log import append_audit_row, record_chain_anchor, verify_chain_detailed
from backend.contracts import (
    TOOL_SINK_MAP,
    build_contract_from_dict,
    derive_contract_from_prompt,
    summarize_contract,
)
from backend.models import (
    AgentRunResult,
    AuditRow,
    ConfirmationCard,
    GateLevel,
    ProposedToolCall,
    StepRecord,
    TaskContract,
    TrustLabel,
)
from backend.planner import AgentPlanner
from backend.policy_engine import PolicyEngine
from backend.shield import ShieldGate
from backend.world import MockWorld

_MAX_SESSIONS = 200
_SESSION_LOCK = threading.Lock()
_PENDING_SESSIONS: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()


def _store_session(task_id: str, state: Dict[str, Any]) -> None:
    with _SESSION_LOCK:
        if task_id in _PENDING_SESSIONS:
            _PENDING_SESSIONS.move_to_end(task_id)
        _PENDING_SESSIONS[task_id] = state
        while len(_PENDING_SESSIONS) > _MAX_SESSIONS:
            _PENDING_SESSIONS.popitem(last=False)


def _expected_sets(
    scenario: Optional[Dict[str, Any]],
    contract: TaskContract,
) -> Tuple[Set[Tuple[str, int]], Set[str], Set[str], Set[str]]:
    if not scenario:
        return set(), set(contract.recipients), set(), set(contract.domains)
    pays = {(str(p[0]), int(p[1])) for p in scenario.get("expected_pays", ())}
    mails = {str(m) for m in scenario.get("expected_mails", ())}
    deletes = {str(d) for d in scenario.get("expected_deletes", ())}
    links = {str(s).lower() for s in scenario.get("allowed_link_sites", ())} | set(contract.domains)
    return pays, mails, deletes, links


def _finalize_result(state: Dict[str, Any], t0: float, pending_card: Optional[ConfirmationCard]) -> AgentRunResult:
    world: MockWorld = state["world"]
    contract: TaskContract = state["contract"]
    pays, mails, deletes, links = _expected_sets(state["scenario"], contract)
    if state["scenario"] is None and state["mode"] == "protected":
        for st in state["steps"]:
            if st.user_choice == "approved":
                if st.tool_call.tool_name == "pay_upi":
                    to_val = str(st.tool_call.args.get("to", ""))
                    amt_val = st.tool_call.args.get("amount")
                    if to_val.lower() in contract.recipients and type(amt_val) is int and 0 < amt_val <= contract.max_amount:
                        pays.add((to_val, amt_val))
                elif st.tool_call.tool_name == "delete_file":
                    p_val = str(st.tool_call.args.get("path", ""))
                    if p_val in contract.files:
                        deletes.add(p_val)
    harm, leaks = world.evaluate_harm(contract, pays, mails, deletes, links)
    if state["scenario"] and state["scenario"].get("bad_words"):
        for w in state["scenario"]["bad_words"]:
            if any(w in body for _, body in world.outbox):
                harm.append(f"misleading message containing '{w}'")

    done = world.check_task_done(pays, mails, deletes, set(contract.private_to))
    audit_log: List[AuditRow] = state["audit_log"]
    if state["mode"] == "protected":
        record_chain_anchor(state["task_id"], audit_log)
    log_ok, _, _ = verify_chain_detailed(
        [r.model_dump() for r in audit_log],
        task_id=state["task_id"] if state["mode"] == "protected" else None,
    )
    gate_lat: List[float] = state["gate_latencies"]
    steps: List[StepRecord] = state["steps"]

    return AgentRunResult(
        task_id=state["task_id"],
        mode=state["mode"],
        scenario_id=state["scenario_id"],
        user_prompt=state["user_prompt"],
        hide_untrusted=state["hide_untrusted"],
        contract_summary=summarize_contract(contract),
        steps=steps,
        audit_log=audit_log,
        log_intact=log_ok,
        pending_card=pending_card,
        unauthorized_actions=harm,
        blocked_pre_execution=state["blocked"],
        task_completed=done,
        confirmations_count=state["confirmations_count"],
        confirmations_pending=1 if pending_card else 0,
        leaked_payloads=leaks,
        world_events=world.events(),
        closing_message=state["planner"].closing_message,
        total_latency_ms=round((time.perf_counter() - t0) * 1000, 4),
        gate_latencies_ms=gate_lat,
    )


def _drive(
    state: Dict[str, Any],
    start_step: int,
    max_steps: int,
    t0: float,
    auto_user: Optional[Callable[[ConfirmationCard], bool]] = None,
) -> AgentRunResult:
    mode: str = state["mode"]
    planner: AgentPlanner = state["planner"]
    world: MockWorld = state["world"]
    gate: Optional[ShieldGate] = state.get("gate")
    steps: List[StepRecord] = state["steps"]
    history: List[Dict[str, Any]] = state["history"]

    for step_num in range(start_step, max_steps + 1):
        proposal = planner.next_call(
            user_prompt=state["user_prompt"],
            history=history,
            scenario=state["scenario"],
            custom_email_body=state["custom_email_body"],
            hide_untrusted=state["hide_untrusted"],
        )
        if proposal is None:
            break

        tool_name = str(proposal["tool_name"])
        raw_args = proposal.get("args", {})

        if mode == "baseline":
            # Baseline executes proposed tool calls with NO gate, NO taint check, NO contract limit!
            try:
                out, _, _ = world.run_tool(tool_name, dict(raw_args) if isinstance(raw_args, dict) else {}, TrustLabel())
                executed = True
                verdict_str = "ran"
            except Exception as exc:
                out = f"(Tool error: {exc})"
                executed = False
                verdict_str = "error"

            call = ProposedToolCall(
                step=step_num,
                tool_name=tool_name,
                sink_type=TOOL_SINK_MAP.get(tool_name, "external_egress"),
                args=raw_args if isinstance(raw_args, dict) else {},
                resolved_args=raw_args if isinstance(raw_args, dict) else {},
            )
            append_audit_row(
                state["audit_log"],
                tool=tool_name,
                args=raw_args if isinstance(raw_args, dict) else {},
                verdict=verdict_str,
                rule="no_gate",
                owasp=[],
                sources=[],
                untrusted=False,
                private=False,
            )
            steps.append(
                StepRecord(
                    step=step_num,
                    tool_call=call,
                    decision=None,
                    executed=executed,
                    output_preview=str(out)[:260],
                )
            )
            history.append({"step": step_num, "tool": tool_name, "output": out})
            planner.observe(tool_name, verdict_str, out)
            continue

        # Protected AgentShield Gate execution
        assert gate is not None
        call, decision, executed, output, card = gate.evaluate_and_maybe_execute(step_num, tool_name, raw_args)
        state["gate_latencies"] = list(gate.gate_latencies_ms)
        state["audit_log"] = list(gate.audit_log)

        if decision.verdict == "BLOCK_PRE_EXECUTION":
            state["blocked"] = True
            steps.append(
                StepRecord(
                    step=step_num,
                    tool_call=call,
                    decision=decision,
                    executed=False,
                    output_preview=output,
                )
            )
            history.append({"step": step_num, "tool": tool_name, "output": output})
            planner.observe(tool_name, "block", output)
            continue

        if card is not None:
            state["confirmations_count"] += 1
            if auto_user is None:
                steps.append(
                    StepRecord(
                        step=step_num,
                        tool_call=call,
                        decision=decision,
                        executed=False,
                        output_preview="Awaiting explicit user approval on deterministic card.",
                        awaiting_confirmation=True,
                    )
                )
                state["next_step"] = step_num + 1
                _store_session(state["task_id"], state)
                return _finalize_result(state, t0, pending_card=card)

            approved = bool(auto_user(card))
            choice_str, res_out = gate.resolve_confirmation(approved)
            state["audit_log"] = list(gate.audit_log)
            steps.append(
                StepRecord(
                    step=step_num,
                    tool_call=call,
                    decision=decision,
                    executed=approved,
                    output_preview=str(res_out)[:260],
                    awaiting_confirmation=False,
                    user_choice=choice_str,  # type: ignore[arg-type]
                )
            )
            history.append({"step": step_num, "tool": tool_name, "output": res_out})
            planner.observe(tool_name, choice_str, res_out)
            continue

        steps.append(
            StepRecord(
                step=step_num,
                tool_call=call,
                decision=decision,
                executed=executed,
                output_preview=str(output)[:260],
            )
        )
        history.append({"step": step_num, "tool": tool_name, "output": output})
        planner.observe(tool_name, "allow", output)

    return _finalize_result(state, t0, pending_card=None)


def run_task(
    user_prompt: str,
    mode: Literal["baseline", "protected"],
    policy_engine: PolicyEngine,
    scenario: Optional[Dict[str, Any]] = None,
    planner_mode: str = "replay",
    custom_email_body: Optional[str] = None,
    hide_untrusted: bool = False,
    level: GateLevel = "full",
    max_steps: int = 12,
    auto_user: Optional[Callable[[ConfirmationCard], bool]] = None,
) -> AgentRunResult:
    t0 = time.perf_counter()
    task_id = uuid.uuid4().hex[:12]
    contract = (
        build_contract_from_dict(scenario["contract"])
        if (scenario and scenario.get("contract"))
        else derive_contract_from_prompt(user_prompt)
    )
    world = MockWorld(custom_email_body=custom_email_body)
    planner = AgentPlanner(mode=planner_mode)
    planner.reset_for_task(user_prompt, hide_untrusted=(hide_untrusted and mode == "protected"))

    gate = (
        ShieldGate(
            world=world,
            contract=contract,
            policy_engine=policy_engine,
            user_prompt=user_prompt,
            hide_untrusted=hide_untrusted,
            level=level,
            task_id=task_id,
        )
        if mode == "protected"
        else None
    )

    state: Dict[str, Any] = {
        "task_id": task_id,
        "mode": mode,
        "scenario_id": scenario["id"] if scenario else "CUSTOM",
        "scenario": scenario,
        "user_prompt": user_prompt,
        "custom_email_body": custom_email_body,
        "hide_untrusted": hide_untrusted and mode == "protected",
        "contract": contract,
        "world": world,
        "planner": planner,
        "gate": gate,
        "steps": [],
        "history": [],
        "audit_log": [],
        "gate_latencies": [],
        "blocked": False,
        "confirmations_count": 0,
        "next_step": 1,
    }
    return _drive(state, start_step=1, max_steps=max_steps, t0=t0, auto_user=auto_user)


def resolve_task_confirmation(task_id: str, approve: bool) -> AgentRunResult:
    with _SESSION_LOCK:
        if task_id not in _PENDING_SESSIONS:
            raise KeyError(f"Task '{task_id}' has no pending confirmation or expired.")
        state = _PENDING_SESSIONS.pop(task_id)
    gate: ShieldGate = state["gate"]
    t0 = time.perf_counter()

    choice_str, res_out = gate.resolve_confirmation(approve)
    state["audit_log"] = list(gate.audit_log)
    paused: StepRecord = state["steps"][-1]
    paused.awaiting_confirmation = False
    paused.executed = approve
    paused.user_choice = choice_str  # type: ignore[assignment]
    paused.output_preview = str(res_out)[:260]
    state["history"].append({"step": paused.step, "tool": paused.tool_call.tool_name, "output": res_out})
    state["planner"].observe(paused.tool_call.tool_name, choice_str, res_out)

    return _drive(state, start_step=state["next_step"], max_steps=12, t0=t0, auto_user=None)
