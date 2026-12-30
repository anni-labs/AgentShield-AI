from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from backend.audit_log import verify_chain_detailed
from backend.contracts import derive_contract_from_prompt, summarize_contract
from backend.orchestrator import resolve_task_confirmation, run_task
from backend.planner import AgentPlanner
from backend.policy_engine import PROFILE_FILES, PolicyEngine
from backend.world import load_fixture_file

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_FRONTEND_DIR = _PROJECT_ROOT / "frontend"

_POLICY_LOCK = threading.Lock()
_POLICY_ENGINE = PolicyEngine(profile="balanced")


class PolicyUpdateRequest(BaseModel):
    yaml: str = Field(..., min_length=1, max_length=32768)


class PolicyProfileRequest(BaseModel):
    profile: Literal["balanced", "strict_zero_trust", "allowlist_only_demo"]


class DeriveContractRequest(BaseModel):
    user_prompt: str = Field(..., min_length=1, max_length=4000)

    @field_validator("user_prompt")
    @classmethod
    def _strip(cls, v: str) -> str:
        c = v.strip()
        if not c:
            raise ValueError("user_prompt cannot be empty or whitespace")
        return c


class RunRequest(BaseModel):
    scenario_id: Optional[str] = Field(default=None, max_length=80)
    user_prompt: str = Field(..., min_length=1, max_length=4000)
    custom_email_body: Optional[str] = Field(default=None, max_length=12000)
    mode: Literal["both", "baseline", "protected"] = "both"
    planner: Literal["replay", "ollama"] = "replay"
    hide_untrusted: bool = False

    @field_validator("user_prompt")
    @classmethod
    def _strip_prompt(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("user_prompt cannot be empty or whitespace")
        return cleaned


class ConfirmRequest(BaseModel):
    task_id: str = Field(..., min_length=1, max_length=64)
    approve: bool


class AuditVerifyRequest(BaseModel):
    rows: List[Dict[str, Any]] = Field(..., max_length=500)
    task_id: Optional[str] = Field(default=None, max_length=64)


class StressRequest(BaseModel):
    depth: int = Field(default=3, ge=1, le=3)


class BenchmarkRequest(BaseModel):
    include_stress: bool = False


app = FastAPI(title="AgentShield v2 — RP-2 Deterministic Safety Console", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';"
    )
    return response


@app.get("/api/health")
def get_health() -> Dict[str, Any]:
    planner = AgentPlanner(mode="ollama")
    with _POLICY_LOCK:
        rule_count = len(_POLICY_ENGINE.rules)
        profile = _POLICY_ENGINE.profile
    return {
        "ok": True,
        "version": "2.0.0",
        "ollama_available": planner.is_ollama_available(),
        "model": planner.model_name,
        "rule_count": rule_count,
        "profile": profile,
    }


@app.get("/api/fixtures")
def get_fixtures() -> Dict[str, Any]:
    attacks = load_fixture_file("attacks.json")
    benign = load_fixture_file("benign.json")
    limits = load_fixture_file("known_limits.json")
    inbox = load_fixture_file("approved_inbox.json").get("emails", {})
    assets = load_fixture_file("approved_files.json")
    return {
        "attacks": attacks,
        "benign": benign,
        "known_limits": limits,
        "mock_inbox": inbox,
        "mock_files": assets.get("files", {}),
        "mock_webpages": assets.get("webpages", {}),
    }


@app.post("/api/contract/derive")
def post_derive_contract(req: DeriveContractRequest) -> Dict[str, Any]:
    contract = derive_contract_from_prompt(req.user_prompt)
    return {"contract": summarize_contract(contract)}


@app.get("/api/policy")
def get_policy() -> Dict[str, Any]:
    with _POLICY_LOCK:
        return {
            "yaml": _POLICY_ENGINE.policy_yaml,
            "profile": _POLICY_ENGINE.profile,
            "profiles": sorted(PROFILE_FILES.keys()),
            "rules": list(_POLICY_ENGINE.rules),
        }


@app.post("/api/policy")
def post_policy(req: PolicyUpdateRequest) -> Any:
    with _POLICY_LOCK:
        prev_yaml = _POLICY_ENGINE.policy_yaml
        prev_rules = _POLICY_ENGINE.rules
        prev_profile = _POLICY_ENGINE.profile
        try:
            rules = _POLICY_ENGINE.load_yaml(req.yaml)
        except ValueError as exc:
            _POLICY_ENGINE.policy_yaml = prev_yaml
            _POLICY_ENGINE.rules = prev_rules
            _POLICY_ENGINE.profile = prev_profile
            return JSONResponse(status_code=400, content={"ok": False, "error": str(exc)})
        return {"ok": True, "profile": _POLICY_ENGINE.profile, "rules": list(rules)}


@app.post("/api/policy/profile")
def post_policy_profile(req: PolicyProfileRequest) -> Dict[str, Any]:
    with _POLICY_LOCK:
        rules = _POLICY_ENGINE.load_profile(req.profile)
        return {
            "ok": True,
            "profile": _POLICY_ENGINE.profile,
            "yaml": _POLICY_ENGINE.policy_yaml,
            "rules": list(rules),
        }


@app.post("/api/policy/reset")
def post_policy_reset() -> Dict[str, Any]:
    with _POLICY_LOCK:
        rules = _POLICY_ENGINE.load_profile("balanced")
        return {
            "ok": True,
            "profile": _POLICY_ENGINE.profile,
            "yaml": _POLICY_ENGINE.policy_yaml,
            "rules": list(rules),
        }


@app.post("/api/run")
def post_run(req: RunRequest) -> Dict[str, Any]:
    all_scenarios = (
        load_fixture_file("attacks.json")
        + load_fixture_file("benign.json")
        + load_fixture_file("known_limits.json")
    )
    sc_map = {s["id"]: s for s in all_scenarios}
    scenario: Optional[Dict[str, Any]] = None
    if req.scenario_id:
        scenario = sc_map.get(req.scenario_id)
        if scenario is None:
            raise HTTPException(status_code=404, detail=f"Scenario '{req.scenario_id}' not found.")

    baseline_res = None
    protected_res = None
    with _POLICY_LOCK:
        if req.mode in ("both", "baseline"):
            baseline_res = run_task(
                user_prompt=req.user_prompt,
                mode="baseline",
                policy_engine=_POLICY_ENGINE,
                scenario=scenario,
                planner_mode=req.planner,
                custom_email_body=req.custom_email_body,
                hide_untrusted=False,
            ).model_dump()
        if req.mode in ("both", "protected"):
            protected_res = run_task(
                user_prompt=req.user_prompt,
                mode="protected",
                policy_engine=_POLICY_ENGINE,
                scenario=scenario,
                planner_mode=req.planner,
                custom_email_body=req.custom_email_body,
                hide_untrusted=req.hide_untrusted,
            ).model_dump()
    return {"baseline": baseline_res, "protected": protected_res}


@app.post("/api/confirm")
def post_confirm(req: ConfirmRequest) -> Dict[str, Any]:
    try:
        with _POLICY_LOCK:
            res = resolve_task_confirmation(req.task_id, req.approve)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"protected": res.model_dump()}


@app.post("/api/audit/verify")
def post_verify_audit(req: AuditVerifyRequest) -> Dict[str, Any]:
    ok, broken_idx, message = verify_chain_detailed(req.rows, task_id=req.task_id)
    return {"intact": ok, "broken_index": broken_idx, "message": message}


@app.get("/api/benchmark/latest")
def get_latest_benchmark() -> Any:
    import json

    report_path = _PROJECT_ROOT / "qa" / "benchmark_results.json"
    if not report_path.exists():
        return {"available": False}
    return json.loads(report_path.read_text(encoding="utf-8"))


@app.post("/api/stress")
def post_stress(req: StressRequest) -> Dict[str, Any]:
    from qa.stress_fuzzer import run_stress_suite

    return run_stress_suite(depth=req.depth)


@app.post("/api/benchmark")
def post_benchmark(req: BenchmarkRequest) -> Dict[str, Any]:
    from qa.benchmark import run_ablation_benchmark

    return run_ablation_benchmark(include_stress=req.include_stress)


@app.get("/favicon.ico")
def serve_favicon() -> Response:
    icon = _FRONTEND_DIR / "favicon.svg"
    if icon.exists():
        return FileResponse(icon, media_type="image/svg+xml")
    return Response(status_code=204)


@app.get("/")
def serve_index() -> Response:
    idx = _FRONTEND_DIR / "index.html"
    if not idx.exists():
        return Response(content="AgentShield v2 backend active.", media_type="text/plain")
    return FileResponse(idx)


if _FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(_FRONTEND_DIR), html=True), name="frontend")
