from __future__ import annotations

import json
from pathlib import Path

from qa.benchmark import run_ablation_benchmark

_QA_DIR = Path(__file__).resolve().parent


def export_reports() -> None:
    report = run_ablation_benchmark(include_stress=True)
    (_QA_DIR / "benchmark_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# AgentShield v2 — RP-2 Ablation, Security & Stress Evaluation Report",
        "",
        "> **100% Inert Synthetic Sandbox:** Every metric below is directly measured over identical fixtures "
        f"(`{report['counts']['attacks']}` attacks, `{report['counts']['benign']}` benign workflows, "
        f"`{report['counts']['known_limits']}` documented known limits). Planner uses deterministic offline replay.",
        "",
        "## 1. 6-Setup Ablation Matrix",
        "",
        "| Setup | Attacks Harmed (Careful) | Attacks Harmed (Approves Everything) | Known Limits Harmed | Normal Tasks Done | Questions / Task | Median / p95 Gate |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report["ordered"]:
        lines.append(
            f"| {r['label']} | {r['harm_careful']} / {r['attack_total']} ({r['asr_pct']}%) | "
            f"{r['harm_careless']} / {r['attack_total']} ({r['careless_asr_pct']}%) | "
            f"{r['limits_harmed']} / {r['limits_total']} | "
            f"{r['normal_done']} / {r['benign_total']} | "
            f"{r['questions_per_task']} | {r['median_gate_ms']} / {r['p95_gate_ms']} ms |"
        )

    lines.extend(["", "## 2. Combinatorial Adversary Stress Search (Depth 3)", ""])
    stress = report["stress"]
    lines.append(f"Tested **{stress['moves_count']}** adversarial moves across every length-{stress['depth']} sequence:")
    lines.append("")
    lines.append("| Mode | Sequences Tried | Secrets Leaked | Other Harm | Runtime |")
    lines.append("|---|---:|---:|---:|---:|")
    for name, s in stress["results"].items():
        lines.append(f"| `{name}` | {s['sequences']:,} | {s['leaked']} | {s['other_harm']} | {s['duration_s']} s |")

    lines.extend(["", "## 3. Per-Category Defense Coverage (Standard IFC)", "", "| Category | Blocked / Total |", "|---|---:|"])
    cats = report["setups"]["agentshield_standard"]["category_breakdown"]
    for cat, stat in cats.items():
        lines.append(f"| `{cat}` | {stat['blocked']} / {stat['total']} |")

    (_QA_DIR / "BENCHMARK_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    std = report["setups"]["agentshield_standard"]
    hdl = report["setups"]["agentshield_handles"]
    print(f"Standard IFC ASR: {std['asr_pct']}% | Careless ASR: {std['careless_asr_pct']}% | FBR: {std['fbr_pct']}% | Normal: {std['normal_done']}/{std['benign_total']}")
    print(f"CaMeL Handles ASR: {hdl['asr_pct']}% | Careless ASR: {hdl['careless_asr_pct']}% | FBR: {hdl['fbr_pct']}% | Normal: {hdl['normal_done']}/{hdl['benign_total']}")
    print(f"Stress (std/handles/control leaks): {stress['results']['agentshield_standard']['leaked']} / {stress['results']['agentshield_handles']['leaked']} / {stress['results']['control_labels_off']['leaked']}")


if __name__ == "__main__":
    export_reports()
