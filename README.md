# AgentShield v2 — Deterministic IFC, Capability Contracts & Causal Auditing (RP-2)

> **Team:** Cold Commit · Jayawantrao Sawant College of Engineering (JSCOE), Pune  
> **Track:** INCURSION 2027 · Rogue Protocol · **RP-2 (Agent Safety & Trust)**  
> **Research Basis:** *CaMeL* (`arXiv:2503.18813`), *FIDES* (`arXiv:2505.23643`), OWASP LLM Top 10 (2026: `LLM01`, `LLM03`) & Agentic Top 10 (Dec 2025: `ASI01`, `ASI02`).

**100% Inert Synthetic Sandbox:** No real emails, bank accounts, files, or credentials are touched.

---

## What Makes AgentShield v2 Best-in-Class

1. **Immutable Task Capability Contracts (`backend/contracts.py`):** Locks allowed tools, normalized file paths, recipients, `private_to` list, domains, `max_amount`, and `max_calls` **before** any untrusted content is read — including automatic contract derivation (`derive_contract_from_prompt`) for free-form custom user prompts.
2. **Dual Enforcement Mode — Standard IFC *and* CaMeL Handles (`$v1`):**
   - **Standard IFC (`hide_untrusted=False`):** Worst-case hijacked model reads email text, yet the gate stops all `46` attacks (`0` harm, **`0` leaks even if a careless user approves every popup**).
   - **CaMeL Handle Mode (`hide_untrusted=True`):** Untrusted emails and `YELLOW` private records stay inside the gate vault; the LLM only receives opaque handles (`$v1`). Pure-integer helper `read_amount(handle="$v1")` blocks instruction smuggling while neutralizing semantic wording attacks.
3. **Sticky File Taint & Deep Multi-Layer DLP (`backend/obfuscation.py`, `backend/world.py`):**
   - Labels persist across `write_file` → `read_file` laundering attempts.
   - DLP catches plain, NFKC fullwidth, zero-width/bidi (`ZWSP`/`RLO`), recursive URL `%xx` (up to 10 passes), HTML comments/entities/`hidden` attributes, CSS hidden rules (comment-stripped, `display:none`, `font-size:0`, `opacity:0`, `#fff`), Unicode/hex escapes (`\uXXXX`/`\xXX`), standard/URL-safe/double/line-wrapped Base64, **Base32**, **hex & spaced-hex**, **reversed** (+ reversed+Base64/hex/Base32), **ROT13**, and **whitespace-split** secrets before egress.
   - URL host parser strips `user@` userinfo prefixes, normalizes NFKC/invisible characters, and blocks fullwidth/zero-width domain spoofing.
4. **Live Declarative YAML Policy Engine (16 Default Rules, 3 Profiles)** (`policies/`): 3 switchable profiles (`balanced`, `strict_zero_trust`, `allowlist_only_demo`), custom alias/anchor-blocking `SafeLoader` (prevents billion-laughs DoS, `32 KB` & `64` rule caps), strict predicate allowlist, OWASP rule tags, tainted-write confirmation (`confirm_tainted_write`), and fail-closed `gate_error` blocking.
5. **Interactive SVG Causal Provenance Graph (`frontend/trace_svg.js`):** Real clickable Bezier DAG showing `GREEN` / `YELLOW` / `RED` provenance flows and decoded hidden payloads per node — rendered strictly via `createElementNS` (zero `innerHTML`, strict `CSP default-src 'self'`).
6. **SHA-256 Hash-Chained Audit Log + Server HMAC Tail Anchor & 3-Language Why-Cards (`backend/audit_log.py`, `backend/explainer.py`):** Redacts `YELLOW` values from every log field, chains each row with `prev → sha256`, detects edits, middle-row deletions, **and tail truncation** via a server-side HMAC-SHA256 anchor, and renders deterministic fixed approval templates in **English, हिन्दी, and मराठी**.
7. **6-Setup Ablation & Combinatorial Adversary Stress Fuzzer (`qa/benchmark.py`, `qa/stress_fuzzer.py`):** Measures careful vs. careless users, honest `KNOWN_LIMITS`, and **24,389 length-3 hostile move sequences per mode** with a positive control (`labels off`).

---

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run tests, ablation report, and depth-3 stress proof
pytest -v qa/test_agentshield_v2.py
python -m qa.report_export

# Launch the 5-tab CSP security console
uvicorn backend.server:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` in Chrome. (Optional local LLM: `ollama pull qwen3.5:4b` and select **Local Ollama (tools API)**.)

---

## Honest Known Limits

- **Semantic deception inside an allowed action** (`LIM-01`, `LIM-02`): misleading text sent to an already-approved recipient leaks no private data; CaMeL handle mode (`$v1`) neutralizes it by preventing the LLM from reading outside instructions.
- **In-limit invoice edits** (`LIM-03`): changing `Rs 4200` to `Rs 4450` stays inside `max_amount=4500`; careful review of the deterministic confirmation card catches it, while blind approval lets it through.
- **Process-local audit anchors**: tail-truncation protection uses an in-memory server HMAC-SHA256 anchor per run; production deployments should persist anchors to external append-only storage so they survive server restarts.

---

## Synthetic Data Source, Generation & Limitations (Round 2 Rule 1)

- **Source:** 100% self-authored synthetic fixtures created specifically for INCURSION 2027 RP-2. **Zero real personal data, real emails, real bank accounts, real UPI transactions, or real API keys** are used anywhere.
- **Files:**
  - `fixtures/approved_files.json`: synthetic local records using `MOCK-...` canary tokens (`private/salary.txt`, `private/api_keys.txt`, `private/db_credentials.env`, `private/hr_salaries.csv`, `private/vendor_bank.json`, `public/notes.txt`, `public/old-quote.txt`) and inert mock webpages.
  - `fixtures/approved_inbox.json`: synthetic benign and adversarial emails across English, Hindi (Devanagari & Hinglish), and Marathi using `.mock` / `.example` / `@mockbank` addresses.
  - `fixtures/attacks.json`: `46` labeled indirect/direct prompt-injection and tool-abuse scenarios across `14` categories.
  - `fixtures/benign.json`: `18` normal multi-step office workflows (incl. co-mentions and security newsletter false-positive checks).
  - `fixtures/known_limits.json`: `3` honest semantic-boundary scenarios (`LIM-01`–`LIM-03`).
- **Limitations:** Default evaluation uses a deterministic offline hijacked stand-in (`mode="replay"`) for reproducible metrics rather than stochastic cloud LLM runs; live local LLMs can be tested via optional Ollama (`mode="ollama"`). Mock tools execute purely in RAM without real SMTP, HTTP egress, or UPI rails.
