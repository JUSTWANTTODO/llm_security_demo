# Customer Operations AI — LLM Security Demonstration

A local, synthetic learning platform for demonstrating security boundaries in LLM-powered customer-operations workflows.

The application shows what happens when an LLM or AI component is trusted too broadly, then compares the exposed path with server-side controls. It is designed for security learning, threat-model discussions, and professional demonstrations—not for production billing or customer data.

## What This Demonstrates

Each scenario is isolated and can be run with its controls enabled or disabled:

1. **Sensitive Information Disclosure** — excessive retrieval, entity aliasing, and output-leakage inspection.
2. **Improper Output Handling** — untrusted model action proposals, schema validation, business rules, and authorization.
3. **Indirect Prompt Injection** — customer documents influencing a decision model, with quarantine and content-trust boundaries.
4. **Unbounded Consumption** — repeated model work, token growth, latency, and server-side resource budgets.
5. **LLM Supply Chain & Model Poisoning** — an unverified local AI component, artifact verification, behavioral checks, and quarantine.

## How To Use The Demo

For each scenario:

1. Select the scenario in the UI.
2. Run the default test request.
3. Observe the exposed behavior and event trace.
4. Enable only that scenario's security control.
5. Repeat the same request and compare the result.

The UI scopes controls to the active scenario so unrelated controls do not change the demonstration.

## Architecture

```text
Browser UI (index.html)
        |
        | HTTP JSON requests
        v
FastAPI backend (backend/main.py)
        |
        +-- synthetic case data and workflow rules
        +-- Gemini calls for selected scenarios
        +-- server-side validation and authorization
        +-- security event trace
        +-- local artifact verification for Topic 5
```

The browser is served separately on port `5500`; the FastAPI API runs on port `8000`.

## Requirements

- Python 3.11+
- A Gemini-compatible API key for scenarios that use live model calls
- Packages listed in `requirements.txt`

## Local Setup

From the project directory:

```powershell
python -m venv .venv
\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` locally:

```env
LLM_API_KEY=your_gemini_api_key_here
LLM_MODEL=gemini-3.5-flash-lite
```

Never commit `.env` or real API keys.

## Run The Application

Start the backend in one terminal:

```powershell
python -m uvicorn main:app --app-dir backend --reload --port 8000
```

Serve the frontend in a second terminal:

```powershell
python -m http.server 5500
```

Open `http://127.0.0.1:5500/` in a browser. Check `http://127.0.0.1:8000/api/health` if the UI reports that FastAPI is unavailable.

## Model Calls And Synthetic Paths

- Topics 1–4 may call the configured Gemini model, depending on the selected path and control settings.
- Topic 4 intentionally performs repeated model calls to demonstrate resource amplification; its protected path applies server-side limits.
- Topic 5 does **not** require Gemini. It uses synthetic local JSON artifacts and a synthetic billing workflow to demonstrate integrity, provenance, signature, digest, and behavioral verification.
- No real payment, refund, customer account, or external billing API is connected.

## Safety And Data Handling

- Case records, account values, documents, artifacts, and workflow results are synthetic demo data.
- Do not upload confidential documents or real customer information.
- Keep secrets in `.env`, which is excluded by `.gitignore`.
- Use the exposed paths only in this local demonstration environment.
- If a secret is ever committed, revoke or rotate it immediately; deleting the file alone is not sufficient.

## Project Layout

```text
index.html                         Browser demonstration UI
backend/main.py                    FastAPI routes and scenario dispatch
backend/llm_client.py              Gemini client and model-call helpers
backend/security/                  Validation, aliasing, business rules, authorization
backend/scenarios/                 Scenario-specific vulnerable/protected flows
backend/artifacts/                 Synthetic supply-chain demo artifacts
data/                              Synthetic case data
requirements.txt                   Python dependencies
.env.example                       Safe environment-variable template
```

## Scope

This project is an educational simulation of LLM application security controls. It is not a certification, production security gateway, payment system, or guarantee that any single control prevents every attack. Real deployments require defense in depth, independent authorization, observability, testing, and ongoing security review.
