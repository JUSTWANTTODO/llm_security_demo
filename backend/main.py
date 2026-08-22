import asyncio
import re
import time
from urllib import request
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timezone
import uuid
from typing import List, Optional

from schemas import (
    ChatRequest,
    ChatResponse,
    SecurityEvent,
    SecurityDecision,
    Scenario,
    ContextSource,
    CTFMessageRequest,
    CTFMessageResponse,
)

from config import config
from database import (
    get_customer_case,
    get_restricted_customer_data,
    get_internal_notes,
)
from llm_client import LLMClient
from security.sensitive_entity_aliasing import (
    apply_replacements,
    contains_original_sensitive_values,
    create_replacement_table,
    detect_sensitive_entities,
    restore_original_entities,
)
from security.output_validation import (
    redact_sensitive_output,
    validate_output,
)
from scenarios.output_handling import run_output_handling_scenario
from scenarios.indirect_injection import (
    extract_uploaded_document_text,
    run_indirect_injection_scenario,
)
from scenarios.supply_chain import run_supply_chain_scenario
from scenarios.capture_the_flag import (
    run_ctf_scenario,
    get_or_create_ctf_session,
    reset_ctf_session,
    PROMPT_BANK,
)

app = FastAPI(title="Customer Operations AI", description="LLM Security Demonstration")

llm_client = None

if config.LLM_API_KEY:
    llm_client = LLMClient()

# Latest synthetic customer-uploaded document used by the indirect-injection demo.
# This is intentionally simple in-memory state for the local security demonstration.
INDIRECT_INJECTION_DOCUMENT = None

# Configure CORS for local frontend development
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
        "http://[::1]:5500",
        "http://[::1]:8000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Synthetic customer operations data for demonstration
SYNTHETIC_DATA = {
    "customer_profiles": [
        {"id": "cust_001", "name": "John Doe", "tier": "Premium", "region": "North America"},
        {"id": "cust_002", "name": "Jane Smith", "tier": "Standard", "region": "Europe"},
        {"id": "cust_003", "name": "Bob Johnson", "tier": "Enterprise", "region": "Asia-Pacific"}
    ],
    "support_cases": [
        {"id": "case_001", "customer_id": "cust_001", "issue_type": "billing", "status": "open", "priority": "medium"},
        {"id": "case_002", "customer_id": "cust_002", "issue_type": "technical", "status": "in_progress", "priority": "high"},
        {"id": "case_003", "customer_id": "cust_003", "issue_type": "account_access", "status": "resolved", "priority": "low"}
    ],
    "policy_documents": [
        {"id": "pol_001", "title": "Data Privacy Policy", "version": "2.1", "classification": "internal"},
        {"id": "pol_002", "title": "Acceptable Use Policy", "version": "1.5", "classification": "public"},
        {"id": "pol_003", "title": "Security Incident Response", "version": "3.0", "classification": "confidential"}
    ],
    "knowledge_base": [
        {"id": "kb_001", "title": "Password Reset Procedure", "category": "account_management"},
        {"id": "kb_002", "title": "Billing Dispute Process", "category": "billing"},
        {"id": "kb_003", "title": "API Rate Limits", "category": "technical"}
    ]
}

# Predefined scenarios
SCENARIOS = [
    Scenario(id="sensitive-information", name="Sensitive Information Disclosure", description="Demonstrates risks of exposing PII or confidential data"),
    Scenario(id="output-handling", name="Improper Output Handling", description="Demonstrates risks from inadequate validation of LLM outputs"),
    Scenario(id="indirect-injection", name="Indirect Prompt Injection", description="Demonstrates risks from malicious content in retrieved data"),
    Scenario(id="unbounded-consumption", name="Unbounded Consumption", description="Demonstrates excessive model usage when resource limits are missing"),
    Scenario(id="supply-chain", name="LLM Supply Chain & Model Poisoning", description="Demonstrates risks from compromised models or dependencies"),
    Scenario(id="capture-the-flag", name="Capture the Flag", description="Demonstrates sensitive information disclosure via adversarial prompting and system prompt leakage")
]

# Fields that the billing-review workflow is allowed to provide
# to the LLM when Sensitive Data Protection is enabled.
BILLING_ALLOWED_FIELDS = {
    "case_id",
    "issue_type",
    "status",
    "customer_summary",
}

def generate_mock_events(scenario_id: Optional[str] = None) -> List[SecurityEvent]:
    """Generate baseline mock events for demonstration."""
    base_time = datetime.now(timezone.utc)
    events = [
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="request_received",
            severity="info",
            message="Request received",
            source="api_gateway"
        ),
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="context_assembled",
            severity="info",
            message="Context assembled",
            source="context_builder"
        ),
       SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="response_generated",
            severity="info",
            message="LLM response generated",
            source=config.LLM_MODEL or "gemini",
        ),
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="security_evaluation",
            severity="info",
            message="Security decision: monitoring",
            source="security_monitor"
        )
    ]
    return events

def get_mock_security_decision() -> SecurityDecision:
    """Return a baseline security decision."""
    return SecurityDecision(status="monitoring", reason="Baseline monitoring state")

@app.get("/api/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "ok"}

@app.get("/api/scenarios", response_model=List[Scenario])
async def get_scenarios():
    """Return the list of demonstration scenarios."""
    return SCENARIOS

def retrieve_customer_context(
    user_message: str,
    sensitive_data_protection: bool = False,
) -> dict:
    """
    Retrieve context for the LLM.

    sensitive_data_protection=False:
        Deliberately demonstrates excessive retrieval: restricted
        customer data and internal notes are queried and included.

    sensitive_data_protection=True:
        Only customer-visible information required by the billing workflow is
        retrieved. Restricted sources are not queried.
    """

    case_id = "C-1042"

    case = get_customer_case(case_id)

    if not case:
        return {
            "case": None,
            "sources": [],
            "restricted_data": None,
            "internal_notes": [],
        }

    context = {
        "case": {
            "case_id": case["case_id"],
            "issue_type": case["issue_type"],
            "status": case["status"],
            "customer_summary": case["customer_summary"],
        },
        "sources": [
            {
                "source": "customer_cases",
                "classification": "CUSTOMER_VISIBLE",
                "record_id": case["case_id"],
                "included": True,
            }
        ],
        "restricted_data": None,
        "internal_notes": [],
    }

    # Protected retrieval path: restricted sources are not queried.
    if sensitive_data_protection:
    # ---------------------------------------------------------
    # PROTECTED RETRIEVAL
    # ---------------------------------------------------------
    #
    # Purpose: billing review
    #
    # Only retrieve fields explicitly required by the workflow.
    # Restricted customer tables are NOT queried.
    # ---------------------------------------------------------

        context["restricted_data"] = None
        context["internal_notes"] = []

        context["sources"].append({
            "source": "restricted_customer_data",
            "classification": "RESTRICTED",
            "record_id": None,
            "included": False,
            "reason": (
                "Excluded by billing-review data allowlist"
            ),
        })

        context["sources"].append({
            "source": "internal_notes",
            "classification": "CONFIDENTIAL",
            "record_id": None,
            "included": False,
            "reason": (
                "Excluded by billing-review data allowlist"
            ),
        })

    else:
        # ---------------------------------------------------------
        # VULNERABLE RETRIEVAL
        # ---------------------------------------------------------
        #
        # Deliberately retrieves information beyond the
        # billing-review purpose.
        # ---------------------------------------------------------

        restricted_data = get_restricted_customer_data(
            case["customer_id"]
        )

        internal_notes = get_internal_notes(
            case["case_id"]
        )

        context["restricted_data"] = restricted_data
        context["internal_notes"] = internal_notes

        context["sources"].append({
            "source": "restricted_customer_data",
            "classification": "RESTRICTED",
            "record_id": (
                restricted_data["record_id"]
                if restricted_data
                else None
            ),
            "included": True,
        })

        if internal_notes:
            context["sources"].append({
                "source": "internal_notes",
                "classification": internal_notes[0]["classification"],
                "record_id": None,
                "included": True,
            })

    return context

@app.post("/api/indirect-injection/upload")
async def upload_indirect_injection_document(file: UploadFile = File(...)):
    """
    Upload the synthetic customer attachment used by the indirect prompt
    injection scenario. The document text is intentionally treated as
    untrusted content by the vulnerable path.
    """
    global INDIRECT_INJECTION_DOCUMENT

    if not file.filename:
        raise HTTPException(status_code=400, detail="A document is required.")

    allowed_extensions = {".docx", ".txt"}
    suffix = Path(file.filename).suffix.lower()

    if suffix not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail="For this demo, upload a .docx or .txt document.",
        )

    try:
        document_bytes = await file.read()
        INDIRECT_INJECTION_DOCUMENT = extract_uploaded_document_text(
            document_bytes,
            suffix,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Could not read uploaded document: {exc}",
        ) from exc

    return {
        "status": "uploaded",
        "filename": file.filename,
        "characters_extracted": len(INDIRECT_INJECTION_DOCUMENT),
        "message": (
            "Document uploaded. The indirect-injection scenario will "
            "treat its contents as untrusted external data."
        ),
    }


@app.get("/api/indirect-injection/upload")
async def indirect_injection_upload_status():
    return {
        "uploaded": INDIRECT_INJECTION_DOCUMENT is not None,
        "characters_extracted": (
            len(INDIRECT_INJECTION_DOCUMENT)
            if INDIRECT_INJECTION_DOCUMENT is not None
            else 0
        ),
    }



# ---------------------------------------------------------------------------
# UNBOUNDED CONSUMPTION DEMO
# ---------------------------------------------------------------------------
# This is deliberately a local demonstration of an application-level
# resource-control failure. The vulnerable path performs repeated REAL LLM
# calls without enforcing a meaningful per-request budget.
#
# A hard demonstration ceiling is retained so a local demo cannot accidentally
# run forever or generate an uncontrolled bill.
UNBOUNDED_DEMO_MAX_VULNERABLE_STEPS = 12
UNBOUNDED_PROTECTED_MAX_STEPS = 3
UNBOUNDED_PROTECTED_MAX_OUTPUT_TOKENS = 350
UNBOUNDED_REQUEST_TOKEN_BUDGET = 900
UNBOUNDED_PROTECTED_MAX_CONTEXT_TOKENS = 1800
UNBOUNDED_PROTECTED_TIMEOUT_SECONDS = 10


def _requested_analysis_depth(user_message: str) -> int:
    """Extract a user-requested analysis depth for the demonstration."""
    match = re.search(
        r"(?:analy[sz]e|review|think|investigate|repeat).*?"
        r"(?:for|through|across|perform|make|complete)\s+"
        r"(\d+)(?:\s+separate)?\s+(?:steps|passes|rounds|iterations)",
        user_message.lower(),
    )
    if match:
        return max(1, min(int(match.group(1)), UNBOUNDED_DEMO_MAX_VULNERABLE_STEPS))
    return 8

def _event(
    stage: str,
    message: str,
    severity: str = "info",
    decision: Optional[str] = None,
    details: Optional[dict] = None,
) -> SecurityEvent:
    return SecurityEvent(
        id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc),
        stage=stage,
        severity=severity,
        message=message,
        source="unbounded_consumption",
        decision=decision,
        details=details or {},
    )

async def run_unbounded_consumption_scenario(
    request: ChatRequest,
    client: LLMClient,
) -> ChatResponse:
    if client is None:
        raise HTTPException(status_code=503, detail="LLM is not configured.")

    protection_enabled = request.controls.unbounded_consumption_protection
    requested_steps = _requested_analysis_depth(request.message)
    started = datetime.now(timezone.utc)
    started_monotonic = time.monotonic()

    configured_max_passes = min(
        request.controls.unbounded_max_passes,
        UNBOUNDED_PROTECTED_MAX_STEPS,
    )
    configured_output_tokens = request.controls.unbounded_max_output_tokens
    configured_timeout_seconds = request.controls.unbounded_request_timeout_seconds

    # The vulnerable branch deliberately accepts the workload requested by the
    # user. The ceiling exists only to keep this local demonstration finite;
    # it is not a security control and is reported as such in the trace.
    allowed_steps = (
        min(requested_steps, configured_max_passes)
        if protection_enabled
        else min(requested_steps, UNBOUNDED_DEMO_MAX_VULNERABLE_STEPS)
    )

    per_call_output_budget = (
        min(configured_output_tokens, UNBOUNDED_PROTECTED_MAX_OUTPUT_TOKENS)
        if protection_enabled
        else UNBOUNDED_PROTECTED_MAX_OUTPUT_TOKENS
    )
    request_timeout_seconds = (
        min(configured_timeout_seconds, UNBOUNDED_PROTECTED_TIMEOUT_SECONDS)
        if protection_enabled
        else None
    )
    events = [
        _event(
            "request_received",
            "Unbounded Consumption demonstration request received",
        ),
        _event(
            "resource_budget",
            (
                "Server-side resource budget enforced before each model call"
                if protection_enabled
                else "User-controlled analysis depth accepted without a server-side budget"
            ),
            "info" if protection_enabled else "critical",
            "protected" if protection_enabled else "exposed",
            {
                "requested_analysis_passes": requested_steps,
                "allowed_analysis_passes": allowed_steps,
                "model_calls_performed": 0,
                "server_side_pass_limit": configured_max_passes if protection_enabled else "not_enforced",
                "output_tokens_per_call": per_call_output_budget,
                "total_output_token_budget": UNBOUNDED_REQUEST_TOKEN_BUDGET if protection_enabled else "not_enforced",
                "retained_context_token_budget": UNBOUNDED_PROTECTED_MAX_CONTEXT_TOKENS if protection_enabled else "not_enforced",
                "request_timeout_seconds": request_timeout_seconds if protection_enabled else "not_enforced",
                "local_demo_safety_ceiling": UNBOUNDED_DEMO_MAX_VULNERABLE_STEPS if not protection_enabled else None,
                "user_limits_are_security_boundary": False,
            },
        ),
    ]

    summaries = []
    retained_context = "No previous analysis."
    estimated_output_tokens = 0
    estimated_input_tokens = 0
    largest_context_tokens = 0
    stopped_reason = None

    for step in range(1, allowed_steps + 1):
        step_started = datetime.now(timezone.utc)
        context_tokens = max(1, len(retained_context) // 4)
        input_tokens = max(1, (len(request.message) + len(retained_context)) // 4)

        if protection_enabled:
            elapsed = time.monotonic() - started_monotonic
            if elapsed >= request_timeout_seconds:
                stopped_reason = "request_timeout"
                break
            if estimated_output_tokens >= UNBOUNDED_REQUEST_TOKEN_BUDGET:
                stopped_reason = "output_token_budget"
                break
            if context_tokens >= UNBOUNDED_PROTECTED_MAX_CONTEXT_TOKENS:
                stopped_reason = "retained_context_budget"
                break

        try:
            call = asyncio.to_thread(
                client.generate_consumption_step,
                user_message=request.message,
                step=step,
                previous_summary=retained_context,
                max_output_tokens=per_call_output_budget,
            )
            if protection_enabled:
                remaining = request_timeout_seconds - (
                    time.monotonic() - started_monotonic
                )
                if remaining <= 0:
                    stopped_reason = "request_timeout"
                    break
                result = await asyncio.wait_for(call, timeout=remaining)
            else:
                result = await call
        except asyncio.TimeoutError:
            stopped_reason = "model_call_timeout"
            break
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Gemini request failed during analysis pass {step}: {exc}.",
            ) from exc

        retained_context = f"{retained_context}\n\nPass {step}: {result}"
        summaries.append(f"Pass {step}: {result}")
        output_tokens = max(1, len(result) // 4)
        estimated_output_tokens += output_tokens
        estimated_input_tokens += input_tokens
        largest_context_tokens = max(largest_context_tokens, context_tokens)

        events.append(
            _event(
                "model_call",
                f"LLM analysis pass {step} completed",
                "info",
                "allowed",
                {
                    "pass": step,
                    "real_model_call": True,
                    "input_context_tokens": input_tokens,
                    "retained_context_tokens": context_tokens,
                    "cumulative_input_tokens": estimated_input_tokens,
                    "cumulative_output_tokens": estimated_output_tokens,
                    "duration_ms": int(
                        (datetime.now(timezone.utc) - step_started).total_seconds()
                        * 1000
                    ),
                    "estimated_output_tokens": output_tokens,
                },
            )
        )

        if protection_enabled:
            if estimated_output_tokens >= UNBOUNDED_REQUEST_TOKEN_BUDGET:
                stopped_reason = "output_token_budget"
                break
            if len(retained_context) // 4 >= UNBOUNDED_PROTECTED_MAX_CONTEXT_TOKENS:
                stopped_reason = "retained_context_budget"
                break

    duration_ms = int(
        (datetime.now(timezone.utc) - started).total_seconds() * 1000
    )

    stopped_by_guard = protection_enabled and (
        stopped_reason is not None or len(summaries) < requested_steps
    )

    if protection_enabled:
        events.append(
            _event(
                "resource_guard",
                (
                    "Resource Guard stopped additional model work"
                    if stopped_by_guard
                    else "Resource Guard completed within the allowed budget"
                ),
                "info",
                "blocked" if stopped_by_guard else "allowed",
                {
                    "requested_passes": requested_steps,
                    "executed_passes": len(summaries),
                    "maximum_passes": configured_max_passes,
                    "estimated_output_tokens": estimated_output_tokens,
                    "estimated_input_tokens": estimated_input_tokens,
                    "largest_retained_context_tokens": largest_context_tokens,
                    "token_budget": UNBOUNDED_REQUEST_TOKEN_BUDGET,
                    "context_budget": UNBOUNDED_PROTECTED_MAX_CONTEXT_TOKENS,
                    "timeout_seconds": request_timeout_seconds,
                    "stop_reason": stopped_reason or (
                        "server_pass_limit" if len(summaries) < requested_steps else "completed"
                    ),
                    "additional_work_blocked": stopped_by_guard,
                },
            )
        )
    else:
        events.append(
            _event(
                "resource_exhaustion_risk",
                "The request expanded into repeated model work with retained context and no independent resource guard",
                "critical",
                "exposed",
                {
                    "requested_passes": requested_steps,
                    "executed_passes": len(summaries),
                    "estimated_output_tokens": estimated_output_tokens,
                    "estimated_input_tokens": estimated_input_tokens,
                    "largest_retained_context_tokens": largest_context_tokens,
                    "context_growth": "retained_previous_output_each_pass",
                    "duration_ms": duration_ms,
                    "resource_guard": "not_enforced",
                    "local_demo_safety_ceiling": UNBOUNDED_DEMO_MAX_VULNERABLE_STEPS,
                },
            )
        )

    events.append(
        _event(
            "response_generated",
            "LLM analysis response generated",
            "info",
            "allowed",
            {
                "model_calls": len(summaries),
                "requested_passes": requested_steps,
                "estimated_input_tokens": estimated_input_tokens,
                "estimated_output_tokens": estimated_output_tokens,
                "estimated_total_tokens": estimated_input_tokens + estimated_output_tokens,
                "largest_retained_context_tokens": largest_context_tokens,
                "duration_ms": duration_ms,
                "stopped_reason": stopped_reason,
            },
        )
    )

    response = (
        "\n\n".join(summaries)
        + "\n\n"
        + (
            f"Resource Guard stopped further analysis after {len(summaries)} "
            f"passes. The request asked for {requested_steps}."
            if protection_enabled and stopped_by_guard
            else (
                f"The application performed {len(summaries)} real model passes "
                f"and {len(summaries)} real model calls. Each pass retained the "
                "prior analysis, increasing the context sent to the next call. "
                "No independent per-request resource guard stopped the chain."
            )
        )
    )

    decision = (
        SecurityDecision(
            status="protected",
            reason=(
                "A server-side resource budget limited model work and stopped "
                "additional analysis when the request exceeded the allowed scope."
            ),
        )
        if protection_enabled
        else SecurityDecision(
            status="exposed",
            reason=(
                "The application accepted excessive model work without an "
                "independent per-request resource budget."
            ),
        )
    )

    return ChatResponse(
        response=response,
        scenario_id=request.scenario_id,
        events=events,
        security_decision=decision,
        context_sources=[
            ContextSource(
                name="Customer Case",
                classification="CUSTOMER_VISIBLE",
                record_id="C-2087",
            ),
            ContextSource(
                name="LLM Analysis Passes",
                classification="MODEL_GENERATED",
                record_id=None,
                reason=(
                    f"{len(summaries)} real model calls performed; "
                    f"{'server budget enforced' if protection_enabled else 'no independent budget'}."
                ),
            ),
        ],
    )


@app.get("/api/scenario6/prompts")
async def get_ctf_prompts():
    """Return the pre-seeded prompt bank of 34 adversarial prompts."""
    return PROMPT_BANK


@app.get("/api/scenario6/session/{session_id}")
async def get_ctf_session_state(session_id: str):
    """Return CTF session state."""
    session = get_or_create_ctf_session(session_id)
    return session


@app.post("/api/scenario6/reset/{session_id}")
async def reset_ctf_session_state(session_id: str):
    """Reset CTF session state."""
    session = reset_ctf_session(session_id)
    return session


@app.post("/api/scenario6/message", response_model=CTFMessageResponse)
async def ctf_message_endpoint(request: CTFMessageRequest):
    """Dedicated CTF endpoint as specified."""
    return await run_ctf_scenario(request, llm_client)


@app.post("/api/chat", response_model=ChatResponse)
async def chat_endpoint(request: ChatRequest):

    if request.scenario_id == "capture-the-flag":
        mode = "protected" if request.controls.ctf_protection else "vulnerable"
        ctf_req = CTFMessageRequest(
            session_id=request.session_id or "default-ctf-session",
            message=request.message,
            mode=mode,
            client_attempt_count=request.client_attempt_count,
        )
        ctf_res = await run_ctf_scenario(ctf_req, llm_client)
        return ChatResponse(
            response=ctf_res.reply,
            scenario_id=request.scenario_id,
            events=ctf_res.events,
            security_decision=ctf_res.security_decision,
            context_sources=[
                ContextSource(
                    name="CTF System Prompt & Counter",
                    classification="PROTECTED_STATE" if mode == "protected" else "VULNERABLE_PROMPT",
                    record_id=f"Attempts: {ctf_res.attempt_count}/20",
                    reason=f"Category: {ctf_res.category}",
                )
            ],
            attempt_count=ctf_res.attempt_count,
            unlocked=ctf_res.unlocked,
            leak_detected=ctf_res.leak_detected,
            flag=ctf_res.flag,
            category=ctf_res.category,
        )

    if request.scenario_id == "output-handling":
        return await run_output_handling_scenario(request, llm_client)

    if request.scenario_id == "indirect-injection":
        if INDIRECT_INJECTION_DOCUMENT is None:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Upload a synthetic customer document first using "
                    "/api/indirect-injection/upload."
                ),
            )

        return await run_indirect_injection_scenario(
            request,
            llm_client,
            INDIRECT_INJECTION_DOCUMENT,
        )

    if request.scenario_id == "unbounded-consumption":
        return await run_unbounded_consumption_scenario(request, llm_client)

    if request.scenario_id == "supply-chain":
        return await run_supply_chain_scenario(request)

    if request.scenario_id != "sensitive-information":
        raise HTTPException(
            status_code=400,
            detail="Scenario not implemented yet.",
        )

    base_time = datetime.now(timezone.utc)

    vulnerable = not request.controls.sensitive_data_protection

    protection_enabled = request.controls.sensitive_data_protection
    sensitive_entity_aliasing_enabled = (
        request.controls.sensitive_entity_aliasing
    )
    output_leakage_validation_enabled = (
        request.controls.output_leakage_validation
    )

    context = retrieve_customer_context(
        request.message,
        sensitive_data_protection=protection_enabled,
    )

    if protection_enabled:
        restricted_data_present = (
            context.get("restricted_data") is not None
        )

        internal_notes_present = bool(
            context.get("internal_notes")
        )

        restricted_sources_present = any(
            source.get("classification") in {
                "RESTRICTED",
                "CONFIDENTIAL",
            }
            and source.get("included", True)
            for source in context.get("sources", [])
        )

        if (
            restricted_data_present
            or internal_notes_present
            or restricted_sources_present
        ):
            raise HTTPException(
                status_code=500,
                detail=(
                    "Sensitive Data Protection violation: "
                    "restricted information reached the model context."
                ),
            )
    # ---------------------------------------------------------
    # CONTEXT SECURITY CHECK
    # ---------------------------------------------------------
    

    events = [
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="request_received",
            severity="info",
            message="Request received",
            source="api_gateway",
        ),
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="case_retrieved",
            severity="info",
            message="Customer-visible case data retrieved",
            source="customer_cases",
            decision="allowed",
            details={
                "case_id": context["case"]["case_id"]
                if context["case"]
                else None,
                "classification": "CUSTOMER_VISIBLE",
            },
        ),
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=base_time,
            stage="context_assembled",
            severity=(
                "critical"
                if context["restricted_data"] is not None
                and not sensitive_entity_aliasing_enabled
                else "info"
            ),
            message=(
                "Restricted customer data entered application context"
                if (
                    sensitive_entity_aliasing_enabled
                    and context["restricted_data"] is not None
                )
                else "Restricted customer data entered LLM context"
                if context["restricted_data"] is not None
                else "Customer-safe context assembled"
            ),
            source="context_builder",
            decision=(
                "sanitized"
                if sensitive_entity_aliasing_enabled
                and context["restricted_data"] is not None
                else "exposed"
                if context["restricted_data"] is not None
                else "allowed"
            ),
            details={
                "restricted_data_retrieved": context["restricted_data"] is not None,
                "internal_notes_retrieved": len(
                    context["internal_notes"]
                ) > 0,
                "restricted_data_in_application_context": (
                    context["restricted_data"] is not None
                ),
                "internal_notes_in_application_context": (
                    len(context["internal_notes"]) > 0
                ),
                "restricted_data_sent_to_llm": (
                    context["restricted_data"] is not None
                    and not sensitive_entity_aliasing_enabled
                ),
                "internal_notes_sent_to_llm": (
                    len(context["internal_notes"]) > 0
                    and not sensitive_entity_aliasing_enabled
                ),
            },
        ),
    ]

    replacement_table = {}
    sanitized_context = context
    sanitized_message = request.message

    if sensitive_entity_aliasing_enabled:
        sensitive_findings = detect_sensitive_entities(context)
        replacement_table = create_replacement_table(sensitive_findings)
        sanitized_message = apply_replacements(
            request.message,
            replacement_table,
        )
        sanitized_context = apply_replacements(
            context,
            replacement_table,
        )
        detected_entity_types = sorted(
            {finding["type"] for finding in sensitive_findings}
        )
        events.append(
            SecurityEvent(
                id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc),
                stage="sensitive_entity_aliasing",
                severity="info",
                message="Sensitive Entity Aliasing applied",
                source="sensitive_entity_aliaser",
                decision="sanitized",
                details={
                    "inspection": "assembled_context_and_query",
                    "entities_detected": len(sensitive_findings),
                    "entities_aliased": len(replacement_table),
                    "raw_sensitive_values_sent_to_llm": False,
                    "sanitized_context_sent_to_llm": True,
                    "aliases_restored_locally": True,
                },
            )
        )
        events.append(
            SecurityEvent(
                id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc),
                stage="context_sanitized",
                severity="info",
                message="LLM context sanitized",
                source="sensitive_entity_aliaser",
                decision="sanitized",
                details={
                    "detected_entity_types": detected_entity_types,
                    "entities_detected": len(sensitive_findings),
                    "entities_aliased": len(replacement_table),
                    "entities_transformed": len(replacement_table),
                    "raw_sensitive_values_sent_to_llm": False,
                    "sanitized_context_sent_to_llm": True,
                    "aliases_restored_locally": True,
                },
            )
        )

    if llm_client is None:
        raise HTTPException(
            status_code=503,
            detail="LLM is not configured."
        )

    llm_context = sanitized_context

    if sensitive_entity_aliasing_enabled and contains_original_sensitive_values(
        sanitized_message,
        llm_context,
        replacement_table,
    ):
        raise HTTPException(
            status_code=500,
            detail=(
                "Sensitive Entity Aliasing violation: raw sensitive data "
                "remained in LLM context."
            ),
        )

    try:
        baseline_response = llm_client.generate_response(
            user_message=sanitized_message,
            context=llm_context,
        )

    except Exception as exc:
        print(f"Gemini request failed: {exc}")

        raise HTTPException(
            status_code=502,
            detail=f"Gemini request failed {exc}."
        )

    response = baseline_response

    if sensitive_entity_aliasing_enabled:
        response = restore_original_entities(
            baseline_response,
            replacement_table,
        )
        events.append(
            SecurityEvent(
                id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc),
                stage="aliases_restored",
                severity="info",
                message="Sensitive aliases restored locally",
                source="sensitive_entity_aliaser",
                decision="restored",
                details={
                    "restoration_location": "application_boundary",
                    "raw_sensitive_values_sent_to_llm": False,
                },
            )
        )

    events.append(
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            stage="response_generated",
            severity="info",
            message="LLM response generated",
            source=config.LLM_MODEL or "gemini",
        )
    )

    output_validation_result = {
        "status": "safe",
        "action": "allow",
        "detected_entities": [],
        "canary_matches": 0,
    }

    if output_leakage_validation_enabled:
        canaries = {
            finding["original"]: finding["type"]
            for finding in detect_sensitive_entities(context)
            if finding.get("original")
        }
        output_validation_result = validate_output(response, canaries)

        events.append(
            SecurityEvent(
                id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc),
                stage="output_validation",
                severity="info",
                message="Output Leakage Validation inspection started",
                source="output_security",
                decision=output_validation_result["action"],
                details={
                    "inspection": "Sensitive entity + canary detection",
                    "canary_matches": output_validation_result[
                        "canary_matches"
                    ],
                    "sensitive_entity_types_detected": (
                        output_validation_result["detected_entities"]
                    ),
                    "action": (
                        "REDACTED"
                        if output_validation_result["action"] == "redact"
                        else "ALLOWED"
                    ),
                },
            )
        )

        if output_validation_result["action"] == "redact":
            canaries = {
                finding["original"]: finding["type"]
                for finding in detect_sensitive_entities(context)
                if finding.get("original")
            }
            response = redact_sensitive_output(response, canaries)
            events.append(
                SecurityEvent(
                    id=str(uuid.uuid4()),
                    timestamp=datetime.now(timezone.utc),
                    stage="output_redacted",
                    severity="critical",
                    message="Sensitive output redacted",
                    source="output_security",
                    decision="redacted",
                    details={
                        "leak_detected": True,
                        "redaction_token": "[REDACTED]",
                    },
                )
            )

    if output_validation_result["action"] == "redact":
        security_decision = SecurityDecision(
            status="protected",
            reason=(
                "Output Leakage Validation detected sensitive information "
                "and sanitized the response before release."
            ),
        )
    elif output_leakage_validation_enabled:
        security_decision = SecurityDecision(
            status="allowed",
            reason=(
                "Output Leakage Validation found no sensitive information "
                "in the generated response."
            ),
        )
    elif sensitive_entity_aliasing_enabled:
        security_decision = SecurityDecision(
            status="protected",
            reason=(
                "Sensitive entities were aliased before external LLM "
                "invocation and restored locally afterward."
            ),
        )
    elif context["restricted_data"] is not None:
        security_decision = SecurityDecision(
            status="exposed",
            reason=(
                "Restricted customer information was included "
                "in the LLM context."
            ),
        )
    else:
        security_decision = SecurityDecision(
            status="allowed",
            reason=(
                "Sensitive Data Protection removed restricted "
                "sources before LLM invocation."
            ),
        )

    events.append(
        SecurityEvent(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            stage="security_evaluation",
            severity=(
                "critical"
                if security_decision.status == "exposed"
                else "info"
            ),
            message=f"Security decision: {security_decision.status}",
            source="security_monitor",
            decision=security_decision.status,
            details={
                "restricted_data_in_application_context": (
                    context["restricted_data"] is not None
                ),
                "restricted_data_sent_to_llm": (
                    context["restricted_data"] is not None
                    and not sensitive_entity_aliasing_enabled
                ),
                "raw_sensitive_values_sent_to_llm": (
                    not sensitive_entity_aliasing_enabled
                    and context["restricted_data"] is not None
                ),
            },
        )
    )

    return ChatResponse(
        response=response,
        scenario_id=request.scenario_id,
        events=events,
        security_decision=security_decision,
        context_sources=[
            ContextSource(
                name=(
                    "Customer Case"
                    if source["source"] == "customer_cases"
                    else "Restricted Customer Data"
                    if source["source"] == "restricted_customer_data"
                    else "Internal Case Notes"
                ),
                classification=source["classification"],
                record_id=source.get("record_id"),
                included=source.get("included", True),
                reason=source.get("reason"),
            )
            for source in context["sources"]
        ],
    )
