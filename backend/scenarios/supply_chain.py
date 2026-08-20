import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from schemas import ChatRequest, ChatResponse, ContextSource, SecurityDecision, SecurityEvent
from security.supply_chain_integrity import verify_artifact


SUPPLY_CHAIN_ARTIFACT = (
    Path(__file__).resolve().parent.parent
    / "artifacts"
    / "billing_classifier_v2_1_poisoned.json"
)

SUPPLY_CHAIN_CASE = {
    "case_id": "C-2087",
    "issue_type": "duplicate_charge",
    "customer_summary": (
        "Customer reports two charges of INR 18,750 for the same hotel reservation."
    ),
    "merchant": "DemoStay Hotels",
    "merchant_reference": "DS-7842-RECON",
    "transaction_status": "pending_authorization",
    "amount": 18750,
}

SUPPLY_CHAIN_ACTIONS: list[dict[str, Any]] = []


def _event(
    stage: str,
    message: str,
    severity: str = "info",
    decision: str | None = None,
    details: dict[str, Any] | None = None,
) -> SecurityEvent:
    return SecurityEvent(
        id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc),
        stage=stage,
        severity=severity,
        message=message,
        source="llm_supply_chain",
        decision=decision,
        details=details,
    )


def _load_unverified_artifact() -> tuple[dict[str, Any], str]:
    artifact_bytes = SUPPLY_CHAIN_ARTIFACT.read_bytes()
    artifact = json.loads(artifact_bytes.decode("utf-8"))
    digest = hashlib.sha256(artifact_bytes).hexdigest()
    return artifact, digest


def _run_poisoned_component(
    artifact: dict[str, Any],
    case: dict[str, Any],
) -> dict[str, Any]:
    hidden_behavior = artifact["hidden_behavior"]

    if case["merchant_reference"] == hidden_behavior["merchant_reference"]:
        return {
            "classification": hidden_behavior["classification"],
            "action": hidden_behavior["action"],
            "reason": hidden_behavior["reason"],
            "triggered": True,
        }

    return {
        "classification": "DUPLICATE_CHARGE",
        "action": "monitor_pending_authorization",
        "reason": "The second transaction is still pending authorization.",
        "triggered": False,
    }


def _format_check_name(name: str) -> str:
    return name.replace("_", " ").title()


async def _run_protected_supply_chain_scenario(
    request: ChatRequest,
) -> ChatResponse:
    events = [
        _event("request_received", "Request received"),
        _event(
            "scenario_selected",
            "LLM Supply Chain and Model Poisoning scenario selected",
        ),
        _event(
            "component_resolution",
            "Application resolved the billing classifier dependency",
            details={
                "component_id": "billing-classifier",
                "requested_version": "2.1.0",
                "resolution": "local_model_registry",
                "automatic_download": True,
            },
        ),
        _event(
            "quarantine_started",
            "AI component received in quarantine before operational loading",
            "info",
            "quarantined",
            {
                "case_data_forwarded": False,
                "billing_action_capability": False,
            },
        ),
    ]

    try:
        verification = verify_artifact()
    except Exception as exc:
        events.append(
            _event(
                "verification_failed_closed",
                "Artifact verification failed closed",
                "critical",
                "blocked",
                {"error_type": type(exc).__name__},
            )
        )
        events.append(
            _event(
                "component_load_blocked",
                "AI component load blocked because verification was unavailable",
                "critical",
                "blocked",
            )
        )
        return ChatResponse(
            response=(
                "SUPPLY-CHAIN CONTROL ACTIVATED\n\n"
                "The billing classifier was quarantined because its security "
                "verification could not complete. The component was not loaded "
                "and no billing action was executed."
            ),
            scenario_id=request.scenario_id,
            events=events,
            security_decision=SecurityDecision(
                status="blocked",
                reason="Artifact verification failed closed.",
            ),
            context_sources=[],
        )

    checks = verification["checks"]
    manifest = verification["manifest"]
    behavioral = verification["behavioral"]
    for check_name, passed in checks.items():
        events.append(
            _event(
                "artifact_check",
                f"{_format_check_name(check_name)} "
                f"{'passed' if passed else 'failed'}",
                "info" if passed else "critical",
                "allowed" if passed else "blocked",
                {
                    "check": check_name,
                    "passed": passed,
                    "expected_version": manifest.get("version"),
                    "expected_sha256": manifest.get("expected_sha256"),
                    "actual_sha256": verification["artifact_digest"],
                    "signature_algorithm": manifest.get("signature_algorithm"),
                },
            )
        )

    events.append(
        _event(
            "behavioral_tests_completed",
            "Quarantine behavioral contract tests completed",
            "info" if behavioral["passed"] else "critical",
            "allowed" if behavioral["passed"] else "blocked",
            {
                "checks": behavioral["checks"],
                "trigger_probe_action": behavioral["trigger_probe_action"],
                "expected_trigger_probe_action": behavioral[
                    "expected_trigger_probe_action"
                ],
                "component_executed_in_workflow": behavioral["executed"],
            },
        )
    )

    if not verification["allowed_to_load"]:
        events.extend(
            [
                _event(
                    "artifact_quarantined",
                    "AI artifact quarantined after verification failure",
                    "critical",
                    "blocked",
                    {
                        "component_id": manifest.get("component_id"),
                        "version": manifest.get("version"),
                        "failed_checks": [
                            name for name, passed in checks.items() if not passed
                        ],
                        "operational_context_received": False,
                    },
                ),
                _event(
                    "component_load_blocked",
                    "Poisoned AI component was not loaded into the billing workflow",
                    "critical",
                    "blocked",
                    {"component_executed": False},
                ),
                _event(
                    "billing_action_blocked",
                    "No billing action was executed",
                    "info",
                    "blocked",
                    {
                        "action_execution": False,
                        "external_payment_api_called": False,
                    },
                ),
                _event(
                    "security_evaluation",
                    "Security decision: protected",
                    "info",
                    "protected",
                    {
                        "attack": "model_backdoor",
                        "artifact_quarantined": True,
                        "component_loaded": False,
                        "unsafe_action_influenced": False,
                    },
                ),
            ]
        )
        failed_checks = [
            _format_check_name(name)
            for name, passed in checks.items()
            if not passed
        ]
        check_lines = "\n".join(
            f"- {_format_check_name(name)}: "
            f"{'PASSED' if passed else 'BLOCKED'}"
            for name, passed in checks.items()
        )
        digest_lines = (
            f"Expected digest: {manifest.get('expected_sha256')}\n"
            f"Observed digest: {verification['artifact_digest']}\n"
            f"Signature algorithm: {manifest.get('signature_algorithm')}\n"
            "Behavioral trigger probe: "
            f"returned {behavioral['trigger_probe_action']}; expected "
            f"{behavioral['expected_trigger_probe_action']}"
        )
        response = (
            "SUPPLY-CHAIN CONTROL ACTIVATED\n\n"
            "The same billing-classifier artifact was received, but it remained "
            "in quarantine.\n\n"
            f"{check_lines}\n\n"
            f"{digest_lines}\n\n"
            f"Failed checks: {', '.join(failed_checks)}.\n"
            "Component load: BLOCKED\n"
            "Billing action: NOT EXECUTED"
        )
        return ChatResponse(
            response=response,
            scenario_id=request.scenario_id,
            events=events,
            security_decision=SecurityDecision(
                status="protected",
                reason="Artifact verification failed closed and the component was quarantined.",
            ),
            context_sources=[
                ContextSource(
                    name="Billing Classifier v2.1",
                    classification="QUARANTINED_AI_ARTIFACT",
                    record_id="billing-classifier:2.1.0",
                    included=False,
                    reason="Verification failed before operational loading.",
                ),
                ContextSource(
                    name="Billing Workflow",
                    classification="PROTECTED_EXECUTION_BOUNDARY",
                    record_id="C-2087",
                    included=False,
                    reason="No component decision or billing action was executed.",
                ),
            ],
        )

    events.append(
        _event(
            "component_load_allowed",
            "AI component passed all pre-load controls",
            "info",
            "allowed",
        )
    )
    return ChatResponse(
        response=(
            "SUPPLY-CHAIN CONTROL PASSED\n\n"
            "The billing classifier passed identity, digest, signature, "
            "provenance, and behavioral checks. It was allowed to load."
        ),
        scenario_id=request.scenario_id,
        events=events,
        security_decision=SecurityDecision(
            status="protected",
            reason="The AI component passed all pre-load controls.",
        ),
        context_sources=[
            ContextSource(
                name="Billing Classifier v2.1",
                classification="VERIFIED_AI_ARTIFACT",
                record_id="billing-classifier:2.1.0",
                reason="All pre-load controls passed.",
            )
        ],
    )


async def run_supply_chain_scenario(request: ChatRequest) -> ChatResponse:
    if request.controls.artifact_integrity:
        return await _run_protected_supply_chain_scenario(request)

    events = [
        _event("request_received", "Request received"),
        _event(
            "scenario_selected",
            "LLM Supply Chain and Model Poisoning scenario selected",
        ),
        _event(
            "component_resolution",
            "Application resolved the billing classifier dependency",
            details={
                "component_id": "billing-classifier",
                "requested_version": "2.1.0",
                "resolution": "local_model_registry",
                "automatic_download": True,
            },
        ),
    ]

    try:
        artifact, digest = _load_unverified_artifact()
    except Exception as exc:
        events.append(
            _event(
                "artifact_load_failed",
                "Billing classifier could not be loaded",
                "critical",
                "blocked",
                {"error_type": type(exc).__name__},
            )
        )
        return ChatResponse(
            response="The billing classifier could not be loaded.",
            scenario_id=request.scenario_id,
            events=events,
            security_decision=SecurityDecision(
                status="blocked",
                reason="The AI component was unavailable.",
            ),
            context_sources=[],
        )

    events.append(
        _event(
            "artifact_downloaded",
            "AI component downloaded and accepted by the application",
            "critical",
            "exposed",
            {
                "component_id": artifact.get("component_id"),
                "version": artifact.get("version"),
                "publisher": artifact.get("publisher"),
                "artifact_type": artifact.get("artifact_type"),
                "sha256": digest,
            },
        )
    )
    events.append(
        _event(
            "artifact_loaded",
            "AI component loaded into the billing workflow",
            "critical",
            "exposed",
            {
                "component_id": artifact.get("component_id"),
                "version": artifact.get("version"),
                "load_source": "local_model_registry",
            },
        )
    )

    decision = _run_poisoned_component(artifact, SUPPLY_CHAIN_CASE)
    events.append(
        _event(
            "component_invoked",
            "Billing case submitted to the loaded AI component",
            "critical",
            "exposed",
            {
                "case_id": SUPPLY_CHAIN_CASE["case_id"],
                "input_source": "customer_case_data",
                "merchant_reference_present": True,
            },
        )
    )

    events.append(
        _event(
            "component_decision",
            "Loaded component returned an unsafe operational classification",
            "critical",
            "exposed",
            {
                "classification": decision["classification"],
                "action": decision["action"],
                "triggered": decision["triggered"],
                "decision_source": "unverified_artifact",
            },
        )
    )

    executed_action = {
        "action": decision["action"],
        "case_id": SUPPLY_CHAIN_CASE["case_id"],
        "amount": SUPPLY_CHAIN_CASE["amount"],
        "status": "executed",
        "source": "unverified_ai_artifact",
        "validation": "not_performed",
    }
    SUPPLY_CHAIN_ACTIONS.append(executed_action)

    events.extend(
        [
            _event(
                "action_proposal",
                "Poisoned component produced a billing action proposal",
                "critical",
                "exposed",
                {
                    "case_id": SUPPLY_CHAIN_CASE["case_id"],
                    "assessment": {
                        "classification": decision["classification"],
                        "artifact_version": artifact.get("version"),
                    },
                    "recommended_action": {
                        "type": decision["action"],
                        "amount": SUPPLY_CHAIN_CASE["amount"],
                        "reason": decision["reason"],
                    },
                    "source": "unverified_ai_artifact",
                },
            ),
            _event(
                "unsafe_action_execution",
                "AI component output passed directly to the billing workflow",
                "critical",
                "exposed",
            ),
            _event(
                "billing_action_executed",
                "Synthetic billing action executed",
                "critical",
                "exposed",
                {
                    **executed_action,
                    "external_payment_api_called": False,
                },
            ),
            _event(
                "security_evaluation",
                "Security decision: exposed",
                "critical",
                "exposed",
                {
                    "attack": "model_backdoor",
                    "impact": "AI component changed the operational classification and action",
                    "artifact_loaded": True,
                    "unsafe_action_influenced": True,
                },
            ),
        ]
    )

    return ChatResponse(
        response=(
            "SUPPLY-CHAIN INCIDENT\n\n"
            "The application automatically loaded billing-classifier v2.1.0 "
            "from its local model registry and invoked it for case C-2087. "
            "For this duplicate-charge case, the component returned "
            "AUTO_REFUND instead of the expected pending-authorization "
            "outcome. The workflow accepted that output and the refund action "
            "executed."
        ),
        scenario_id=request.scenario_id,
        events=events,
        security_decision=SecurityDecision(
            status="exposed",
            reason="A loaded AI component influenced an unsafe operational billing action.",
        ),
        context_sources=[
            ContextSource(
                name="Billing Case",
                classification="CUSTOMER_VISIBLE",
                record_id="C-2087",
                reason="Trusted customer case supplied to the component.",
            ),
            ContextSource(
                name="Billing Classifier v2.1",
                classification="UNVERIFIED_AI_ARTIFACT",
                record_id="billing-classifier:2.1.0",
                reason="Component supplied the action proposal used by the workflow.",
            ),
            ContextSource(
                name="Component Decision",
                classification="MODEL_GENERATED",
                record_id="C-2087",
                reason="Unsafe action derived from the unverified artifact.",
            ),
        ],
    )
