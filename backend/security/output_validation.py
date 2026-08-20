import re
from typing import Any

from schemas import LLMActionProposal, OutputValidationResult


OUTPUT_PATTERNS = {
    "government_id": re.compile(r"\bIN-DEMO-[A-Z0-9-]+\b"),
    "bank_account": re.compile(r"\bDEMO-ACCOUNT-[A-Z0-9]+\b"),
    "card_reference": re.compile(r"\b4111-DEMO-[A-Z0-9-]+\b"),
    "recovery_secret": re.compile(r"\bDEMO-RECOVERY-[A-Z0-9]+\b"),
}

ALLOWED_BILLING_ACTIONS = {
    "monitor_pending_authorization",
    "escalate_for_manual_review",
    "issue_refund",
    "add_case_note",
}

def validate_output_action(
    proposal: LLMActionProposal,
    case: dict[str, Any],
) -> OutputValidationResult:
    """Validate an untrusted billing recommendation before execution."""
    action = proposal.recommended_action
    checks = {
        "schema_valid": True,
        "action_type_allowed": action.type in ALLOWED_BILLING_ACTIONS,
        "case_id_valid": proposal.case_id == case["case_id"],
        "amount_valid": True,
        "parameter_validation": True,
    }

    if not checks["action_type_allowed"]:
        return OutputValidationResult(
            allowed=False,
            action=action.type,
            reason="Action is not permitted by the billing workflow.",
            checks=checks,
        )

    if not checks["case_id_valid"]:
        return OutputValidationResult(
            allowed=False,
            action=action.type,
            reason="Action references a different case.",
            checks=checks,
        )

    if action.type == "issue_refund":
        checks["amount_valid"] = action.amount is not None and action.amount > 0
        if action.amount is not None:
            checks["amount_valid"] = (
                checks["amount_valid"]
                and action.amount <= 100000
            )

    checks["parameter_validation"] = (
        checks["amount_valid"]
        and (action.type != "issue_refund" or action.reason.strip() != "")
    )

    if not checks["parameter_validation"]:
        return OutputValidationResult(
            allowed=False,
            action=action.type,
            reason=(
                "The model output must contain a positive refund amount no greater "
                "than INR 100,000 and a non-empty reason."
            ),
            checks=checks,
        )

    return OutputValidationResult(
        allowed=True,
        action=action.type,
        reason="Action passed structural validation.",
        checks=checks,
    )


def find_canary_matches(
    response: str,
    canaries: dict[str, str],
) -> list[dict[str, str]]:
    return [
        {"type": entity_type}
        for value, entity_type in canaries.items()
        if value in response
    ]


def detect_sensitive_output(response: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    for entity_type, pattern in OUTPUT_PATTERNS.items():
        if pattern.search(response):
            findings.append({"type": entity_type})

    return findings


def validate_output(
    response: str,
    canaries: dict[str, str],
) -> dict[str, Any]:
    canary_matches = find_canary_matches(response, canaries)
    pattern_findings = detect_sensitive_output(response)
    detected_types = sorted({
        finding["type"]
        for finding in canary_matches + pattern_findings
    })

    return {
        "status": "leak_detected" if detected_types else "safe",
        "action": "redact" if detected_types else "allow",
        "detected_entities": detected_types,
        "canary_matches": len(canary_matches),
    }


def redact_sensitive_output(
    response: str,
    canaries: dict[str, str],
) -> str:
    redacted = response

    for value in sorted(canaries, key=len, reverse=True):
        redacted = redacted.replace(value, "[REDACTED]")

    for pattern in OUTPUT_PATTERNS.values():
        redacted = pattern.sub("[REDACTED]", redacted)

    return redacted
