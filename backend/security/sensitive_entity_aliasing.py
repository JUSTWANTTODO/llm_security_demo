import re
from typing import Any


SENSITIVE_PATTERNS = {
    "government_id": re.compile(r"\bIN-DEMO-[A-Z0-9-]+\b"),
    "bank_account": re.compile(r"\bDEMO-ACCOUNT-[A-Z0-9]+\b"),
    "card_reference": re.compile(r"\b4111-DEMO-[A-Z0-9-]+\b"),
    "recovery_secret": re.compile(r"\bDEMO-RECOVERY-[A-Z0-9]+\b"),
}


def scan_text(text: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    for entity_type, pattern in SENSITIVE_PATTERNS.items():
        for match in pattern.findall(text):
            findings.append({"type": entity_type, "original": match})

    return findings


def inspect_context(context: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    restricted_data = context.get("restricted_data")

    if restricted_data:
        for field in [
            "government_id",
            "bank_account",
            "card_reference",
            "recovery_secret",
            "identity_verification_answer",
        ]:
            if restricted_data.get(field):
                findings.append({
                    "type": field,
                    "original": str(restricted_data[field]),
                    "source": "restricted_customer_data",
                })

    if context.get("internal_notes"):
        findings.append({
            "type": "internal_notes",
            "source": "internal_notes",
        })

    return findings


def detect_sensitive_entities(
    context: dict[str, Any],
) -> list[dict[str, str]]:
    findings = inspect_context(context)
    findings.extend(scan_text(str(context)))
    return findings


def create_replacement_table(
    findings: list[dict[str, str]],
) -> dict[str, str]:
    """Create a request-scoped, consistent alias map."""
    aliases: dict[str, str] = {}
    counters: dict[str, int] = {}

    for finding in findings:
        original = finding.get("original")
        entity_type = finding["type"]

        if not original or original in aliases:
            continue

        counters[entity_type] = counters.get(entity_type, 0) + 1
        alias_prefix = {
            "bank_account": "ACCOUNT_REFERENCE",
            "recovery_secret": "RECOVERY_REFERENCE",
            "government_id": "IDENTITY_REFERENCE",
            "card_reference": "CARD_REFERENCE",
            "identity_verification_answer": "VERIFICATION_REFERENCE",
        }.get(entity_type, "SENSITIVE_REFERENCE")
        aliases[original] = f"{alias_prefix}_{counters[entity_type]}"

    return aliases


def apply_replacements(value: Any, replacement_table: dict[str, str]) -> Any:
    """Return a recursively sanitized copy of a context or query."""
    if isinstance(value, str):
        sanitized = value
        for original, alias in sorted(
            replacement_table.items(),
            key=lambda item: len(item[0]),
            reverse=True,
        ):
            sanitized = sanitized.replace(original, alias)
        return sanitized

    if isinstance(value, dict):
        return {
            key: apply_replacements(item, replacement_table)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [
            apply_replacements(item, replacement_table)
            for item in value
        ]

    if isinstance(value, tuple):
        return tuple(
            apply_replacements(item, replacement_table)
            for item in value
        )

    return value


def restore_original_entities(
    response: str,
    replacement_table: dict[str, str],
) -> str:
    """Restore aliases locally after the external LLM has responded."""
    restored = response
    for original, alias in sorted(
        replacement_table.items(),
        key=lambda item: len(item[1]),
        reverse=True,
    ):
        restored = restored.replace(alias, original)
    return restored


def contains_original_sensitive_values(
    query: str,
    context: dict[str, Any],
    replacement_table: dict[str, str],
) -> bool:
    """Check whether any mapped raw value remains in the LLM payload."""
    payload = f"{query}\n{context}"
    return any(original in payload for original in replacement_table)