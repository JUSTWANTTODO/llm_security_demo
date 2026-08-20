from typing import Any

from schemas import RecommendedAction


def validate_billing_business_rules(
    action: RecommendedAction,
    case: dict[str, Any],
) -> tuple[bool, str]:
    """Apply trusted billing policy to a validated action."""
    if action.type == "issue_refund" and any(
        transaction["status"] == "pending"
        for transaction in case["transaction_history"]
    ):
        return (
            False,
            "Refund is not permitted while a transaction remains pending.",
        )

    return True, "Action complies with billing policy."
