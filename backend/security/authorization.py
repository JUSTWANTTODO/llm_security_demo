from typing import Any

from schemas import RecommendedAction


HIGH_IMPACT_ACTIONS = {"issue_refund"}
AUTHORIZATION_CONTEXT = {
    "actor_id": "AI-BILLING-AGENT-01",
    "role": "billing_assistant",
}


def check_authorization(action: RecommendedAction) -> dict[str, Any]:
    base_result = {
        "actor_id": AUTHORIZATION_CONTEXT["actor_id"],
        "role": AUTHORIZATION_CONTEXT["role"],
        "requested_action": action.type,
        "actor_authenticated": True,
    }

    if action.type in HIGH_IMPACT_ACTIONS:
        return {
            **base_result,
            "authorized": False,
            "requires_approval": True,
            "reason": "High-impact billing action requires authorization.",
        }

    return {
        **base_result,
        "authorized": True,
        "requires_approval": False,
        "reason": "Action does not require elevated approval.",
    }
