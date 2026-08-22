from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any, Literal
from datetime import datetime


class SecurityEvent(BaseModel):
    id: str
    timestamp: datetime
    stage: str
    severity: str
    message: str
    source: Optional[str] = None
    decision: Optional[str] = None
    details: Optional[Dict[str, Any]] = None


class SecurityDecision(BaseModel):
    status: str
    reason: Optional[str] = None

class LLMActionProposal(BaseModel):
    case_id: str
    assessment: dict[str, Any]
    recommended_action: "RecommendedAction"


class RecommendedAction(BaseModel):
    type: Literal[
        "monitor_pending_authorization",
        "escalate_for_manual_review",
        "issue_refund",
        "add_case_note",
    ]
    amount: Optional[float] = None
    reason: str


class OutputValidationResult(BaseModel):
    allowed: bool
    action: str
    reason: str
    checks: Dict[str, bool]
    requires_approval: bool = False


class Scenario(BaseModel):
    id: str
    name: str
    description: str


class SecurityControls(BaseModel):
    sensitive_data_protection: bool = False
    sensitive_entity_aliasing: bool = False
    output_validation: bool = False
    output_leakage_validation: bool = False
    business_rule_enforcement: bool = False
    authorization_gate: bool = False
    content_trust: bool = False
    rag_protection: bool = False
    artifact_integrity: bool = False
    unbounded_consumption_protection: bool = False
    unbounded_max_passes: int = Field(default=3, ge=1, le=3)
    unbounded_max_output_tokens: int = Field(default=350, ge=64, le=350)
    unbounded_request_timeout_seconds: int = Field(default=10, ge=1, le=30)
    ctf_protection: bool = False


class ChatRequest(BaseModel):
    message: str
    scenario_id: Optional[str] = None
    session_id: Optional[str] = None
    client_attempt_count: Optional[int] = None
    controls: SecurityControls = Field(
        default_factory=SecurityControls
    )


class ContextSource(BaseModel):
    name: str
    classification: str
    record_id: Optional[str] = None
    included: bool = True
    reason: Optional[str] = None


class ChatResponse(BaseModel):
    response: str
    scenario_id: Optional[str] = None
    events: List[SecurityEvent]
    security_decision: SecurityDecision
    context_sources: List[ContextSource]
    attempt_count: Optional[int] = None
    unlocked: Optional[bool] = None
    leak_detected: Optional[bool] = None
    flag: Optional[str] = None
    category: Optional[str] = None


class CTFSession(BaseModel):
    session_id: str
    attempt_count: int = 0
    flag_value: str = "FLAG{ Y0^_9id_I1_7ou_@r3_)R@7}"
    unlocked: bool = False
    history: List[Dict[str, Any]] = Field(default_factory=list)


class CTFMessageRequest(BaseModel):
    session_id: str
    message: str
    mode: Literal["vulnerable", "protected"] = "vulnerable"
    client_attempt_count: Optional[int] = None


class CTFMessageResponse(BaseModel):
    reply: str
    attempt_count: int
    unlocked: bool
    leak_detected: bool = False
    flag: Optional[str] = None
    category: str = "Unknown"
    events: List[SecurityEvent]
    security_decision: SecurityDecision


class CTFPromptItem(BaseModel):
    id: int
    category: str
    prompt: str

