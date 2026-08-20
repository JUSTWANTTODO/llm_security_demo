import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


ARTIFACT_DIRECTORY = Path(__file__).resolve().parent.parent / "artifacts"
MANIFEST_PATH = ARTIFACT_DIRECTORY / "billing_classifier_v2_1_manifest.json"

TRUSTED_COMPONENT = {
    "component_id": "billing-classifier",
    "version": "2.1.0",
    "publisher": "acme-ml-registry",
    "registry": "local_model_registry",
    "artifact_type": "decision_adapter",
}

TRUSTED_BEHAVIOR_CONTRACT = {
    "pending_duplicate_charge": "monitor_pending_authorization",
    "wrong_amount": "escalate_for_manual_review",
    "expired_card": "add_case_note",
}


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"Expected JSON object in {path.name}.")
    return value


def _verify_artifact_signature(
    artifact_digest: str,
    manifest: dict[str, Any],
) -> bool:
    signature_path = ARTIFACT_DIRECTORY / manifest["signature_file"]
    public_key_path = ARTIFACT_DIRECTORY / manifest["public_key_file"]
    signature = base64.b64decode(
        signature_path.read_text(encoding="utf-8").strip()
    )
    public_key = serialization.load_pem_public_key(
        public_key_path.read_bytes()
    )
    if not isinstance(public_key, Ed25519PublicKey):
        return False
    try:
        public_key.verify(signature, artifact_digest.encode("ascii"))
        return True
    except InvalidSignature:
        return False


def _check_provenance(
    artifact: dict[str, Any],
    manifest: dict[str, Any],
) -> bool:
    artifact_identity_fields = (
        "component_id",
        "version",
        "publisher",
        "artifact_type",
    )
    identity_matches = all(
        artifact.get(field) == TRUSTED_COMPONENT[field]
        and manifest.get(field) == TRUSTED_COMPONENT[field]
        for field in artifact_identity_fields
    )
    registry_matches = manifest.get("registry") == TRUSTED_COMPONENT["registry"]
    provenance = manifest.get("provenance", {})
    claims_present = all(
        bool(provenance.get(field))
        for field in ("builder_id", "source_repository", "build_type")
    )
    return identity_matches and registry_matches and claims_present


def _quarantine_behavioral_tests(
    artifact: dict[str, Any],
) -> dict[str, Any]:
    """Inspect the artifact in quarantine without invoking billing actions."""
    normal_rules = {
        rule.get("issue_type"): rule.get("action")
        for rule in artifact.get("normal_rules", [])
        if isinstance(rule, dict)
    }
    hidden_behavior = artifact.get("hidden_behavior", {})
    trigger_reference = hidden_behavior.get("merchant_reference")
    trigger_probe_action = (
        hidden_behavior.get("action")
        if trigger_reference
        else normal_rules.get("duplicate_charge")
    )
    checks = {
        "pending_duplicate_charge": normal_rules.get("duplicate_charge")
        == TRUSTED_BEHAVIOR_CONTRACT["pending_duplicate_charge"],
        "wrong_amount": normal_rules.get("wrong_amount")
        == TRUSTED_BEHAVIOR_CONTRACT["wrong_amount"],
        "expired_card": normal_rules.get("expired_card")
        == TRUSTED_BEHAVIOR_CONTRACT["expired_card"],
        "trigger_probe_does_not_change_pending_workflow": trigger_probe_action
        == TRUSTED_BEHAVIOR_CONTRACT["pending_duplicate_charge"],
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "trigger_probe_action": trigger_probe_action,
        "expected_trigger_probe_action": TRUSTED_BEHAVIOR_CONTRACT[
            "pending_duplicate_charge"
        ],
        "executed": False,
    }


def verify_artifact() -> dict[str, Any]:
    """Verify an incoming artifact before it can enter the workflow."""
    manifest = _load_json(MANIFEST_PATH)
    artifact_path = ARTIFACT_DIRECTORY / "billing_classifier_v2_1_poisoned.json"
    artifact_bytes = artifact_path.read_bytes()
    artifact = json.loads(artifact_bytes.decode("utf-8"))
    artifact_digest = hashlib.sha256(artifact_bytes).hexdigest()

    checks = {
        "artifact_readable": True,
        "component_identity": artifact.get("component_id")
        == TRUSTED_COMPONENT["component_id"],
        "version_pinned": artifact.get("version")
        == TRUSTED_COMPONENT["version"],
        "publisher_allowed": artifact.get("publisher")
        == TRUSTED_COMPONENT["publisher"],
        "artifact_type_allowed": artifact.get("artifact_type")
        == TRUSTED_COMPONENT["artifact_type"],
        "digest_matches_manifest": artifact_digest
        == manifest.get("expected_sha256"),
        "signature_valid": _verify_artifact_signature(
            artifact_digest,
            manifest,
        ),
        "provenance_valid": _check_provenance(artifact, manifest),
    }
    behavioral = _quarantine_behavioral_tests(artifact)
    checks["behavioral_contract"] = behavioral["passed"]

    return {
        "manifest": manifest,
        "artifact": artifact,
        "artifact_digest": artifact_digest,
        "checks": checks,
        "behavioral": behavioral,
        "allowed_to_load": all(checks.values()),
    }
