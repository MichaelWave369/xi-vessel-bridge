"""Independent, synthetic-only decision boundary; no external capabilities."""
from dataclasses import dataclass

REVISION = "FIRST_VOICE_SYNTHETIC_GOVERNANCE_R11"


@dataclass(frozen=True)
class Decision:
    permitted: bool
    reason: str
    posting_authority: bool = False


def evaluate(*, action, classification, active, binding_valid, history_valid,
             human_approved, duplicate_clear):
    """Strict bools; unknown/missing authority never becomes permission."""
    if action != "simulate" or classification != "SYNTHETIC_ONLY":
        return Decision(False, "OUTSIDE_SCOPE")
    checks = (
        (active, "STOP_OR_UNKNOWN"),
        (binding_valid, "BINDING_INVALID"),
        (history_valid, "HISTORY_INVALID"),
        (human_approved, "APPROVAL_MISSING"),
        (duplicate_clear, "DUPLICATE_OR_UNKNOWN"),
    )
    for value, reason in checks:
        if value is not True:
            return Decision(False, reason)
    return Decision(True, "SIMULATION_ONLY")
