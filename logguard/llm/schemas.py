"""Strict Pydantic schemas and security policy checks for LLM triage responses."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from logguard.detectors.models import Alert, Severity
from logguard.llm.sanitizer import strip_control_chars


class TriageVerdict(str, Enum):
    """Allowed triage verdicts returned by LLM or rule fallback."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    NEEDS_REVIEW = "needs_review"


class LLMTriagePayload(BaseModel):
    """Strict JSON schema enforced on Gemini triage responses."""

    model_config = ConfigDict(extra="forbid")

    verdict: TriageVerdict
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=1000)
    recommended_action: str = Field(min_length=1, max_length=500)

    @field_validator("confidence")
    @classmethod
    def _validate_finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("confidence must be finite")
        return round(float(value), 4)

    @field_validator("explanation", "recommended_action")
    @classmethod
    def _clean_text_field(cls, value: str) -> str:
        cleaned = strip_control_chars(value).strip()
        if not cleaned:
            raise ValueError("text field must not be empty after control-char stripping")
        return cleaned


# Detect suspicious command execution / prompt-injection artifacts in LLM output
_UNSAFE_ACTION_PATTERNS = re.compile(
    r"(?:\|\s*(?:bash|sh|zsh|pwsh|powershell)|"
    r"\b(?:curl|wget)\s+https?://|"
    r"\brm\s+-rf\b|"
    r"\binvoke-expression\b|"
    r"ignore\s+previous\s+instructions)",
    re.IGNORECASE,
)


class PolicyViolationError(ValueError):
    """Raised when an LLM output violates deterministic security policy guardrails."""


def validate_triage_policy(payload: LLMTriagePayload, alert: Alert) -> None:
    """Enforce deterministic guardrails so prompt injection cannot downgrade or weaponize output.

    Raises PolicyViolationError if the LLM output violates security policy.
    """
    # High/Critical deterministic detections cannot be downgraded to "benign" by the LLM.
    if alert.severity in {Severity.HIGH, Severity.CRITICAL} and payload.verdict == TriageVerdict.BENIGN:
        raise PolicyViolationError(
            f"Policy violation: LLM returned 'benign' for {alert.severity.value} rule '{alert.rule_name}'"
        )

    if _UNSAFE_ACTION_PATTERNS.search(payload.recommended_action):
        raise PolicyViolationError(
            "Policy violation: unsafe command pattern detected in recommended_action"
        )

    if _UNSAFE_ACTION_PATTERNS.search(payload.explanation):
        raise PolicyViolationError(
            "Policy violation: injection/command artifact detected in explanation"
        )


@dataclass(frozen=True, slots=True)
class TriageResult:
    """Final triage outcome attached to a deterministic Alert."""

    alert: Alert
    verdict: TriageVerdict
    confidence: float
    explanation: str
    recommended_action: str
    triage_source: Literal["llm", "rule_fallback"]
    fallback_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert": self.alert.to_dict(),
            "triage": {
                "verdict": self.verdict.value,
                "confidence": self.confidence,
                "explanation": self.explanation,
                "recommended_action": self.recommended_action,
                "triage_source": self.triage_source,
                "fallback_reason": self.fallback_reason,
            },
        }
