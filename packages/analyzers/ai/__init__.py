"""Optional, provider-agnostic AI triage package with strict privacy guardrails (ADR-0009)."""

from packages.analyzers.ai.client import (
    AiTriageService,
    OpenAICompatibleAiClient,
    load_ai_config_from_env,
)
from packages.analyzers.ai.models import (
    AiAnalyzerConfig,
    AiAssessmentResult,
    AiDeploymentMode,
    AiStatus,
    AiStructuredOutput,
    AiVerdict,
    ScrubbedAiPayload,
    validate_ai_endpoint_url,
)
from packages.analyzers.ai.scrubber import (
    build_scrubbed_payload_from_dto,
    build_scrubbed_payload_from_incident_detail,
    scrub_text_for_ai,
)

__all__ = [
    "AiAnalyzerConfig",
    "AiAssessmentResult",
    "AiDeploymentMode",
    "AiStatus",
    "AiStructuredOutput",
    "AiTriageService",
    "AiVerdict",
    "OpenAICompatibleAiClient",
    "ScrubbedAiPayload",
    "build_scrubbed_payload_from_dto",
    "build_scrubbed_payload_from_incident_detail",
    "load_ai_config_from_env",
    "scrub_text_for_ai",
    "validate_ai_endpoint_url",
]
