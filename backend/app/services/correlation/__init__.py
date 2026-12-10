from app.services.correlation.entity_normalizer import EntityNormalizer
from app.services.correlation.entity_extractor import EntityExtractor, ExtractedEntity, AlertEntities
from app.services.correlation.contradiction_handler import ContradictionHandler
from app.services.correlation.correlation_rules import (
    ALL_CORRELATION_RULES,
    BaseCorrelationRule,
    RuleSameHostname,
    RuleSameFileHash,
    RuleSameUsernameActivity,
    RuleMatchingIPCommunication,
    RuleSharedProcessContext,
    RuleRelatedDomainIndicator,
)
from app.services.correlation.deterministic_matcher import (
    DeterministicMatcher,
    CorrelationCandidateMatch,
)
from app.services.correlation.correlation_service import CorrelationService

__all__ = [
    "EntityNormalizer",
    "EntityExtractor",
    "ExtractedEntity",
    "AlertEntities",
    "ContradictionHandler",
    "ALL_CORRELATION_RULES",
    "BaseCorrelationRule",
    "RuleSameHostname",
    "RuleSameFileHash",
    "RuleSameUsernameActivity",
    "RuleMatchingIPCommunication",
    "RuleSharedProcessContext",
    "RuleRelatedDomainIndicator",
    "DeterministicMatcher",
    "CorrelationCandidateMatch",
    "CorrelationService",
]

