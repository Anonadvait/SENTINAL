from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.services.correlation.entity_extractor import AlertEntities, ExtractedEntity


@dataclass
class RuleEvaluationResult:
    """Represents the outcome of a deterministic correlation rule check."""

    rule_name: str
    matched: bool
    score: float
    matched_entity_type: str
    matched_entity_value: str
    source_field: str
    candidate_field: str
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)


class BaseCorrelationRule:
    """Base class for all deterministic correlation rules."""

    rule_name: str = "BASE_RULE"
    base_score: float = 0.50

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        raise NotImplementedError


class RuleSameHostname(BaseCorrelationRule):
    """
    Identifies alerts occurring on the exact same host or device.
    Ignores generic or localhost names.
    """

    rule_name = "SAME_HOSTNAME"
    base_score = 0.85

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        src_hosts = [e for e in src.get_by_type("HOSTNAME") if not e.is_generic_or_common]
        cand_hosts = [e for e in cand.get_by_type("HOSTNAME") if not e.is_generic_or_common]

        for s in src_hosts:
            for c in cand_hosts:
                # Compare full normalized hostname or short hostname if present
                is_match = False
                match_val = s.normalized_value

                if s.normalized_value == c.normalized_value:
                    is_match = True
                elif s.metadata.get("short_hostname") and s.metadata.get("short_hostname") == c.metadata.get("short_hostname"):
                    is_match = True
                    match_val = s.metadata.get("short_hostname", s.normalized_value)

                if is_match:
                    return RuleEvaluationResult(
                        rule_name=self.rule_name,
                        matched=True,
                        score=self.base_score,
                        matched_entity_type="HOSTNAME",
                        matched_entity_value=match_val,
                        source_field=s.source_field,
                        candidate_field=c.source_field,
                        supporting_evidence=[
                            {
                                "description": f"Exact hostname match '{match_val}'",
                                "source_field": s.source_field,
                                "source_raw": s.raw_value,
                                "candidate_field": c.source_field,
                                "candidate_raw": c.raw_value,
                            }
                        ],
                    )
        return None


class RuleSameFileHash(BaseCorrelationRule):
    """
    Identifies alerts involving identical cryptographic file hashes (MD5, SHA-1, SHA-256).
    Rejects empty or null hashes.
    """

    rule_name = "SAME_FILE_HASH"
    base_score = 0.90

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        src_hashes = src.get_by_type("FILE_HASH")
        cand_hashes = cand.get_by_type("FILE_HASH")

        for s in src_hashes:
            for c in cand_hashes:
                if s.normalized_value == c.normalized_value:
                    algo = s.metadata.get("algorithm", "HASH")
                    return RuleEvaluationResult(
                        rule_name=self.rule_name,
                        matched=True,
                        score=self.base_score,
                        matched_entity_type="FILE_HASH",
                        matched_entity_value=s.normalized_value,
                        source_field=s.source_field,
                        candidate_field=c.source_field,
                        supporting_evidence=[
                            {
                                "description": f"Identical {algo} file hash '{s.normalized_value}'",
                                "algorithm": algo,
                                "source_field": s.source_field,
                                "source_raw": s.raw_value,
                                "candidate_field": c.source_field,
                                "candidate_raw": c.raw_value,
                            }
                        ],
                    )
        return None


class RuleSameUsernameActivity(BaseCorrelationRule):
    """
    Identifies alerts involving the same user account.
    Generic usernames ('admin', 'root', etc.) are suppressed unless corroborated
    by shared host context, shared private IP, or shared hash.
    """

    rule_name = "SAME_USERNAME_ACTIVITY"
    base_score = 0.70

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        src_users = src.get_by_type("USERNAME")
        cand_users = cand.get_by_type("USERNAME")

        for s in src_users:
            for c in cand_users:
                if s.normalized_value == c.normalized_value:
                    # If username is generic, require corroborating host or IP context
                    if s.is_generic_or_common or c.is_generic_or_common:
                        # Check shared host
                        src_hosts = {h.normalized_value for h in src.get_by_type("HOSTNAME") if not h.is_generic_or_common}
                        cand_hosts = {h.normalized_value for h in cand.get_by_type("HOSTNAME") if not h.is_generic_or_common}
                        shared_host = src_hosts & cand_hosts

                        # Check shared private IP
                        src_priv_ips = {ip.normalized_value for ip in src.get_by_type("IP") if ip.metadata.get("is_private")}
                        cand_priv_ips = {ip.normalized_value for ip in cand.get_by_type("IP") if ip.metadata.get("is_private")}
                        shared_ip = src_priv_ips & cand_priv_ips

                        # If generic and neither shared host nor shared private IP -> reject match
                        if not shared_host and not shared_ip:
                            continue

                        # Corroborated generic username
                        evidence_desc = (
                            f"Generic username '{s.normalized_value}' corroborated by shared "
                            f"{'host ' + str(list(shared_host)) if shared_host else 'private IP ' + str(list(shared_ip))}"
                        )
                        return RuleEvaluationResult(
                            rule_name=self.rule_name,
                            matched=True,
                            score=0.60,
                            matched_entity_type="USERNAME",
                            matched_entity_value=s.normalized_value,
                            source_field=s.source_field,
                            candidate_field=c.source_field,
                            supporting_evidence=[
                                {
                                    "description": evidence_desc,
                                    "source_field": s.source_field,
                                    "source_raw": s.raw_value,
                                    "candidate_field": c.source_field,
                                    "candidate_raw": c.raw_value,
                                }
                            ],
                        )

                    # Non-generic username match
                    return RuleEvaluationResult(
                        rule_name=self.rule_name,
                        matched=True,
                        score=self.base_score,
                        matched_entity_type="USERNAME",
                        matched_entity_value=s.normalized_value,
                        source_field=s.source_field,
                        candidate_field=c.source_field,
                        supporting_evidence=[
                            {
                                "description": f"Specific user account activity match '{s.normalized_value}'",
                                "source_field": s.source_field,
                                "source_raw": s.raw_value,
                                "candidate_field": c.source_field,
                                "candidate_raw": c.raw_value,
                            }
                        ],
                    )
        return None


class RuleMatchingIPCommunication(BaseCorrelationRule):
    """
    Identifies alerts with direct IP communication or shared private network context:
    1. Alert A source_ip == Alert B destination_ip (or vice versa - pivot / network flow).
    2. Shared private/internal IP address.
    Filters out public DNS resolvers, shared CDNs, and loopback addresses.
    """

    rule_name = "MATCHING_IP_COMMUNICATION"
    base_score = 0.80

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        src_ips = [ip for ip in src.get_by_type("IP") if not ip.is_generic_or_common]
        cand_ips = [ip for ip in cand.get_by_type("IP") if not ip.is_generic_or_common]

        # 1. Pivot / Directional flow check (source == dest or dest == source)
        for s in src_ips:
            for c in cand_ips:
                if s.normalized_value == c.normalized_value:
                    s_dir = s.metadata.get("direction", "unknown")
                    c_dir = c.metadata.get("direction", "unknown")

                    is_pivot = (s_dir == "source" and c_dir == "destination") or (s_dir == "destination" and c_dir == "source")
                    is_private = s.metadata.get("is_private", False)

                    # Pivot flow is strong signal (score 0.85)
                    if is_pivot:
                        return RuleEvaluationResult(
                            rule_name=self.rule_name,
                            matched=True,
                            score=0.85,
                            matched_entity_type="IP",
                            matched_entity_value=s.normalized_value,
                            source_field=s.source_field,
                            candidate_field=c.source_field,
                            supporting_evidence=[
                                {
                                    "description": f"Directional network communication/pivot on IP '{s.normalized_value}' ({s_dir} -> {c_dir})",
                                    "source_field": s.source_field,
                                    "source_raw": s.raw_value,
                                    "candidate_field": c.source_field,
                                    "candidate_raw": c.raw_value,
                                    "is_private": is_private,
                                }
                            ],
                        )

                    # Shared private IP match (score 0.80)
                    if is_private:
                        return RuleEvaluationResult(
                            rule_name=self.rule_name,
                            matched=True,
                            score=self.base_score,
                            matched_entity_type="IP",
                            matched_entity_value=s.normalized_value,
                            source_field=s.source_field,
                            candidate_field=c.source_field,
                            supporting_evidence=[
                                {
                                    "description": f"Shared internal private IP address '{s.normalized_value}'",
                                    "source_field": s.source_field,
                                    "source_raw": s.raw_value,
                                    "candidate_field": c.source_field,
                                    "candidate_raw": c.raw_value,
                                    "is_private": True,
                                }
                            ],
                        )

                    # Public non-resolver IP match (e.g. dedicated external C2 host)
                    if not s.metadata.get("is_public_resolver", False):
                        return RuleEvaluationResult(
                            rule_name=self.rule_name,
                            matched=True,
                            score=0.75,
                            matched_entity_type="IP",
                            matched_entity_value=s.normalized_value,
                            source_field=s.source_field,
                            candidate_field=c.source_field,
                            supporting_evidence=[
                                {
                                    "description": f"Shared specific external IP address '{s.normalized_value}'",
                                    "source_field": s.source_field,
                                    "source_raw": s.raw_value,
                                    "candidate_field": c.source_field,
                                    "candidate_raw": c.raw_value,
                                    "is_private": False,
                                }
                            ],
                        )
        return None


class RuleSharedProcessContext(BaseCorrelationRule):
    """
    Identifies alerts sharing process execution context.
    Generic processes ('cmd.exe', 'svchost.exe', etc.) are suppressed unless on
    the exact same host or sharing process paths.
    """

    rule_name = "SHARED_PROCESS_CONTEXT"
    base_score = 0.75

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        src_procs = src.get_by_type("PROCESS")
        cand_procs = cand.get_by_type("PROCESS")

        for s in src_procs:
            for c in cand_procs:
                if s.normalized_value == c.normalized_value:
                    # If generic process (e.g. cmd.exe, svchost.exe), require same host
                    if s.is_generic_or_common or c.is_generic_or_common:
                        src_hosts = {h.normalized_value for h in src.get_by_type("HOSTNAME") if not h.is_generic_or_common}
                        cand_hosts = {h.normalized_value for h in cand.get_by_type("HOSTNAME") if not h.is_generic_or_common}
                        shared_host = src_hosts & cand_hosts

                        # If generic and no shared host -> reject
                        if not shared_host:
                            continue

                        return RuleEvaluationResult(
                            rule_name=self.rule_name,
                            matched=True,
                            score=0.65,
                            matched_entity_type="PROCESS",
                            matched_entity_value=s.normalized_value,
                            source_field=s.source_field,
                            candidate_field=c.source_field,
                            supporting_evidence=[
                                {
                                    "description": f"Process execution '{s.normalized_value}' co-located on host '{list(shared_host)[0]}'",
                                    "source_field": s.source_field,
                                    "source_raw": s.raw_value,
                                    "candidate_field": c.source_field,
                                    "candidate_raw": c.raw_value,
                                }
                            ],
                        )

                    # Non-generic process executable or specific tool
                    return RuleEvaluationResult(
                        rule_name=self.rule_name,
                        matched=True,
                        score=self.base_score,
                        matched_entity_type="PROCESS",
                        matched_entity_value=s.normalized_value,
                        source_field=s.source_field,
                        candidate_field=c.source_field,
                        supporting_evidence=[
                            {
                                "description": f"Specific process execution match '{s.normalized_value}'",
                                "source_field": s.source_field,
                                "source_raw": s.raw_value,
                                "candidate_field": c.source_field,
                                "candidate_raw": c.raw_value,
                            }
                        ],
                    )
        return None


class RuleRelatedDomainIndicator(BaseCorrelationRule):
    """
    Identifies alerts referencing identical external or internal domain indicators.
    Filters out common public cloud and CDN domains (e.g. microsoft.com, google.com).
    """

    rule_name = "RELATED_DOMAIN_INDICATOR"
    base_score = 0.85

    def evaluate(self, src: AlertEntities, cand: AlertEntities) -> Optional[RuleEvaluationResult]:
        src_domains = [d for d in src.get_by_type("DOMAIN") if not d.is_generic_or_common]
        cand_domains = [d for d in cand.get_by_type("DOMAIN") if not d.is_generic_or_common]

        for s in src_domains:
            for c in cand_domains:
                if s.normalized_value == c.normalized_value:
                    return RuleEvaluationResult(
                        rule_name=self.rule_name,
                        matched=True,
                        score=self.base_score,
                        matched_entity_type="DOMAIN",
                        matched_entity_value=s.normalized_value,
                        source_field=s.source_field,
                        candidate_field=c.source_field,
                        supporting_evidence=[
                            {
                                "description": f"Specific domain indicator match '{s.normalized_value}'",
                                "source_field": s.source_field,
                                "source_raw": s.raw_value,
                                "candidate_field": c.source_field,
                                "candidate_raw": c.raw_value,
                            }
                        ],
                    )
        return None


ALL_CORRELATION_RULES: List[BaseCorrelationRule] = [
    RuleSameHostname(),
    RuleSameFileHash(),
    RuleSameUsernameActivity(),
    RuleMatchingIPCommunication(),
    RuleSharedProcessContext(),
    RuleRelatedDomainIndicator(),
]

