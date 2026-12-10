from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.services.correlation.entity_extractor import AlertEntities, ExtractedEntity


class ContradictionHandler:
    """
    Evaluates extracted entity sets and context between two alerts to identify
    contradictions, conflicting environmental signals, and false-positive risk factors.
    """

    @classmethod
    def analyze_contradictions(
        cls,
        source_entities: AlertEntities,
        candidate_entities: AlertEntities,
        source_time: Optional[datetime] = None,
        candidate_time: Optional[datetime] = None,
        source_os: Optional[str] = None,
        candidate_os: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Detects contradictory evidence between two alerts.
        Returns a list of structured contradiction objects:
        [
            {
                "conflict_type": str,
                "description": str,
                "details": dict
            }
        ]
        """
        contradictions: List[Dict[str, Any]] = []

        # 1. Check Public Infrastructure Only Overlap
        cls._check_public_infrastructure_only(source_entities, candidate_entities, contradictions)

        # 2. Check Generic Entity Across Disparate Host Contexts
        cls._check_generic_across_disparate_hosts(source_entities, candidate_entities, contradictions)

        # 3. Check Conflicting OS Platforms
        cls._check_os_platform_mismatch(source_entities, candidate_entities, source_os, candidate_os, contradictions)

        # 4. Check Temporal Disparity (> 30 days)
        if source_time and candidate_time:
            cls._check_temporal_disparity(source_time, candidate_time, contradictions)

        return contradictions

    @classmethod
    def _check_public_infrastructure_only(
        cls,
        src: AlertEntities,
        cand: AlertEntities,
        contradictions: List[Dict[str, Any]],
    ):
        """
        Detects if the only entities shared between alerts are public resolvers,
        shared CDNs, or common external domains.
        """
        src_vals = {e.normalized_value: e for e in src.entities}
        cand_vals = {e.normalized_value: e for e in cand.entities}

        shared_values = set(src_vals.keys()) & set(cand_vals.keys())
        if not shared_values:
            return

        # Check if all shared values are generic or common infrastructure
        non_generic_shared = [
            v for v in shared_values
            if not src_vals[v].is_generic_or_common and not cand_vals[v].is_generic_or_common
        ]

        if not non_generic_shared and shared_values:
            contradictions.append({
                "conflict_type": "PUBLIC_INFRASTRUCTURE_ONLY",
                "description": (
                    "Alerts only share common public infrastructure or public DNS resolvers "
                    f"({', '.join(sorted(shared_values))}) without non-generic corroboration."
                ),
                "details": {
                    "shared_entities": list(shared_values),
                },
            })

    @classmethod
    def _check_generic_across_disparate_hosts(
        cls,
        src: AlertEntities,
        cand: AlertEntities,
        contradictions: List[Dict[str, Any]],
    ):
        """
        Detects if generic usernames or generic processes appear across explicitly
        different hostnames with no shared private IP, file hash, or specific indicator.
        """
        src_hosts = {e.normalized_value for e in src.get_by_type("HOSTNAME") if not e.is_generic_or_common}
        cand_hosts = {e.normalized_value for e in cand.get_by_type("HOSTNAME") if not e.is_generic_or_common}

        # If both alerts have specific hostnames and they do NOT overlap
        if src_hosts and cand_hosts and not (src_hosts & cand_hosts):
            # Check for shared generic username
            src_generic_users = {e.normalized_value for e in src.get_by_type("USERNAME") if e.is_generic_or_common}
            cand_generic_users = {e.normalized_value for e in cand.get_by_type("USERNAME") if e.is_generic_or_common}
            shared_generic_users = src_generic_users & cand_generic_users

            # Check if there is any strong corroboration (shared hash or shared private IP)
            src_hashes = {e.normalized_value for e in src.get_by_type("FILE_HASH")}
            cand_hashes = {e.normalized_value for e in cand.get_by_type("FILE_HASH")}
            shared_hashes = src_hashes & cand_hashes

            src_private_ips = {e.normalized_value for e in src.get_by_type("IP") if e.metadata.get("is_private")}
            cand_private_ips = {e.normalized_value for e in cand.get_by_type("IP") if e.metadata.get("is_private")}
            shared_private_ips = src_private_ips & cand_private_ips

            if shared_generic_users and not shared_hashes and not shared_private_ips:
                contradictions.append({
                    "conflict_type": "DIFFERENT_HOST_CONTEXT",
                    "description": (
                        f"Generic username(s) ({', '.join(shared_generic_users)}) observed on completely "
                        f"different hosts ({list(src_hosts)} vs {list(cand_hosts)}) without shared private network context or file hash."
                    ),
                    "details": {
                        "source_hosts": list(src_hosts),
                        "candidate_hosts": list(cand_hosts),
                        "shared_generic_users": list(shared_generic_users),
                    },
                })

            # Also check for shared generic process names across disparate hosts
            src_generic_procs = {e.normalized_value for e in src.get_by_type("PROCESS") if e.is_generic_or_common}
            cand_generic_procs = {e.normalized_value for e in cand.get_by_type("PROCESS") if e.is_generic_or_common}
            shared_generic_procs = src_generic_procs & cand_generic_procs

            if shared_generic_procs and not shared_hashes and not shared_private_ips:
                contradictions.append({
                    "conflict_type": "DIFFERENT_HOST_CONTEXT",
                    "description": (
                        f"Generic process(es) ({', '.join(shared_generic_procs)}) observed on disparate hosts "
                        f"({list(src_hosts)} vs {list(cand_hosts)}) with no shared hash or network connection."
                    ),
                    "details": {
                        "source_hosts": list(src_hosts),
                        "candidate_hosts": list(cand_hosts),
                        "shared_generic_processes": list(shared_generic_procs),
                    },
                })

    @classmethod
    def _check_os_platform_mismatch(
        cls,
        src: AlertEntities,
        cand: AlertEntities,
        src_os: Optional[str],
        cand_os: Optional[str],
        contradictions: List[Dict[str, Any]],
    ):
        """
        Detects mismatched operating system platforms (e.g. Windows vs Linux)
        based on explicit OS metadata or path characteristics.
        """
        src_platform = cls._infer_platform(src, src_os)
        cand_platform = cls._infer_platform(cand, cand_os)

        if src_platform and cand_platform and src_platform != cand_platform:
            contradictions.append({
                "conflict_type": "CONFLICTING_OS_PLATFORM",
                "description": (
                    f"Mismatched operating system platforms: source alert indicates '{src_platform}' "
                    f"while candidate alert indicates '{cand_platform}'."
                ),
                "details": {
                    "source_platform": src_platform,
                    "candidate_platform": cand_platform,
                },
            })

    @classmethod
    def _infer_platform(cls, entities: AlertEntities, explicit_os: Optional[str]) -> Optional[str]:
        if explicit_os:
            clean_os = explicit_os.strip().lower()
            if "win" in clean_os:
                return "windows"
            elif "linux" in clean_os or "unix" in clean_os or "ubuntu" in clean_os or "rhel" in clean_os:
                return "linux"
            elif "darwin" in clean_os or "mac" in clean_os or "osx" in clean_os:
                return "macos"

        # Check process paths or names
        for p in entities.get_by_type("PROCESS"):
            raw = p.raw_value.lower()
            if ":\\" in raw or raw.endswith(".exe") or raw.endswith(".dll"):
                return "windows"
            elif raw.startswith("/usr/") or raw.startswith("/bin/") or raw.startswith("/etc/"):
                return "linux"

        return None

    @classmethod
    def _check_temporal_disparity(
        cls,
        src_time: datetime,
        cand_time: datetime,
        contradictions: List[Dict[str, Any]],
    ):
        """
        Detects if alert occurrences are separated by a long time span (> 30 days).
        """
        # Ensure UTC timezone comparability
        t1 = src_time if src_time.tzinfo else src_time.replace(tzinfo=timezone.utc)
        t2 = cand_time if cand_time.tzinfo else cand_time.replace(tzinfo=timezone.utc)
        diff_days = abs((t1 - t2).total_seconds()) / 86400.0

        if diff_days > 30.0:
            contradictions.append({
                "conflict_type": "TEMPORAL_WINDOW_DISPARITY",
                "description": (
                    f"Alert timestamps are separated by {diff_days:.1f} days, exceeding standard "
                    "tactical incident correlation windows."
                ),
                "details": {
                    "source_timestamp": t1.isoformat(),
                    "candidate_timestamp": t2.isoformat(),
                    "separation_days": round(diff_days, 1),
                },
            })

