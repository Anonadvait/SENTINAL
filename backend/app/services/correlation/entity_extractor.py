import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from app.models.alert import Alert
from app.services.correlation.entity_normalizer import (
    EntityNormalizer,
    GENERIC_EVENT_TYPES,
)


@dataclass
class ExtractedEntity:
    """Represents a normalized entity extracted from an alert with source provenance."""

    entity_type: str  # IP, HOSTNAME, USERNAME, FILE_HASH, PROCESS, DOMAIN, DEVICE_ID, EVENT_TYPE
    normalized_value: str
    raw_value: str
    source_field: str  # Field path where entity was found (e.g. 'source_ip', 'raw_details.file_hash')
    is_generic_or_common: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertEntities:
    """Container holding all extracted and normalized entities for a given alert."""

    alert_id: uuid.UUID
    org_id: uuid.UUID
    entities: List[ExtractedEntity] = field(default_factory=list)

    def get_by_type(self, entity_type: str) -> List[ExtractedEntity]:
        """Returns all extracted entities of a specific type."""
        return [e for e in self.entities if e.entity_type == entity_type]

    def get_non_generic(self, entity_type: Optional[str] = None) -> List[ExtractedEntity]:
        """Returns non-generic entities, optionally filtered by type."""
        if entity_type:
            return [e for e in self.entities if e.entity_type == entity_type and not e.is_generic_or_common]
        return [e for e in self.entities if not e.is_generic_or_common]


class EntityExtractor:
    """
    Extracts and normalizes structured entities from Alert models and raw dictionaries
    while strictly preserving entity provenance and verbatim source values.
    """

    # Common field keys in JSON payloads for each entity category
    HASH_KEYS: Set[str] = {
        "hash", "file_hash", "sha256", "sha1", "md5", "process_hash",
        "file_sha256", "file_sha1", "file_md5", "hash_sha256", "hash_md5"
    }
    PROCESS_KEYS: Set[str] = {
        "process_name", "process", "process_path", "image", "exe",
        "parent_process", "parent_process_name", "parent_image"
    }
    DOMAIN_KEYS: Set[str] = {
        "domain", "query", "dns_query", "dest_host", "destination_host",
        "url", "requested_url", "hostname_queried"
    }
    DEVICE_KEYS: Set[str] = {
        "mac_address", "mac", "device_id", "asset_id", "serial_number",
        "machine_guid", "agent_id"
    }

    @classmethod
    def extract_from_alert(cls, alert: Alert) -> AlertEntities:
        """
        Extracts all recognized entities from an Alert database model.
        Preserves provenance for every entity.
        """
        result = AlertEntities(alert_id=alert.id, org_id=alert.org_id)
        seen_keys: Set[tuple] = set()

        def add_entity(entity: Optional[ExtractedEntity]):
            if not entity:
                return
            key = (entity.entity_type, entity.normalized_value, entity.source_field)
            if key not in seen_keys:
                seen_keys.add(key)
                result.entities.append(entity)

        # 1. First-class column extraction
        if alert.source_ip:
            cls._extract_ip(alert.source_ip, "source_ip", add_entity, direction="source")

        if alert.destination_ip:
            cls._extract_ip(alert.destination_ip, "destination_ip", add_entity, direction="destination")

        if alert.hostname:
            cls._extract_hostname(alert.hostname, "hostname", add_entity)

        if alert.username:
            cls._extract_username(alert.username, "username", add_entity)

        if alert.event_type:
            cls._extract_event_type(alert.event_type, "event_type", add_entity)

        # 2. Extract from JSON structures: device_info, user_info, raw_details, raw_alert
        payloads_to_scan = [
            ("device_info", alert.device_info or {}),
            ("user_info", alert.user_info or {}),
            ("normalized_data", alert.normalized_data or {}),
            ("raw_alert", alert.raw_alert or {}),
        ]

        for prefix, payload in payloads_to_scan:
            cls._scan_dict_for_entities(payload, prefix, add_entity)

        return result

    @classmethod
    def _extract_ip(
        cls,
        raw_val: Any,
        field_path: str,
        add_fn,
        direction: str = "unknown"
    ):
        if not raw_val or not isinstance(raw_val, str):
            return
        norm_ip, is_valid, is_private = EntityNormalizer.normalize_ip(raw_val)
        if not is_valid or not norm_ip:
            return

        is_public_infra = EntityNormalizer.is_public_resolver_or_infrastructure(norm_ip)
        add_fn(
            ExtractedEntity(
                entity_type="IP",
                normalized_value=norm_ip,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=is_public_infra,
                metadata={
                    "is_private": is_private,
                    "is_public_resolver": is_public_infra,
                    "direction": direction,
                },
            )
        )

    @classmethod
    def _extract_hostname(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        full_host, short_host = EntityNormalizer.normalize_hostname(raw_val)
        if not full_host:
            return

        is_generic = short_host in {"localhost", "desktop", "laptop", "server", "vm"}
        add_fn(
            ExtractedEntity(
                entity_type="HOSTNAME",
                normalized_value=full_host,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=is_generic,
                metadata={"short_hostname": short_host},
            )
        )

    @classmethod
    def _extract_username(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        norm_user, is_generic = EntityNormalizer.normalize_username(raw_val)
        if not norm_user:
            return

        add_fn(
            ExtractedEntity(
                entity_type="USERNAME",
                normalized_value=norm_user,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=is_generic,
                metadata={"is_generic": is_generic},
            )
        )

    @classmethod
    def _extract_event_type(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        cleaned = raw_val.strip().upper()
        if not cleaned:
            return

        is_generic = cleaned in GENERIC_EVENT_TYPES
        add_fn(
            ExtractedEntity(
                entity_type="EVENT_TYPE",
                normalized_value=cleaned,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=is_generic,
                metadata={"is_generic": is_generic},
            )
        )

    @classmethod
    def _extract_hash(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        norm_hash, algo = EntityNormalizer.normalize_hash(raw_val)
        if not norm_hash or not algo:
            return

        add_fn(
            ExtractedEntity(
                entity_type="FILE_HASH",
                normalized_value=norm_hash,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=False,
                metadata={"algorithm": algo},
            )
        )

    @classmethod
    def _extract_process(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        exe, norm_path, is_generic = EntityNormalizer.normalize_process(raw_val)
        if not exe:
            return

        add_fn(
            ExtractedEntity(
                entity_type="PROCESS",
                normalized_value=exe,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=is_generic,
                metadata={"normalized_path": norm_path, "is_generic": is_generic},
            )
        )

    @classmethod
    def _extract_domain(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        norm_domain = EntityNormalizer.normalize_domain(raw_val)
        if not norm_domain:
            return

        is_common = EntityNormalizer.is_common_domain(norm_domain)
        add_fn(
            ExtractedEntity(
                entity_type="DOMAIN",
                normalized_value=norm_domain,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=is_common,
                metadata={"is_common_domain": is_common},
            )
        )

    @classmethod
    def _extract_device_id(cls, raw_val: Any, field_path: str, add_fn):
        if not raw_val or not isinstance(raw_val, str):
            return
        cleaned = raw_val.strip().lower()
        if not cleaned:
            return

        add_fn(
            ExtractedEntity(
                entity_type="DEVICE_ID",
                normalized_value=cleaned,
                raw_value=str(raw_val),
                source_field=field_path,
                is_generic_or_common=False,
                metadata={},
            )
        )

    @classmethod
    def _scan_dict_for_entities(cls, d: Any, prefix: str, add_fn, depth: int = 0):
        """Recursively inspects JSON dictionaries up to depth 4 to extract entities."""
        if depth > 4 or not isinstance(d, dict):
            return

        for key, val in d.items():
            field_path = f"{prefix}.{key}"
            key_lower = key.lower()

            if isinstance(val, dict):
                cls._scan_dict_for_entities(val, field_path, add_fn, depth + 1)
                continue
            elif isinstance(val, list):
                for idx, item in enumerate(val[:20]):  # limit scan length
                    if isinstance(item, dict):
                        cls._scan_dict_for_entities(item, f"{field_path}[{idx}]", add_fn, depth + 1)
                    elif isinstance(item, str):
                        cls._categorize_and_extract(key_lower, item, f"{field_path}[{idx}]", add_fn)
                continue
            elif not isinstance(val, (str, int, float)):
                continue

            cls._categorize_and_extract(key_lower, str(val), field_path, add_fn)

    @classmethod
    def _categorize_and_extract(cls, key_lower: str, str_val: str, field_path: str, add_fn):
        # Hashes
        if key_lower in cls.HASH_KEYS or "hash" in key_lower or "sha256" in key_lower:
            cls._extract_hash(str_val, field_path, add_fn)

        # Processes
        elif key_lower in cls.PROCESS_KEYS or "process" in key_lower or key_lower.endswith(".exe"):
            cls._extract_process(str_val, field_path, add_fn)

        # Domains
        elif key_lower in cls.DOMAIN_KEYS or "domain" in key_lower or "dns" in key_lower:
            cls._extract_domain(str_val, field_path, add_fn)

        # Device IDs
        elif key_lower in cls.DEVICE_KEYS or "mac" in key_lower:
            cls._extract_device_id(str_val, field_path, add_fn)

        # Additional IPs in raw JSON
        elif "ip" in key_lower:
            direction = "source" if "src" in key_lower or "source" in key_lower else (
                "destination" if "dst" in key_lower or "dest" in key_lower else "unknown"
            )
            cls._extract_ip(str_val, field_path, add_fn, direction=direction)

        # Hostnames in raw JSON
        elif "host" in key_lower or "computer" in key_lower:
            cls._extract_hostname(str_val, field_path, add_fn)

        # Usernames in raw JSON
        elif "user" in key_lower or "account" in key_lower:
            cls._extract_username(str_val, field_path, add_fn)

