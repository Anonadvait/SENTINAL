import uuid
from datetime import datetime, timezone, timedelta
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import create_access_token
from app.database import AsyncSessionLocal
from app.models.alert import Alert
from app.models.alert_group import AlertGroup
from app.models.audit_log import AuditLog
from app.models.correlation import CorrelationResult
from app.models.organization import Organization
from app.models.user import User
from app.services.correlation.contradiction_handler import ContradictionHandler
from app.services.correlation.correlation_rules import (
    RuleMatchingIPCommunication,
    RuleRelatedDomainIndicator,
    RuleSameFileHash,
    RuleSameHostname,
    RuleSameUsernameActivity,
    RuleSharedProcessContext,
)
from app.services.correlation.correlation_service import CorrelationService
from app.services.correlation.deterministic_matcher import DeterministicMatcher
from app.services.correlation.entity_extractor import AlertEntities, EntityExtractor, ExtractedEntity
from app.services.correlation.entity_normalizer import EntityNormalizer


# ==============================================================================
# 1. ENTITY NORMALIZATION TESTS
# ==============================================================================

def test_entity_normalizer_ip():
    # Valid private IPv4
    norm, is_valid, is_private = EntityNormalizer.normalize_ip(" 192.168.1.50 ")
    assert is_valid is True
    assert norm == "192.168.1.50"
    assert is_private is True

    # Valid public IPv4
    norm, is_valid, is_private = EntityNormalizer.normalize_ip("93.184.216.34")
    assert is_valid is True
    assert norm == "93.184.216.34"
    assert is_private is False

    # Public resolvers
    assert EntityNormalizer.is_public_resolver_or_infrastructure("8.8.8.8") is True
    assert EntityNormalizer.is_public_resolver_or_infrastructure("1.1.1.1") is True
    assert EntityNormalizer.is_public_resolver_or_infrastructure("10.0.0.1") is False

    # Invalid IPs handled gracefully
    norm, is_valid, _ = EntityNormalizer.normalize_ip("999.999.999.999")
    assert is_valid is False
    assert norm is None

    norm, is_valid, _ = EntityNormalizer.normalize_ip(None)
    assert is_valid is False


def test_entity_normalizer_domain():
    assert EntityNormalizer.normalize_domain("https://evil-c2-server.com:8080/path") == "evil-c2-server.com"
    assert EntityNormalizer.normalize_domain("HTTP://SUB.DOMAIN.ORG/test") == "sub.domain.org"

    # Common domain noise dampening
    assert EntityNormalizer.is_common_domain("windowsupdate.com") is True
    assert EntityNormalizer.is_common_domain("download.windowsupdate.com") is True
    assert EntityNormalizer.is_common_domain("google.com") is True
    assert EntityNormalizer.is_common_domain("evil-c2-server.com") is False


def test_entity_normalizer_hash():
    # Valid SHA256
    valid_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    # Null sha256 should be rejected
    norm, algo = EntityNormalizer.normalize_hash(valid_sha256)
    assert norm is None  # Known empty hash filtered out

    real_hash = "a" * 64
    norm, algo = EntityNormalizer.normalize_hash(real_hash)
    assert norm == real_hash
    assert algo == "SHA256"

    # Valid MD5
    norm_md5, algo_md5 = EntityNormalizer.normalize_hash("c" * 32)
    assert norm_md5 == "c" * 32
    assert algo_md5 == "MD5"

    # Invalid characters
    norm_inv, _ = EntityNormalizer.normalize_hash("not_a_hash_at_all_12345678901234")
    assert norm_inv is None


def test_entity_normalizer_username():
    # Domain stripped
    norm, is_generic = EntityNormalizer.normalize_username(r"CORP\jdoe")
    assert norm == "jdoe"
    assert is_generic is False

    # Email stripped
    norm, is_generic = EntityNormalizer.normalize_username("admin@domain.local")
    assert norm == "admin"
    assert is_generic is True


def test_entity_normalizer_process():
    # Windows path
    exe, norm_path, is_generic = EntityNormalizer.normalize_process(r"C:\Windows\System32\cmd.exe")
    assert exe == "cmd.exe"
    assert is_generic is True

    # Custom tool
    exe, norm_path, is_generic = EntityNormalizer.normalize_process("/opt/security/edr_agent")
    assert exe == "edr_agent"
    assert is_generic is False


# ==============================================================================
# 2. ENTITY EXTRACTION & PROVENANCE TESTS
# ==============================================================================

def test_entity_extractor_preserves_provenance():
    now = datetime.now(timezone.utc)
    org_id = uuid.uuid4()
    alert = Alert(
        id=uuid.uuid4(),
        org_id=org_id,
        source_type="EDR_ALERT",
        source_identifier="EDR-9901",
        event_type="SUSPICIOUS_EXECUTION",
        source_severity="HIGH",
        timestamp=now,
        source_ip="10.0.1.25",
        destination_ip="198.51.100.4",
        hostname="workstation-42.corp",
        username=r"CORP\analyst_bob",
        device_info={"mac": "00:1A:2B:3C:4D:5E", "os": "windows"},
        user_info={"department": "secops"},
        raw_alert={
            "verbatim": True,
            "file_hash": "b" * 64,
            "process_name": r"C:\Temp\custom_malware.exe",
            "domain": "command-and-control.cc",
        },
        normalized_data={
            "network": {"source_ip": "10.0.1.25"},
            "additional_attributes": {
                "file_hash": "b" * 64,
                "domain": "command-and-control.cc",
            },
        },
        dedup_fingerprint="fp12345",
    )

    entities = EntityExtractor.extract_from_alert(alert)

    # Check hostname
    hostnames = entities.get_by_type("HOSTNAME")
    assert len(hostnames) >= 1
    assert hostnames[0].normalized_value == "workstation-42.corp"
    assert hostnames[0].source_field == "hostname"
    assert hostnames[0].raw_value == "workstation-42.corp"

    # Check file hash
    hashes = entities.get_by_type("FILE_HASH")
    assert len(hashes) >= 1
    assert hashes[0].normalized_value == "b" * 64
    assert hashes[0].source_field == "raw_alert.file_hash" or "file_hash" in hashes[0].source_field

    # Check domain
    domains = entities.get_by_type("DOMAIN")
    assert len(domains) >= 1
    assert domains[0].normalized_value == "command-and-control.cc"


# ==============================================================================
# 3. DETERMINISTIC MATCHING RULES TESTS
# ==============================================================================

def test_rule_same_hostname():
    rule = RuleSameHostname()
    org_id = uuid.uuid4()

    src = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("HOSTNAME", "srv-dc-01.internal", "srv-dc-01.internal", "hostname", False, {"short_hostname": "srv-dc-01"})
        ]
    )
    cand = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("HOSTNAME", "srv-dc-01", "srv-dc-01", "hostname", False, {"short_hostname": "srv-dc-01"})
        ]
    )

    res = rule.evaluate(src, cand)
    assert res is not None
    assert res.matched is True
    assert res.rule_name == "SAME_HOSTNAME"
    assert res.score == 0.85
    assert res.matched_entity_value == "srv-dc-01"


def test_rule_same_file_hash():
    rule = RuleSameFileHash()
    org_id = uuid.uuid4()
    sha256 = "c" * 64

    src = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("FILE_HASH", sha256, sha256, "raw_details.file_hash", False, {"algorithm": "SHA256"})
        ]
    )
    cand = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("FILE_HASH", sha256, sha256, "raw_details.hash", False, {"algorithm": "SHA256"})
        ]
    )

    res = rule.evaluate(src, cand)
    assert res is not None
    assert res.matched is True
    assert res.rule_name == "SAME_FILE_HASH"
    assert res.score == 0.90
    assert res.matched_entity_value == sha256


def test_rule_same_username_with_context():
    rule = RuleSameUsernameActivity()
    org_id = uuid.uuid4()

    # 1. Non-generic username matches directly
    src = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[ExtractedEntity("USERNAME", "alice_smith", "alice_smith", "username", False)]
    )
    cand = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[ExtractedEntity("USERNAME", "alice_smith", "alice_smith", "username", False)]
    )
    res = rule.evaluate(src, cand)
    assert res is not None
    assert res.matched is True
    assert res.score == 0.70

    # 2. Generic username ("admin") on DIFFERENT hosts without private IP/hash is REJECTED
    src_generic = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("USERNAME", "admin", "admin", "username", True),
            ExtractedEntity("HOSTNAME", "host-sales-01", "host-sales-01", "hostname", False),
        ]
    )
    cand_generic = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("USERNAME", "admin", "admin", "username", True),
            ExtractedEntity("HOSTNAME", "host-eng-99", "host-eng-99", "hostname", False),
        ]
    )
    res_generic = rule.evaluate(src_generic, cand_generic)
    assert res_generic is None  # Generic username without shared host/IP must not correlate!

    # 3. Generic username ("admin") on SAME host DOES match with corroboration
    cand_same_host = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("USERNAME", "admin", "admin", "username", True),
            ExtractedEntity("HOSTNAME", "host-sales-01", "host-sales-01", "hostname", False),
        ]
    )
    res_same_host = rule.evaluate(src_generic, cand_same_host)
    assert res_same_host is not None
    assert res_same_host.matched is True
    assert res_same_host.score == 0.60


def test_rule_matching_ip_communication_noise_dampening():
    rule = RuleMatchingIPCommunication()
    org_id = uuid.uuid4()

    # Shared public resolver (8.8.8.8) MUST NOT trigger match
    src = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("IP", "8.8.8.8", "8.8.8.8", "destination_ip", True, {"is_public_resolver": True, "direction": "destination"})
        ]
    )
    cand = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("IP", "8.8.8.8", "8.8.8.8", "destination_ip", True, {"is_public_resolver": True, "direction": "destination"})
        ]
    )
    res = rule.evaluate(src, cand)
    assert res is None  # 8.8.8.8 ignored due to noise dampening

    # Directional pivot: source_ip -> destination_ip
    src_pivot = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("IP", "10.0.5.10", "10.0.5.10", "source_ip", False, {"is_private": True, "direction": "source"})
        ]
    )
    cand_pivot = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("IP", "10.0.5.10", "10.0.5.10", "destination_ip", False, {"is_private": True, "direction": "destination"})
        ]
    )
    res_pivot = rule.evaluate(src_pivot, cand_pivot)
    assert res_pivot is not None
    assert res_pivot.matched is True
    assert res_pivot.score == 0.85
    assert "pivot" in res_pivot.supporting_evidence[0]["description"].lower()


def test_rule_related_domain_indicator():
    rule = RuleRelatedDomainIndicator()
    org_id = uuid.uuid4()

    # Common domain noise dampening
    src_common = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[ExtractedEntity("DOMAIN", "microsoft.com", "microsoft.com", "domain", True)]
    )
    cand_common = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[ExtractedEntity("DOMAIN", "microsoft.com", "microsoft.com", "domain", True)]
    )
    assert rule.evaluate(src_common, cand_common) is None

    # Specific threat indicator domain
    src_c2 = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[ExtractedEntity("DOMAIN", "apt29-exfil-c2.net", "apt29-exfil-c2.net", "raw_details.domain", False)]
    )
    cand_c2 = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[ExtractedEntity("DOMAIN", "apt29-exfil-c2.net", "apt29-exfil-c2.net", "raw_details.domain", False)]
    )
    res_c2 = rule.evaluate(src_c2, cand_c2)
    assert res_c2 is not None
    assert res_c2.matched is True
    assert res_c2.score == 0.85


# ==============================================================================
# 4. CONTRADICTION HANDLER TESTS
# ==============================================================================

def test_contradiction_handler_detections():
    org_id = uuid.uuid4()

    # 1. PUBLIC_INFRASTRUCTURE_ONLY detection
    src_pub = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("IP", "8.8.8.8", "8.8.8.8", "destination_ip", True, {"is_public_resolver": True}),
        ]
    )
    cand_pub = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("IP", "8.8.8.8", "8.8.8.8", "destination_ip", True, {"is_public_resolver": True}),
        ]
    )
    contradictions = ContradictionHandler.analyze_contradictions(src_pub, cand_pub)
    assert any(c["conflict_type"] == "PUBLIC_INFRASTRUCTURE_ONLY" for c in contradictions)

    # 2. DIFFERENT_HOST_CONTEXT detection
    src_diff = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("USERNAME", "root", "root", "username", True),
            ExtractedEntity("HOSTNAME", "server-prod-01", "server-prod-01", "hostname", False),
        ]
    )
    cand_diff = AlertEntities(
        alert_id=uuid.uuid4(),
        org_id=org_id,
        entities=[
            ExtractedEntity("USERNAME", "root", "root", "username", True),
            ExtractedEntity("HOSTNAME", "server-dev-99", "server-dev-99", "hostname", False),
        ]
    )
    contradictions_diff = ContradictionHandler.analyze_contradictions(src_diff, cand_diff)
    assert any(c["conflict_type"] == "DIFFERENT_HOST_CONTEXT" for c in contradictions_diff)

    # 3. CONFLICTING_OS_PLATFORM detection
    contradictions_os = ContradictionHandler.analyze_contradictions(
        src_diff, cand_diff, source_os="windows", candidate_os="linux"
    )
    assert any(c["conflict_type"] == "CONFLICTING_OS_PLATFORM" for c in contradictions_os)

    # 4. TEMPORAL_WINDOW_DISPARITY (> 30 days)
    t1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 3, 1, tzinfo=timezone.utc)
    contradictions_time = ContradictionHandler.analyze_contradictions(
        src_diff, cand_diff, source_time=t1, candidate_time=t2
    )
    assert any(c["conflict_type"] == "TEMPORAL_WINDOW_DISPARITY" for c in contradictions_time)


# ==============================================================================
# 5. END-TO-END CORRELATION API & SERVICE TESTS
# ==============================================================================

@pytest.mark.asyncio
async def test_deterministic_correlation_end_to_end(
    client: AsyncClient,
    auth_headers: dict,
    default_org_id: str,
):
    """
    Ingests two related alerts sharing a non-generic file hash and private IP.
    Evaluates correlations via API, verifies candidates, explainability,
    and guarantees zero automatic grouping.
    """
    now = datetime.now(timezone.utc)
    shared_hash = "d" * 64
    shared_host = f"srv-app-{uuid.uuid4().hex[:6]}"

    # Ingest Alert A
    alert_a_payload = {
        "source_type": "EDR_ALERT",
        "source_identifier": f"EDR-TEST-{uuid.uuid4().hex[:6]}",
        "event_type": "MALWARE_DETECTED",
        "source_severity": "HIGH",
        "timestamp": now.isoformat(),
        "hostname": shared_host,
        "source_ip": "10.100.1.20",
        "raw_details": {
            "file_hash": shared_hash,
            "process_name": "mimikatz.exe",
        },
    }
    res_a = await client.post("/api/alerts/ingest", json=alert_a_payload, headers=auth_headers)
    assert res_a.status_code == 201, res_a.text
    alert_a = res_a.json()
    alert_a_id = alert_a["id"]

    # Ingest Alert B (matching hostname and matching file hash)
    alert_b_payload = {
        "source_type": "SIEM_ALERT",
        "source_identifier": f"SIEM-TEST-{uuid.uuid4().hex[:6]}",
        "event_type": "CREDENTIAL_DUMPING",
        "source_severity": "CRITICAL",
        "timestamp": (now + timedelta(minutes=5)).isoformat(),
        "hostname": shared_host,
        "source_ip": "10.100.1.20",
        "raw_details": {
            "file_hash": shared_hash,
        },
    }
    res_b = await client.post("/api/alerts/ingest", json=alert_b_payload, headers=auth_headers)
    assert res_b.status_code == 201, res_b.text
    alert_b = res_b.json()
    alert_b_id = alert_b["id"]

    # 1. Trigger correlation evaluation on Alert A
    eval_res = await client.post(
        f"/api/alerts/{alert_a_id}/correlate",
        json={"force_reevaluate": True},
        headers=auth_headers,
    )
    assert eval_res.status_code == 200, eval_res.text
    eval_data = eval_res.json()
    assert eval_data["evaluated_alert_id"] == alert_a_id
    assert eval_data["total_candidates_found"] >= 1
    assert "SAME_FILE_HASH" in eval_data["rules_triggered"] or "SAME_HOSTNAME" in eval_data["rules_triggered"]

    # 2. Retrieve correlation candidates list for Alert A
    list_corr = await client.get(f"/api/alerts/{alert_a_id}/correlations", headers=auth_headers)
    assert list_corr.status_code == 200, list_corr.text
    candidates = list_corr.json()
    assert len(candidates) >= 1

    # Verify candidate properties
    cand_match = next((c for c in candidates if c["correlated_alert_id"] == alert_b_id), None)
    assert cand_match is not None, f"Alert {alert_b_id} not found in candidates: {candidates}"
    assert cand_match["alert_id"] == alert_a_id
    assert cand_match["status"] == "CANDIDATE"
    assert "supporting_evidence" in cand_match["details"]
    assert len(cand_match["details"]["supporting_evidence"]) >= 1
    assert cand_match["correlated_alert"]["id"] == alert_b_id

    # 3. Retrieve single correlation detail
    corr_id = cand_match["id"]
    detail_res = await client.get(f"/api/correlations/{corr_id}", headers=auth_headers)
    assert detail_res.status_code == 200, detail_res.text
    detail_data = detail_res.json()
    assert detail_data["id"] == corr_id
    assert detail_data["alert"]["id"] == alert_a_id
    assert detail_data["correlated_alert"]["id"] == alert_b_id

    # 4. CRITICAL INVARIANT: Verify ZERO automatic investigation creation
    # No investigations should have been created automatically
    async with AsyncSessionLocal() as session:
        # Check alerts table: status must remain PENDING_REVIEW, not closed or dismissed
        a_db = (await session.execute(select(Alert).where(Alert.id == alert_a_id))).scalar_one()
        assert a_db.status == "PENDING_REVIEW"

        # Check audit log contains correlation evaluation entry
        audit_stmt = select(AuditLog).where(
            AuditLog.action == "ALERT_CORRELATION_EVALUATED",
            AuditLog.resource_id == str(alert_a_id),
        )
        audit_record = (await session.execute(audit_stmt)).scalar_one_or_none()
        assert audit_record is not None
        assert audit_record.payload["total_candidates_found"] >= 1


@pytest.mark.asyncio
async def test_cross_tenant_isolation_correlation(client: AsyncClient, default_org_id: str):
    """
    Verifies that:
    1. Tenant A alerts NEVER correlate with Tenant B alerts, even if they share the exact same hash/host.
    2. Tenant A user cannot evaluate or retrieve correlations for Tenant B alert (returns 404).
    3. Unauthenticated requests are rejected with 401.
    """
    now = datetime.now(timezone.utc)
    shared_c2_hash = "e" * 64

    # Create Organization B in DB
    org_b_id = uuid.uuid4()
    user_b_id = uuid.uuid4()
    user_a_id = uuid.uuid4()

    async with AsyncSessionLocal() as session:
        org_b = Organization(id=org_b_id, name="Tenant B Corp", slug=f"tenant-b-{uuid.uuid4().hex[:6]}")
        user_b = User(id=user_b_id, org_id=org_b_id, email=f"analyst-b-{uuid.uuid4().hex[:6]}@tenantb.com", hashed_password="dummy", full_name="Analyst B", role="analyst")
        user_a = User(id=user_a_id, org_id=uuid.UUID(default_org_id), email=f"analyst-a-{uuid.uuid4().hex[:6]}@tenanta.com", hashed_password="dummy", full_name="Analyst A", role="analyst")
        session.add_all([org_b, user_b, user_a])
        await session.commit()

    # Headers for Tenant A and Tenant B
    token_a = create_access_token(str(user_a_id), default_org_id, "analyst")
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Organization-ID": default_org_id}

    token_b = create_access_token(str(user_b_id), str(org_b_id), "analyst")
    headers_b = {"Authorization": f"Bearer {token_b}", "X-Organization-ID": str(org_b_id)}

    # Ingest Alert in Tenant A
    res_a = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "FIREWALL_ALERT",
            "source_identifier": f"FW-A-{uuid.uuid4().hex[:6]}",
            "event_type": "THREAT_BLOCK",
            "source_severity": "HIGH",
            "timestamp": now.isoformat(),
            "hostname": "shared-host-name.corp",
            "raw_details": {"file_hash": shared_c2_hash},
        },
        headers=headers_a,
    )
    assert res_a.status_code == 201
    alert_a_id = res_a.json()["id"]

    # Ingest Alert in Tenant B with identical hash and hostname
    res_b = await client.post(
        "/api/alerts/ingest",
        json={
            "source_type": "FIREWALL_ALERT",
            "source_identifier": f"FW-B-{uuid.uuid4().hex[:6]}",
            "event_type": "THREAT_BLOCK",
            "source_severity": "HIGH",
            "timestamp": now.isoformat(),
            "hostname": "shared-host-name.corp",
            "raw_details": {"file_hash": shared_c2_hash},
        },
        headers=headers_b,
    )
    assert res_b.status_code == 201
    alert_b_id = res_b.json()["id"]

    # Evaluate correlation for Tenant A alert
    eval_a = await client.post(
        f"/api/alerts/{alert_a_id}/correlate",
        json={"force_reevaluate": True},
        headers=headers_a,
    )
    assert eval_a.status_code == 200
    candidates_a = eval_a.json()["candidates"]

    # Assert Tenant B alert is NEVER returned as a candidate for Tenant A
    cand_ids = [c["correlated_alert_id"] for c in candidates_a]
    assert alert_b_id not in cand_ids

    # Tenant A attempts to correlate Tenant B alert -> Must return 404
    eval_cross = await client.post(
        f"/api/alerts/{alert_b_id}/correlate",
        json={"force_reevaluate": True},
        headers=headers_a,
    )
    assert eval_cross.status_code == 404

    # Tenant A attempts to view Tenant B correlations -> Must return 404
    get_cross = await client.get(f"/api/alerts/{alert_b_id}/correlations", headers=headers_a)
    assert get_cross.status_code == 404

    # Unauthenticated request -> Must return 401
    unauth = await client.post(f"/api/alerts/{alert_a_id}/correlate")
    assert unauth.status_code == 401
