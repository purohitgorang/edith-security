import pytest
from aegisaudit.core.engine import AuditEngine
from aegisaudit.core.model import Finding, Severity, Domain


@pytest.mark.asyncio
async def test_scoring_deductions_and_ratings():
    engine = AuditEngine()

    # 1. Clean audit (no findings) -> 100 EXCELLENT
    report_clean = await engine.run_audit(
        cloud_context={"s3_buckets": [], "iam": {"root_mfa_enabled": True}, "security_groups": []},
        scan_path="non_existent_empty_dir"
    )
    assert report_clean.overall_score == 100
    assert "EXCELLENT" in report_clean.risk_rating

    # 2. Critical findings deduction (-20 each)
    # Inject 2 criticals and 1 high -> 100 - (20*2 + 10*1) = 50 NEEDS ATTENTION
    c_ctx = {
        "s3_buckets": [{"name": "leaky-bucket", "is_public_acl": True}],  # 1 Critical
        "iam": {"root_mfa_enabled": False},                               # 1 Critical
        "security_groups": []
    }
    report_compromised = await engine.run_audit(cloud_context=c_ctx, scan_path="non_existent_empty_dir")
    assert report_compromised.summary["CRITICAL"] == 2
    assert report_compromised.overall_score <= 60
    assert report_compromised.risk_rating in ("NEEDS ATTENTION (C)", "CRITICAL RISK (F)")
