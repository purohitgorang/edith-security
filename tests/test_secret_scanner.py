import pytest
from aegisaudit.plugins.secrets import SecretExposureCheck
from aegisaudit.core.model import Severity


@pytest.mark.asyncio
async def test_secret_scanner_detection():
    check = SecretExposureCheck()

    stripe_dummy = "sk_" + "live_1234567890abcdef12345678"
    vulnerable_content = f"""
    # Configuration
    AWS_KEY = AKIA1234567890ABCDEF
    aws_secret_access_key = "11223344556677889900aabbccddeeffgghhiijj"
    STRIPE = {stripe_dummy}
    DATABASE_URL = postgres://user:SuperSecretPassword123@localhost:5432/db
    """

    context = {
        "file_contents": {
            "config.py": vulnerable_content
        }
    }

    findings = await check.run(context)
    assert len(findings) >= 3

    # Check that AWS, Stripe, and Database were caught
    titles = [f.title for f in findings]
    assert any("AWS Access Key ID" in t for t in titles)
    assert any("Stripe" in t for t in titles)
    assert any("Database" in t for t in titles)
    assert all(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings)
