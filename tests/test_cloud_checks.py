import pytest
from aegisaudit.plugins.cloud import (
    S3PublicAccessCheck,
    IAMRootMFAAndWildcardCheck,
    SecurityGroupOpenIngressCheck
)
from aegisaudit.core.model import Severity


@pytest.mark.asyncio
async def test_s3_public_access_check():
    check = S3PublicAccessCheck()
    context = {
        "s3_buckets": [
            {
                "name": "open-data",
                "public_access_block": {"BlockPublicAcls": False, "BlockPublicPolicy": False, "IgnorePublicAcls": False, "RestrictPublicBuckets": False},
                "is_public_acl": True
            },
            {
                "name": "secure-data",
                "public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
                "is_public_acl": False
            }
        ]
    }
    findings = await check.run(context)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "open-data" in findings[0].title


@pytest.mark.asyncio
async def test_iam_root_mfa_and_wildcard():
    check = IAMRootMFAAndWildcardCheck()
    context = {
        "iam": {
            "root_mfa_enabled": False,
            "policies": [
                {
                    "policy_name": "BadAdmin",
                    "statements": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                }
            ]
        }
    }
    findings = await check.run(context)
    assert len(findings) == 2
    assert any(f.severity == Severity.CRITICAL for f in findings)
    assert any("BadAdmin" in f.title for f in findings)


@pytest.mark.asyncio
async def test_security_group_open_ports():
    check = SecurityGroupOpenIngressCheck()
    context = {
        "security_groups": [
            {
                "group_id": "sg-test1",
                "group_name": "db-exposed",
                "ingress_rules": [
                    {"cidr_ip": "0.0.0.0/0", "from_port": 5432, "to_port": 5432},
                    {"cidr_ip": "10.0.0.0/16", "from_port": 22, "to_port": 22}
                ]
            }
        ]
    }
    findings = await check.run(context)
    assert len(findings) == 1
    assert "PostgreSQL" in findings[0].title
    assert findings[0].severity == Severity.CRITICAL


@pytest.mark.asyncio
async def test_security_group_all_traffic_none_ports():
    check = SecurityGroupOpenIngressCheck()
    context = {
        "security_groups": [
            {
                "group_id": "sg-all",
                "group_name": "wide-open",
                "ingress_rules": [
                    {"cidr_ip": "0.0.0.0/0", "ip_protocol": "-1", "from_port": None, "to_port": None}
                ],
            }
        ]
    }
    findings = await check.run(context)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "ALL Traffic" in findings[0].title
