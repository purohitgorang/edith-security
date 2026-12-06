import pytest
from aegisaudit.plugins.web import HTTPHeadersSecurityCheck
from aegisaudit.plugins.containers import DockerfileHardeningCheck
from aegisaudit.core.model import Severity


@pytest.mark.asyncio
async def test_http_headers_missing_security_controls():
    check = HTTPHeadersSecurityCheck()
    # Headers with no CSP and leaking X-Powered-By
    context = {
        "headers": {
            "Server": "Apache/2.4.41",
            "X-Powered-By": "Express"
        },
        "target_url": "https://api.example.com"
    }
    findings = await check.run(context)
    assert len(findings) >= 3

    titles = [f.title for f in findings]
    assert any("Content-Security-Policy" in t for t in titles)
    assert any("X-Frame-Options" in t for t in titles)
    assert any("X-Powered-By" in t for t in titles)


@pytest.mark.asyncio
async def test_dockerfile_root_and_latest_tag():
    check = DockerfileHardeningCheck()
    dockerfile_content = """
    FROM node:latest
    WORKDIR /app
    RUN echo "test"
    # Notice no USER directive
    CMD ["node", "server.js"]
    """
    context = {
        "dockerfile_content": dockerfile_content
    }
    findings = await check.run(context)
    assert len(findings) >= 2

    titles = [f.title for f in findings]
    assert any("latest" in t for t in titles)
    assert any("USER" in t or "Root" in t for t in titles)


@pytest.mark.asyncio
async def test_http_cleartext_transport_flagged():
    check = HTTPHeadersSecurityCheck()
    findings = await check.run({"headers": {}, "target_url": "http://example.com"})
    assert any(f.severity == Severity.HIGH and "Unencrypted HTTP" in f.title for f in findings)


@pytest.mark.asyncio
async def test_docker_compose_hardening(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """services:
  api:
    image: app:1.0
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "0.0.0.0:8080:80"
""",
        encoding="utf-8",
    )
    findings = await DockerfileHardeningCheck().run({"scan_path": str(tmp_path)})
    titles = [f.title for f in findings]
    assert any("privileged" in t.lower() for t in titles)
    assert any("Docker Socket" in t for t in titles)
    assert any("network_mode" in t or "Host" in t for t in titles)
    assert any("0.0.0.0" in t for t in titles)


@pytest.mark.asyncio
async def test_attack_path_correlation(tmp_path):
    from aegisaudit.core.engine import AuditEngine

    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.11\nVOLUME /var/run/docker.sock\n", encoding="utf-8"
    )
    (tmp_path / ".env").write_text(
        'OPENAI_API_KEY="sk-proj-TestRealKey1234567890abcdef"\n', encoding="utf-8"
    )
    report = await AuditEngine().run_audit(
        cloud_context={
            "security_groups": [
                {"group_id": "sg-1", "group_name": "edge", "ingress_rules": [{"cidr_ip": "0.0.0.0/0", "from_port": 22, "to_port": 22}]}
            ]
        },
        web_context={"target_url": "http://example.com", "headers": {}},
        scan_path=str(tmp_path),
    )
    path_ids = {p.id for p in report.attack_paths}
    assert "PATH-CLOUD-TAKEOVER" in path_ids
    assert "PATH-HOST-ESCAPE" in path_ids
    assert "PATH-WEB-CRED" in path_ids
