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
