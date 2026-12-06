import math
import os
import re
from pathlib import Path
from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


SECRET_PATTERNS = [
    {
        "name": "AWS Access Key ID",
        "pattern": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "severity": Severity.CRITICAL,
        "framework": "CIS Benchmark 1.14 / Secrets Hygiene",
        "remediation": "Revoke exposed IAM key in AWS Console and migrate to AWS Secrets Manager or IAM Roles."
    },
    {
        "name": "AWS Secret Access Key",
        "pattern": re.compile(r"(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['\"]?([a-zA-Z0-9/+=]{40})['\"]?"),
        "severity": Severity.CRITICAL,
        "framework": "CIS Benchmark 1.14",
        "remediation": "Rotate AWS secret key immediately and inspect CloudTrail for unauthorized API calls."
    },
    {
        "name": "Private Cryptographic Key",
        "pattern": re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----"),
        "severity": Severity.CRITICAL,
        "framework": "NIST SP 800-57 Part 1",
        "remediation": "Delete private key from code repository, revoke public key certificates, and use KMS/Vault."
    },
    {
        "name": "GitHub Personal Access Token",
        "pattern": re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b"),
        "severity": Severity.HIGH,
        "framework": "OWASP Top 10 A07: Identification Failures",
        "remediation": "Revoke token on GitHub Developer Settings and restrict scope."
    },
    {
        "name": "OpenAI / LLM API Key",
        "pattern": re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b"),
        "severity": Severity.CRITICAL,
        "framework": "OWASP Top 10 A07: Identification Failures",
        "remediation": "Revoke the exposed API key immediately and inject it via environment variables."
    },
    {
        "name": "Database Connection Password",
        "pattern": re.compile(r"(?:postgres|mysql|mongodb|redis):\/\/[^:\s]+:([^@\s]+)@"),
        "severity": Severity.HIGH,
        "framework": "OWASP Top 10 A02: Cryptographic Failures",
        "remediation": "Inject database credentials via environment variables or secret vaults at runtime."
    },
    {
        "name": "Stripe Live Secret API Key",
        "pattern": re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"),
        "severity": Severity.CRITICAL,
        "framework": "PCI-DSS 3.2.1 Requirement 3.4",
        "remediation": "Roll Stripe API key in Dashboard immediately to prevent unauthorized credit card charges."
    }
]

GENERIC_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|private_?token)\s*[:=]\s*['\"]([A-Za-z0-9_/+=-]{20,})['\"]"
)

SAFE_EXAMPLE_STRINGS = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "your_password",
    "password",
    "change_me",
    "secret"
}

IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "reports"}
IGNORED_EXTS = {".png", ".jpg", ".jpeg", ".ico", ".pdf", ".db", ".sqlite", ".sqlite3", ".pyc", ".tar", ".zip"}


class SecretExposureCheck(BaseCheck):
    rule_id = "SEC-TOK-001"
    rule_name = "Static Secret & High-Entropy Credential Scanner"
    domain = Domain.SECRET_LEAKS
    severity = Severity.CRITICAL
    compliance_framework = "OWASP Top 10 A07 / CIS Benchmark"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        scan_path = context.get("scan_path", ".")
        target_path = Path(scan_path)

        if not target_path.exists():
            return findings

        # If context provides inline file contents directly
        if "file_contents" in context:
            for filepath, content in context["file_contents"].items():
                self._scan_text(filepath, content, findings)
            return findings

        # Recursively walk directories
        if target_path.is_file():
            self._scan_file(target_path, findings)
        else:
            for root, dirs, files in os.walk(target_path):
                # Prune ignored directories in-place
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]

                for file in files:
                    ext = os.path.splitext(file)[1].lower()
                    if ext not in IGNORED_EXTS:
                        f_path = Path(root) / file
                        self._scan_file(f_path, findings)

        return findings

    def _scan_file(self, file_path: Path, findings: List[Finding]) -> None:
        try:
            # Skip large files (> 2MB)
            if file_path.stat().st_size > 2 * 1024 * 1024:
                return

            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                self._scan_text(str(file_path), content, findings)
        except Exception:
            pass

    def _scan_text(self, filepath: str, content: str, findings: List[Finding]) -> None:
        lines = content.splitlines()

        for line_num, line in enumerate(lines, 1):
            matched_line = False
            for rule in SECRET_PATTERNS:
                match = rule["pattern"].search(line)
                if match:
                    detected_val = match.group(1) if match.groups() else match.group(0)

                    # Filter out benign dummy examples
                    if detected_val in SAFE_EXAMPLE_STRINGS or "EXAMPLE" in detected_val:
                        continue

                    masked_val = detected_val[:4] + "*" * (len(detected_val) - 8) + detected_val[-4:] if len(detected_val) > 8 else "***"
                    matched_line = True

                    findings.append(Finding(
                        id=f"{self.rule_id}-{rule['name'].lower().replace(' ', '-')}-{line_num}",
                        rule_name=f"{self.rule_name} ({rule['name']})",
                        domain=self.domain,
                        severity=rule["severity"],
                        title=f"Exposed {rule['name']} in {os.path.basename(filepath)}",
                        description=f"Detected plaintext credential pattern ({masked_val}) on line {line_num}.",
                        resource=f"{filepath}:{line_num}",
                        remediation=rule["remediation"],
                        compliance_framework=rule["framework"]
                    ))

            if not matched_line:
                m_gen = GENERIC_ASSIGN_RE.search(line)
                if m_gen:
                    val = m_gen.group(1)
                    if val not in SAFE_EXAMPLE_STRINGS and "EXAMPLE" not in val and shannon_entropy(val) >= 3.7:
                        masked_val = val[:4] + "*" * (len(val) - 8) + val[-4:]
                        findings.append(Finding(
                            id=f"{self.rule_id}-high-entropy-{line_num}",
                            rule_name=f"{self.rule_name} (High-Entropy Secret)",
                            domain=self.domain,
                            severity=Severity.HIGH,
                            title=f"High-Entropy Hardcoded Secret in {os.path.basename(filepath)}",
                            description=f"Detected high-entropy token ({masked_val}, {shannon_entropy(val):.2f} bits/char) on line {line_num}.",
                            resource=f"{filepath}:{line_num}",
                            remediation="Move secrets out of source code into environment variables or a secret manager.",
                            compliance_framework="OWASP Top 10 A07 / Secrets Hygiene"
                        ))
