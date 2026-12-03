from abc import ABC, abstractmethod
from typing import List, Any
from aegisaudit.core.model import Finding, Severity, Domain


class BaseCheck(ABC):
    rule_id: str
    rule_name: str
    domain: Domain
    severity: Severity
    compliance_framework: str = "CIS Baseline"

    @abstractmethod
    async def run(self, context: Any) -> List[Finding]:
        """
        Executes the security check against the given context.
        Returns a list of Findings (empty if compliant).
        """
        pass
