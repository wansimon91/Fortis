from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, model_validator

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
FrameworkName = Literal[
    "NIST_CSF",
    "OWASP_TOP10",
    "CIS_CONTROLS",
    "MITRE_ATTACK",
    "CIS_BENCHMARKS",
    "ISO_27001",
    "PCI_DSS",
    "SOC_2",
    "GDPR",
    "HIPAA",
    "NIST_800-53",
    "CWE_TOP25",
]

_VALID_FRAMEWORKS = {
    "NIST_CSF", "OWASP_TOP10", "CIS_CONTROLS", "MITRE_ATTACK",
    "CIS_BENCHMARKS", "ISO_27001", "PCI_DSS", "SOC_2",
    "GDPR", "HIPAA", "NIST_800-53", "CWE_TOP25",
}
_SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "informational": "Informational",
    "info": "Informational",
}


def _normalize_severity(val: Any, default: str = "Medium") -> str:
    if isinstance(val, str):
        return _SEVERITY_MAP.get(val.strip().lower(), default)
    return default


def _normalize_framework(val: Any) -> Optional[str]:
    if not val or not isinstance(val, str):
        return None
    cleaned = val.strip().upper().replace(" ", "_").replace("-", "_")
    if cleaned == "NIST_800_53":
        return "NIST_800-53"
    if cleaned in _VALID_FRAMEWORKS:
        return cleaned
    for fw in _VALID_FRAMEWORKS:
        if fw.replace("-", "_") in cleaned:
            return fw
    return None


class Finding(BaseModel):
    title: str
    severity: SeverityLevel
    description: str
    evidence: str = Field(description="Quoted or paraphrased evidence from the source document")
    source_file: Optional[str] = None
    framework: Optional[FrameworkName] = None
    control_id: Optional[str] = None
    remediation: str

    @model_validator(mode="before")
    @classmethod
    def _coerce_llm_output(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        out["severity"] = _normalize_severity(out.get("severity"), "Medium")
        if "framework" in out:
            out["framework"] = _normalize_framework(out.get("framework"))
        ev = out.get("evidence")
        if isinstance(ev, dict):
            if not out.get("source_file") and ev.get("source_file"):
                out["source_file"] = str(ev["source_file"])
            out["evidence"] = "; ".join(f"{k}: {v}" for k, v in ev.items() if v is not None)
        elif ev is None:
            out["evidence"] = "Observed in uploaded engagement documentation."
        elif not isinstance(ev, str):
            out["evidence"] = str(ev)
        if not out.get("description"):
            out["description"] = out.get("summary") or out.get("title") or "Security issue identified."
        if not out.get("remediation"):
            out["remediation"] = (
                out.get("recommendation")
                or out.get("mitigation")
                or "Remediate according to the mapped security control."
            )
        return out


class SecurityReport(BaseModel):
    title: str
    client_context: str = Field(description="One-paragraph summary of what was reviewed")
    scope: str
    executive_summary: str
    findings: List[Finding]
    overall_risk_rating: SeverityLevel
    recommendations_summary: List[str]
    diagram: Optional[str] = Field(default=None, description="Optional mermaid flowchart source describing the client architecture or data flow")

    @model_validator(mode="before")
    @classmethod
    def _coerce_report_fields(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        out["overall_risk_rating"] = _normalize_severity(out.get("overall_risk_rating"), "Medium")
        if not out.get("title"):
            out["title"] = "Security Assessment Report"
        if not out.get("client_context"):
            out["client_context"] = "Client security review based on uploaded documentation."
        if not out.get("scope"):
            out["scope"] = "Review of uploaded engagement documents."
        if not out.get("executive_summary"):
            out["executive_summary"] = "Security findings identified during document review."
        if not isinstance(out.get("recommendations_summary"), list):
            out["recommendations_summary"] = []
        return out

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def severity_counts(report: SecurityReport) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in report.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def framework_counts(report: SecurityReport) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in report.findings:
        if finding.framework:
            counts[finding.framework] = counts.get(finding.framework, 0) + 1
    return counts
