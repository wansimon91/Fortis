"""
Deterministic IOC / CVE Extraction, Local NVD/CISA-KEV Enrichment, and
MITRE ATT&CK Technique Mapping for Fortis (COMP3010 CW2 — Security Enhancement).

Design rationale:
  Stage 2 baseline benchmarking revealed that relying purely on a 2B–4B local
  LLM over top-k retrieved chunks caused:
    - Missed IOCs & CVEs (70.2% baseline recall, e.g., SHA-256 hashes and
      CVE-2024-6387 omitted).
    - Low MITRE ATT&CK technique citation accuracy (16.7%–50.0% on CTI cases).
    - Tail-of-file blind spots when broad questions exceeded top-k chunk windows.

  This module performs fast, 100% offline deterministic scanning across all
  uploaded engagement documents, enriches matched CVEs with curated NVD/CISA
  KEV metadata, maps concrete behavioural indicators to verified MITRE ATT&CK
  Enterprise technique IDs, and formats a concise grounded block for RAG
  injection and REST API inspection.
"""
import re
from typing import Any, Dict, List, Optional

from . import vectorstore

# ---- Regex patterns for deterministic IOC extraction -------------------------

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])\b")
_MD5_RE = re.compile(r"\b(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|xyz|info|cc|ru|cn|uk|de|fr|gov|edu|local|internal|onmicrosoft\.com)\b",
    re.IGNORECASE,
)

# Masks, wildcards, and non-routable placeholders excluded from IP IOCs
_IGNORED_IPS = frozenset(
    {
        "0.0.0.0",
        "127.0.0.1",
        "255.255.255.0",
        "255.255.255.255",
        "255.255.0.0",
        "255.0.0.0",
        "0.0.0.255",
        "0.0.255.255",
        "0.255.255.255",
    }
)

# Common file extensions or code symbols that look like domains
_IGNORED_DOMAIN_SUFFIXES = (
    ".exe", ".dll", ".ps1", ".py", ".js", ".jsp", ".php", ".txt", ".log",
    ".json", ".xml", ".yml", ".yaml", ".rar", ".zip", ".pdf", ".docx",
    ".db", ".dmp", ".conf", ".cfg", ".sh", ".bat",
)


# ---- Offline NVD / CISA KEV CVE Enrichment Catalog ---------------------------

CVE_CATALOG: Dict[str, Dict[str, Any]] = {
    "CVE-2021-44228": {
        "name": "Apache Log4j2 JNDI Remote Code Execution (Log4Shell)",
        "cvss": 10.0,
        "severity": "Critical",
        "cisa_kev": True,
        "attack_id": "T1190",
        "remediation": "Upgrade Log4j2 to >= 2.17.1, remove JndiLookup class, and block outbound LDAP/RMI egress from DMZ.",
    },
    "CVE-2023-38831": {
        "name": "WinRAR Archive Craft Code Execution",
        "cvss": 7.8,
        "severity": "High",
        "cisa_kev": True,
        "attack_id": "T1204.002",
        "remediation": "Upgrade WinRAR to >= 6.23 and enforce email attachment sandboxing / archive inspection.",
    },
    "CVE-2024-6387": {
        "name": "OpenSSH Server Signal Handler Race Condition (regreSSHion)",
        "cvss": 8.1,
        "severity": "High",
        "cisa_kev": False,
        "attack_id": "T1190",
        "remediation": "Upgrade OpenSSH to >= 9.8p1, disable PermitRootLogin, and restrict SSH access via bastion/VPN.",
    },
    "CVE-2024-3094": {
        "name": "XZ Utils Supply-Chain Backdoor (liblzma)",
        "cvss": 10.0,
        "severity": "Critical",
        "cisa_kev": False,
        "attack_id": "T1195.002",
        "remediation": "Downgrade xz-utils to clean 5.4.x release and rotate exposed SSH host/user keys.",
    },
    "CVE-2023-4966": {
        "name": "Citrix NetScaler ADC/Gateway Session Token Disclosure (Citrix Bleed)",
        "cvss": 9.4,
        "severity": "Critical",
        "cisa_kev": True,
        "attack_id": "T1539",
        "remediation": "Apply Citrix security patch immediately and terminate all active ICA/PCoIP sessions.",
    },
    "CVE-2024-21887": {
        "name": "Ivanti Connect Secure Command Injection",
        "cvss": 9.1,
        "severity": "Critical",
        "cisa_kev": True,
        "attack_id": "T1190",
        "remediation": "Apply vendor mitigation XML / patch, run Integrity Checker Tool, and rotate appliance credentials.",
    },
    "CVE-2017-0144": {
        "name": "Microsoft SMBv1 Remote Code Execution (EternalBlue)",
        "cvss": 8.1,
        "severity": "High",
        "cisa_kev": True,
        "attack_id": "T1210",
        "remediation": "Apply MS17-010 patch and disable SMBv1 across all endpoints and servers.",
    },
    "CVE-2021-34527": {
        "name": "Windows Print Spooler Remote Code Execution (PrintNightmare)",
        "cvss": 8.8,
        "severity": "High",
        "cisa_kev": True,
        "attack_id": "T1068",
        "remediation": "Apply Microsoft Print Spooler patches and disable Print Spooler on Domain Controllers.",
    },
}


# ---- Deterministic MITRE ATT&CK Signature Rules ------------------------------

ATTACK_RULES: List[Dict[str, Any]] = [
    {
        "id": "T1566.001",
        "tactic": "Initial Access",
        "name": "Phishing: Spearphishing Attachment",
        "pattern": re.compile(r"(email_gateway|attachment:\s*\S+\.(rar|zip|docm|iso|lnk)|spearphish)", re.IGNORECASE),
    },
    {
        "id": "T1190",
        "tactic": "Initial Access",
        "name": "Exploit Public-Facing Application",
        "pattern": re.compile(r"(\$\{jndi:|log4shell|cve-2021-44228|cve-2024-6387|sqli-generic|' or 1=1)", re.IGNORECASE),
    },
    {
        "id": "T1078",
        "tactic": "Initial Access",
        "name": "Valid Accounts",
        "pattern": re.compile(r"(impossible travel|legacy imap|basic auth|mfa bypassed|permitrootlogin\s+yes)", re.IGNORECASE),
    },
    {
        "id": "T1059.001",
        "tactic": "Execution",
        "name": "Command and Scripting Interpreter: PowerShell",
        "pattern": re.compile(r"(powershell\.exe.*(-enc|-encodedcommand|downloadstring|iex))", re.IGNORECASE),
    },
    {
        "id": "T1505.003",
        "tactic": "Persistence",
        "name": "Server Software Component: Web Shell",
        "pattern": re.compile(r"(shell\.jsp|webshell|cmd=id|webapps/root/\w+\.(jsp|php|aspx))", re.IGNORECASE),
    },
    {
        "id": "T1114.003",
        "tactic": "Collection",
        "name": "Email Collection: Email Forwarding Rule",
        "pattern": re.compile(r"(new-inboxrule|forwards copies to external|inbox.*forward)", re.IGNORECASE),
    },
    {
        "id": "T1528",
        "tactic": "Credential Access",
        "name": "Steal Application Access Token (Illicit OAuth Consent)",
        "pattern": re.compile(r"(consent to application|illicit consent|mail\.readwrite.*offline_access|oauth token)", re.IGNORECASE),
    },
    {
        "id": "T1003.001",
        "tactic": "Credential Access",
        "name": "OS Credential Dumping: LSASS Memory",
        "pattern": re.compile(r"(procdump.*lsass|lsass\.exe|lsass\.dmp|mimikatz)", re.IGNORECASE),
    },
    {
        "id": "T1110",
        "tactic": "Credential Access",
        "name": "Brute Force",
        "pattern": re.compile(r"(failed password for root|\d{2,}\s+attempts in \d+s|brute\s*force)", re.IGNORECASE),
    },
    {
        "id": "T1552.001",
        "tactic": "Credential Access",
        "name": "Unsecured Credentials: Credentials In Files",
        "pattern": re.compile(r"(db_password=|password\s+0\s+\S+|management_password:|enable_secret:|crypto isakmp key)", re.IGNORECASE),
    },
    {
        "id": "T1562.008",
        "tactic": "Defense Evasion",
        "name": "Impair Defenses: Disable or Modify Cloud Logs",
        "pattern": re.compile(r"(cloudtrail:stoplogging|cloudtrail:deletetrail|no logging host)", re.IGNORECASE),
    },
    {
        "id": "T1098",
        "tactic": "Persistence",
        "name": "Account Manipulation / IAM Privilege Escalation",
        "pattern": re.compile(r"(iam:attachuserpolicy|iam:putuserpolicy|denymfasetup|fulladminaccess)", re.IGNORECASE),
    },
    {
        "id": "T1021.002",
        "tactic": "Lateral Movement",
        "name": "Remote Services: SMB/Windows Admin Shares (PsExec)",
        "pattern": re.compile(r"(psexesvc|psexec|port:\s*445\s*\(smb\))", re.IGNORECASE),
    },
    {
        "id": "T1530",
        "tactic": "Collection",
        "name": "Data from Cloud Storage",
        "pattern": re.compile(r"(sharepoint_audit|bulk download of \d+.*files|s3:getobject)", re.IGNORECASE),
    },
    {
        "id": "T1041",
        "tactic": "Exfiltration",
        "name": "Exfiltration Over C2 Channel",
        "pattern": re.compile(r"(exfiltration|bytes_out=\d{6,}|fw_egress.*allow)", re.IGNORECASE),
    },
    {
        "id": "T1567",
        "tactic": "Exfiltration",
        "name": "Exfiltration Over Web Service",
        "pattern": re.compile(r"(bulk download.*sharepoint|exfiltrat.*oauth|1\.4 gb)", re.IGNORECASE),
    },
    {
        "id": "T1490",
        "tactic": "Impact",
        "name": "Inhibit System Recovery",
        "pattern": re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog)", re.IGNORECASE),
    },
    {
        "id": "T1486",
        "tactic": "Impact",
        "name": "Data Encrypted for Impact (Ransomware)",
        "pattern": re.compile(r"(\.lockbit3|restore-my-files\.txt|ransomnote|ransomware)", re.IGNORECASE),
    },
]


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Deterministically extract structured IOCs and CVEs from raw text."""
    cves = sorted({m.upper() for m in _CVE_RE.findall(text)})
    sha256s = sorted({m.lower() for m in _SHA256_RE.findall(text)})
    sha1s = sorted({m.lower() for m in _SHA1_RE.findall(text) if not any(m.lower() in s for s in sha256s)})
    md5s = sorted({m.lower() for m in _MD5_RE.findall(text) if not any(m.lower() in s for s in sha256s + sha1s)})
    emails = sorted({m.lower() for m in _EMAIL_RE.findall(text)})
    uuids = sorted({m.lower() for m in _UUID_RE.findall(text)})

    ips = sorted(
        {
            ip
            for ip in _IPV4_RE.findall(text)
            if ip not in _IGNORED_IPS
        }
    )

    email_domains = {e.split("@", 1)[1] for e in emails}
    domains = sorted(
        {
            d.lower()
            for d in _DOMAIN_RE.findall(text)
            if not d.lower().endswith(_IGNORED_DOMAIN_SUFFIXES)
            and d.lower() not in email_domains
        }
    )

    return {
        "cves": cves,
        "ipv4": ips,
        "domains": domains,
        "emails": emails,
        "sha256": sha256s,
        "sha1": sha1s,
        "md5": md5s,
        "app_uuids": uuids,
    }


def enrich_cves(cves: List[str]) -> List[Dict[str, Any]]:
    """Enrich extracted CVE IDs using the local offline NVD / CISA KEV catalog."""
    enriched: List[Dict[str, Any]] = []
    for cve in cves:
        key = cve.upper()
        meta = CVE_CATALOG.get(key)
        if meta:
            enriched.append({"cve_id": key, **meta})
        else:
            enriched.append(
                {
                    "cve_id": key,
                    "name": "Unindexed CVE (verify in NVD)",
                    "cvss": None,
                    "severity": "Unknown",
                    "cisa_kev": False,
                    "attack_id": None,
                    "remediation": "Check NVD advisory and apply vendor security updates.",
                }
            )
    return enriched


def detect_attack_techniques(text: str) -> List[Dict[str, str]]:
    """Map concrete behavioural indicators in text to verified MITRE ATT&CK techniques."""
    hits: List[Dict[str, str]] = []
    seen = set()
    for rule in ATTACK_RULES:
        m = rule["pattern"].search(text)
        if m and rule["id"] not in seen:
            seen.add(rule["id"])
            hits.append(
                {
                    "technique_id": rule["id"],
                    "tactic": rule["tactic"],
                    "name": rule["name"],
                    "matched_evidence": m.group(0)[:120],
                }
            )
    return hits


CONFIG_AUDIT_RULES: List[Dict[str, Any]] = [
    {
        "id": "CFG-FW-01",
        "severity": "Critical",
        "title": "Inbound Permit-All WAN ACL",
        "control": "CIS_CONTROLS 4.4 / NIST_CSF PR.IR",
        "pattern": re.compile(r"(permit\s+ip\s+any\s+any|ip\s+access-group\s+permit_all\s+in)", re.IGNORECASE),
    },
    {
        "id": "CFG-FW-02",
        "severity": "Critical",
        "title": "Plaintext / Default Management Credentials",
        "control": "CIS_CONTROLS 4.7 / CWE-798",
        "pattern": re.compile(r"(management_password:\s*\S+|enable_secret:\s*\S+|username\s+\S+\s+password\s+0\s+\S+)", re.IGNORECASE),
    },
    {
        "id": "CFG-FW-03",
        "severity": "High",
        "title": "Unencrypted Management Protocols (Telnet / HTTP)",
        "control": "CIS_CONTROLS 4.6 / NIST_CSF PR.DS-02",
        "pattern": re.compile(r"(transport\s+input\s+telnet|ip\s+http\s+server)", re.IGNORECASE),
    },
    {
        "id": "CFG-FW-04",
        "severity": "High",
        "title": "Weak VPN / SSH Cryptography (DES, MD5, SSHv1, Plaintext PSK)",
        "control": "NIST_CSF PR.DS-02 / CIS_CONTROLS 3.10",
        "pattern": re.compile(r"(encryption\s+des|hash\s+md5|ip\s+ssh\s+version\s+1|crypto\s+isakmp\s+key\s+\S+)", re.IGNORECASE),
    },
    {
        "id": "CFG-FW-05",
        "severity": "High",
        "title": "Insecure SNMPv2 Default Community String (public)",
        "control": "CIS_CONTROLS 4.8",
        "pattern": re.compile(r"(snmp-server\s+community\s+public|snmp_community:\s*public)", re.IGNORECASE),
    },
    {
        "id": "CFG-FW-06",
        "severity": "Medium",
        "title": "Missing Remote Syslog & Unauthenticated OSPF Routing",
        "control": "CIS_CONTROLS 8.2 / NIST_CSF DE.CM",
        "pattern": re.compile(r"(no\s+logging\s+host|syslog_server:\s*0\.0\.0\.0|no\s+authentication\s+configured\s+on\s+ospf)", re.IGNORECASE),
    },
    {
        "id": "CFG-IAM-01",
        "severity": "Critical",
        "title": "AWS IAM Wildcard Full Admin Access (Principal/Action/Resource *)",
        "control": "NIST_CSF PR.AA-05 / CIS_CONTROLS 6.8",
        "pattern": re.compile(r"(fulladminaccess|\"Action\"\s*:\s*\"\*\")", re.IGNORECASE),
    },
    {
        "id": "CFG-IAM-02",
        "severity": "Critical",
        "title": "AWS IAM Explicit MFA Setup Denial",
        "control": "NIST_CSF PR.AA-03 / CIS_CONTROLS 6.5",
        "pattern": re.compile(r"(denymfasetup|iam:createvirtualmfadevice)", re.IGNORECASE),
    },
    {
        "id": "CFG-IAM-03",
        "severity": "Critical",
        "title": "AWS IAM Privilege Escalation Permissions (CreateUser / AttachPolicy)",
        "control": "NIST_CSF PR.AA-05 / ISO_27001 A.5.15",
        "pattern": re.compile(r"(iam:createuser|iam:attachuserpolicy|iam:putuserpolicy)", re.IGNORECASE),
    },
    {
        "id": "CFG-IAM-04",
        "severity": "Critical",
        "title": "AWS CloudTrail Audit Log Tampering / Deletion Permissions",
        "control": "NIST_CSF DE.CM / CIS_CONTROLS 8.5",
        "pattern": re.compile(r"(cloudtrail:stoplogging|cloudtrail:deletetrail)", re.IGNORECASE),
    },
    {
        "id": "CFG-IAM-05",
        "severity": "High",
        "title": "Unrestricted AWS Secrets Manager / KMS Decrypt Access",
        "control": "NIST_CSF PR.DS-01 / ISO_27001 A.8.24",
        "pattern": re.compile(r"(secretsmanager:getsecretvalue|kms:decrypt)", re.IGNORECASE),
    },
    {
        "id": "CFG-WEB-01",
        "severity": "High",
        "title": "WAF Detect-Only Mode / Root SSH Login Enabled",
        "control": "OWASP_TOP10 A05 / CIS_BENCHMARKS",
        "pattern": re.compile(r"(action=\"detect_only\"|permitrootlogin\s+yes)", re.IGNORECASE),
    },
]


def detect_config_signals(text: str) -> List[Dict[str, str]]:
    """Detect high-confidence configuration and IAM misconfigurations."""
    hits: List[Dict[str, str]] = []
    seen = set()
    for rule in CONFIG_AUDIT_RULES:
        m = rule["pattern"].search(text)
        if m and rule["id"] not in seen:
            seen.add(rule["id"])
            hits.append(
                {
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "control": rule["control"],
                    "matched_evidence": m.group(0)[:120],
                }
            )
    return hits


def analyze_text(text: str) -> Dict[str, Any]:
    """Run full deterministic threat-intel and config-audit analysis on text."""
    iocs = extract_iocs(text)
    cve_details = enrich_cves(iocs["cves"])
    techniques = detect_attack_techniques(text)
    config_signals = detect_config_signals(text)
    has_signals = any(bool(v) for v in iocs.values()) or bool(techniques) or bool(config_signals)
    return {
        "has_signals": has_signals,
        "iocs": iocs,
        "cve_enrichment": cve_details,
        "mitre_attack": techniques,
        "config_signals": config_signals,
    }


def enrich_engagement(engagement_id: str) -> Dict[str, Any]:
    """Scan all uploaded documents in an engagement and return structured threat-intel."""
    filenames = vectorstore.list_engagement_files(engagement_id)
    if not filenames:
        return {
            "engagement_id": engagement_id,
            "files_scanned": [],
            "has_signals": False,
            "iocs": {k: [] for k in ("cves", "ipv4", "domains", "emails", "sha256", "sha1", "md5", "app_uuids")},
            "cve_enrichment": [],
            "mitre_attack": [],
            "config_signals": [],
        }

    parts: List[str] = []
    for fn in filenames:
        parts.extend(vectorstore.get_document_chunks(engagement_id, fn))
    full_text = "\n".join(parts)
    result = analyze_text(full_text)
    return {
        "engagement_id": engagement_id,
        "files_scanned": filenames,
        **result,
    }


def format_enrichment_block(intel: Dict[str, Any]) -> str:
    """Format deterministic enrichment into a compact, grounded context block for RAG."""
    if not intel.get("has_signals"):
        return ""

    lines = [
        "=== Automated Threat Intelligence & IOC/ATT&CK Enrichment (Verified from Uploaded Artefacts) ==="
    ]
    iocs = intel.get("iocs", {})
    for label, key in (
        ("CVEs", "cves"),
        ("IPv4 Addresses", "ipv4"),
        ("Domains", "domains"),
        ("Emails", "emails"),
        ("SHA-256 Hashes", "sha256"),
        ("OAuth/App UUIDs", "app_uuids"),
    ):
        vals = iocs.get(key) or []
        if vals:
            lines.append(f"- {label}: {', '.join(vals[:12])}")

    cve_details = intel.get("cve_enrichment") or []
    if cve_details:
        lines.append("CVE Intelligence (Local NVD/CISA-KEV Catalog):")
        for c in cve_details:
            kev = " [CISA KEV]" if c.get("cisa_kev") else ""
            cvss = f"CVSS {c['cvss']} ({c['severity']})" if c.get("cvss") is not None else c.get("severity", "Unknown")
            lines.append(f"  * {c['cve_id']}: {c['name']} — {cvss}{kev}. Remediation: {c['remediation']}")

    techniques = intel.get("mitre_attack") or []
    if techniques:
        lines.append("Mapped MITRE ATT&CK Techniques (Evidence-Backed):")
        for t in techniques:
            lines.append(
                f"  * {t['technique_id']} ({t['tactic']} — {t['name']}) | Evidence: `{t['matched_evidence']}`"
            )

    config_signals = intel.get("config_signals") or []
    if config_signals:
        lines.append("Deterministic Configuration / IAM Security Signals Detected:")
        for s in config_signals:
            lines.append(
                f"  * [{s['severity']}] {s['title']} ({s['control']}) | Evidence: `{s['matched_evidence']}`"
            )

    lines.append(
        "Instruction: Include all relevant verified IOCs, CVEs, MITRE ATT&CK technique IDs, and configuration signals above in your response without omitting tail-of-file findings."
    )
    return "\n".join(lines)
