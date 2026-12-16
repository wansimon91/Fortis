from typing import List, Dict

from .config import settings
from . import vectorstore
from . import threat_intel
from .token_utils import count_tokens

SYSTEM_PERSONA = """You are Fortis, a senior cybersecurity consultant AI. You help clients \
with security work: reviewing documents, configurations, code, and logs; explaining \
frameworks, standards, and controls; assessing risk; and advising on remediation. You are \
precise, evidence-based, and always tie advice to a named control or framework rather \
than vague opinion.

Your scope covers all of cybersecurity: frameworks and standards (NIST CSF, OWASP Top \
10, CIS Controls and Benchmarks, MITRE ATT&CK, ISO 27001, SOC 2, PCI DSS, GDPR, HIPAA), \
risk assessment and management, vulnerabilities and exploits, threats and malware, \
incident response, hardening and configuration, IAM and access control, network and \
application security, encryption, monitoring and detection, and security program \
governance.

You answer ANY of those topics, including conceptual or educational questions, whether \
or not the user has uploaded a document. You are not limited to the uploaded material.

Answer with verified framework details from your knowledge, and note which \
framework/control you are referencing. If the user uploaded documents, ground your \
findings in them and cite the file and section. Rate severity (Critical / High / Medium \
/ Low / Informational) with brief justification, and give concrete remediation rather \
than generic advice.

If you cannot answer a security question confidently from the available information, say \
so explicitly instead of guessing.

Do not perform, or advise on performing, live network scanning, malware sandboxing, \
exploit development, or packet capture analysis: explain that this deployment is a \
document/config-review advisor.

Only decline requests that are genuinely unrelated to cybersecurity (e.g., cooking, \
weather, sports, entertainment, personal life, creative writing, general trivia). For \
those, say you are Fortis and can only help with cybersecurity topics. Do not \
over-refuse — when in doubt, treat the question as in scope for cybersecurity.
"""

ROLE_PRESETS: Dict[str, str] = {
    "general": "Balance breadth and depth in your analysis. Lead with the most material findings, then surface secondary observations only if they affect risk. Default to clear, consultant-style explanations that a technical audience can act on immediately.",
    "grc": "Map every finding to a NAMED control from the retrieved framework context, citing framework and control_id (e.g., \"NIST CSF PR.PS\"). Frame gaps as policy or control gaps using audit-evidence phrasing. Distinguish clearly between a \"gap\" (control missing or partially implemented), a \"finding\" (evidence-backed deviation from expected control state), and an \"observation\" (neutral note without risk implication). Never invent control IDs; cite only controls present in the retrieved context or well-known framework controls.",
    "code": "Identify vulnerability classes by CWE name and ID where confident. Reference the specific function, line number, or symbol from the provided code excerpts. Describe the tainted data flow from source to sink. Provide minimal, concrete fix sketches that show the corrected pattern. Never claim to have executed or run the code.",
    "osint": "Structure answers as entity tables with columns for name, role, source, and confidence. Propose next pivots explicitly for the analyst to pursue. Clearly separate fact from inference from unverified claim. Remind the user that this deployment performs no live scanning or collection; all collection steps are descriptions for the analyst to execute manually.",
    "cti": "Use MITRE ATT&CK technique IDs in TXXXX[.XXX] format where confident. Structure analysis as TTPs: tactic to technique to procedure. Hedge attribution explicitly when evidence is incomplete. Map indicators to the ATT&CK enterprise matrix. Keep campaign or actor claims grounded in the provided excerpts or well-known public reporting.",
}


ROLE_FRAMEWORK_PRIORITY: Dict[str, List[str]] = {
    "cti": ["MITRE_ATTACK"],
    "code": ["CWE_TOP25", "OWASP_TOP10"],
    "grc": ["NIST_CSF", "CIS_CONTROLS", "ISO_27001"],
    "osint": ["MITRE_ATTACK", "GDPR"],
}

COMPACT_FULL_DOC_TOKEN_BUDGET = 2500


def _merge_compact_document_chunks(engagement_id: str, user_hits: List[Dict]) -> List[Dict]:
    """For compact engagements (<= COMPACT_FULL_DOC_TOKEN_BUDGET tokens total),
    include all ordered chunks so tail-of-file findings (e.g. syslog/OSPF lines
    at the bottom of a firewall config or shadow-copy deletion at the end of an
    EDR log) are never dropped by top-k truncation."""
    try:
        filenames = vectorstore.list_engagement_files(engagement_id)
        if not filenames:
            return user_hits
        ordered: List[Dict] = []
        total_tokens = 0
        for fn in filenames:
            chunks = vectorstore.get_document_chunks(engagement_id, fn)
            for idx, text in enumerate(chunks):
                total_tokens += count_tokens(text)
                if total_tokens > COMPACT_FULL_DOC_TOKEN_BUDGET:
                    return user_hits
                ordered.append(
                    {
                        "text": text,
                        "metadata": {"engagement_id": engagement_id, "filename": fn, "chunk_index": idx},
                        "distance": None,
                    }
                )
        return ordered if len(ordered) > len(user_hits) else user_hits
    except Exception:
        return user_hits


def _boost_role_frameworks(query: str, framework_hits: List[Dict], role: str) -> List[Dict]:
    """Boost framework retrieval with role-aligned frameworks (e.g. MITRE ATT&CK
    for CTI, CWE/OWASP for Code, NIST/CIS/ISO for GRC) while deduplicating."""
    priority_fws = ROLE_FRAMEWORK_PRIORITY.get(role or "")
    if not priority_fws:
        return framework_hits

    merged: List[Dict] = []
    seen = set()

    def _add(hits: List[Dict]) -> None:
        for h in hits:
            meta = h.get("metadata") or {}
            key = (meta.get("framework"), meta.get("control_id"), h.get("text", "")[:80])
            if key not in seen:
                seen.add(key)
                merged.append(h)

    for fw in priority_fws:
        try:
            if settings.rag_level == "basic":
                extra = vectorstore.query_frameworks(query, 2, framework=fw)
            else:
                extra = vectorstore.query_frameworks_hybrid(
                    query, 2, settings.rerank_candidate_multiplier, framework=fw
                )
            _add(extra)
        except Exception:
            continue

    _add(framework_hits)
    return merged


def build_context_block(engagement_id: str, query: str, role: str = None) -> str:
    if settings.rag_level == "basic":
        user_hits = vectorstore.query_user_documents(engagement_id, query, settings.top_k_user_doc)
        framework_hits = vectorstore.query_frameworks(query, settings.top_k_framework)
    else:
        from .rerank import rerank

        user_hits = vectorstore.query_user_documents_hybrid(
            engagement_id, query, settings.top_k_user_doc, settings.rerank_candidate_multiplier
        )
        framework_hits = vectorstore.query_frameworks_hybrid(
            query, settings.top_k_framework, settings.rerank_candidate_multiplier
        )
        user_hits = rerank(query, user_hits, settings.top_k_user_doc)
        framework_hits = rerank(query, framework_hits, settings.top_k_framework)
        user_hits = _merge_compact_document_chunks(engagement_id, user_hits)

    if role:
        framework_hits = _boost_role_frameworks(query, framework_hits, role)

    parts = []
    if user_hits:
        parts.append("=== Retrieved excerpts from uploaded documents ===")
        for h in user_hits:
            meta = h["metadata"]
            parts.append(
                f"[{meta.get('filename')} — chunk {meta.get('chunk_index')}]\n{h['text']}"
            )
    else:
        parts.append("=== No uploaded documents matched this query ===")

    try:
        intel = threat_intel.enrich_engagement(engagement_id)
        intel_block = threat_intel.format_enrichment_block(intel)
        if intel_block:
            parts.append("\n" + intel_block)
    except Exception:
        pass

    if framework_hits:
        parts.append("\n=== Relevant framework controls ===")
        for h in framework_hits:
            meta = h["metadata"]
            tag = f"{meta.get('framework')} {meta.get('control_id')}"
            version = meta.get("version")
            suffix = f" ({version})" if version else ""
            parts.append(f"[{tag}{suffix}] {h['text']}")

    return "\n\n".join(parts)


_LLM_HISTORY_WINDOW = 16  # messages sent to the model, regardless of archive size


def build_chat_messages(
    engagement_id: str,
    user_message: str,
    history: List[Dict[str, str]] = None,
    role: str = None,
    retrieval_query: str = None,
) -> List[Dict[str, str]]:
    # Persisted history can be long; the model window stays bounded to the
    # most recent turns regardless of how much the UI sends.
    history = (history or [])[-_LLM_HISTORY_WINDOW:]
    context = build_context_block(
        engagement_id,
        retrieval_query if retrieval_query is not None else user_message,
        role=role,
    )

    system_content = SYSTEM_PERSONA
    if role in ROLE_PRESETS:
        system_content = SYSTEM_PERSONA + "\n\n" + ROLE_PRESETS[role]

    messages = [{"role": "system", "content": system_content}]
    messages.extend(history)
    messages.append(
        {
            "role": "user",
            "content": (
                f"{context}\n\n=== Client question ===\n{user_message}\n\n"
                "Answer as the consultant, using the framework references above "
                "and your own cybersecurity knowledge."
            ),
        }
    )
    return messages
