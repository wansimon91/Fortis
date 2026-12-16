"""Offline unit tests for Stage 3 RAG Improvements:
- Role-aware framework retrieval boosting
- Full-document coverage for compact engagements
- Deterministic firewall & IAM config signal pre-scanner
"""
from pathlib import Path

from core import rag, store, threat_intel, vectorstore
from core.frameworks import seed_all_frameworks

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_role_aware_framework_boost_cti_includes_mitre_attack():
    store.init_db()
    seed_all_frameworks()
    eng = store.create_engagement("RoleBoostCo", "CTI Boost")
    ctx = rag.build_context_block(eng["id"], "Analyze credential dumping and ransomware execution", role="cti")
    assert "MITRE_ATTACK" in ctx


def test_role_aware_framework_boost_code_includes_cwe_or_owasp():
    store.init_db()
    seed_all_frameworks()
    eng = store.create_engagement("RoleBoostCo", "Code Boost")
    ctx = rag.build_context_block(eng["id"], "Check SQL injection and command injection", role="code")
    assert "CWE_TOP25" in ctx or "OWASP_TOP10" in ctx


def test_compact_full_doc_coverage_preserves_tail_chunk():
    store.init_db()
    eng = store.create_engagement("CompactCo", "Tail Coverage")
    chunks = [f"Section {i}: standard baseline configuration settings." for i in range(8)]
    chunks.append("TAIL_MARKER_OSPF_UNAUTH: no logging host and router ospf without authentication")
    vectorstore.add_user_document_chunks(eng["id"], "fw.txt", chunks)

    # Even with top_k_user_doc=6, compact full-doc merge preserves chunk 8
    ctx = rag.build_context_block(eng["id"], "Review section 0 baseline")
    assert "TAIL_MARKER_OSPF_UNAUTH" in ctx


def test_config_signals_detected_on_firewall_and_iam_labs():
    fw_text = (REPO_ROOT / "training" / "sample-lab-docs" / "firewall-config.txt").read_text(encoding="utf-8")
    fw_signals = threat_intel.detect_config_signals(fw_text)
    fw_ids = {s["rule_id"] for s in fw_signals}
    assert {"CFG-FW-01", "CFG-FW-02", "CFG-FW-03", "CFG-FW-04", "CFG-FW-05", "CFG-FW-06"}.issubset(fw_ids)

    iam_text = (REPO_ROOT / "training" / "sample-lab-docs" / "iam-policy.json").read_text(encoding="utf-8")
    iam_signals = threat_intel.detect_config_signals(iam_text)
    iam_ids = {s["rule_id"] for s in iam_signals}
    assert {"CFG-IAM-01", "CFG-IAM-02", "CFG-IAM-03", "CFG-IAM-04", "CFG-IAM-05"}.issubset(iam_ids)
