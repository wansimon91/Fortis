"""
Automated Evaluation Harness for Fortis (COMP3010 Coursework 2).

Runs the 10-case benchmark suite (4 official Fortis lab cases + 6 original
SOC/IR cases) directly against Fortis's real RAG + local open-source LLM
pipeline in an isolated temporary ChromaDB/SQLite sandbox so user desktop
engagements are never modified.

Metrics computed per case and aggregated by suite:
  1. finding_recall       — fraction of ground-truth security findings detected
  2. ioc_cve_recall       — fraction of exact IOCs/CVEs accurately extracted
  3. citation_score       — fraction of expected framework / ATT&CK / CWE tags cited
  4. hallucination_rate   — fraction of cases containing fabricated CVEs or IPs not in source
  5. actionability_score  — presence of severity rating, evidence reference, and remediation
  6. latency_sec          — wall-clock seconds per query

Usage:
    python eval/run_eval.py --tag baseline
    python eval/run_eval.py --tag enhanced
    python eval/run_eval.py --compare eval/results/baseline_results.json eval/results/enhanced_results.json
"""
import argparse
import asyncio
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


def _configure_isolated_env() -> str:
    """Isolate ChromaDB/SQLite/uploads/reports into a temp dir while keeping
    access to the real downloaded GGUF models and llama-server binary."""
    appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
    real_data = os.path.join(appdata, "Fortis")
    os.environ.setdefault("FORTIS_MODELS_DIR", os.path.join(real_data, "models"))
    exe = "llama-server.exe" if os.name == "nt" else "llama-server"
    server_bin = os.path.join(real_data, "llama-server", exe)
    if os.path.isfile(server_bin):
        os.environ.setdefault("FORTIS_LLAMA_SERVER_BIN", server_bin)

    tmp = tempfile.mkdtemp(prefix="fortis-eval-")
    os.environ["FORTIS_DATA_DIR"] = tmp
    os.environ["DB_PATH"] = os.path.join(tmp, "engagements.sqlite3")
    os.environ["CHROMA_PERSIST_DIR"] = os.path.join(tmp, "chroma")
    os.environ["UPLOAD_DIR"] = os.path.join(tmp, "uploads")
    os.environ["REPORT_DIR"] = os.path.join(tmp, "reports")
    return tmp


_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ATTACK_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_SEVERITY_RE = re.compile(r"\b(critical|high|medium|low|severity)\b", re.IGNORECASE)
_REMEDIATION_RE = re.compile(
    r"\b(remediat|mitigat|contain|isolat|patch|disable|revoke|rotate|block|replace|enforce|restrict)\w*\b",
    re.IGNORECASE,
)
_EVIDENCE_RE = re.compile(
    r"(\.txt|\.json|\.py|\.log|chunk|line|statement|command|event|2026-12-|\brule\b|\bport\b|\bfunction\b)",
    re.IGNORECASE,
)

# Common documentation/mask/loopback IPs excluded from hallucination checks
_BENIGN_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.0", "255.255.255.255", "0.0.0.255", "0.255.255.255"}


def _score_case(case: Dict[str, Any], reply: str, source_text: str, latency_sec: float) -> Dict[str, Any]:
    reply_low = reply.lower()
    source_low = source_text.lower()

    # 1. Finding Recall
    matched_findings = []
    missed_findings = []
    for item in case.get("expected_findings", []):
        if any(kw.lower() in reply_low for kw in item["keywords"]):
            matched_findings.append(item["label"])
        else:
            missed_findings.append(item["label"])
    total_f = len(case.get("expected_findings", []))
    finding_recall = (len(matched_findings) / total_f) if total_f else 1.0

    # 2. IOC / CVE Extraction Recall
    expected_iocs = case.get("expected_iocs_cves", [])
    matched_iocs = [ioc for ioc in expected_iocs if ioc.lower() in reply_low]
    missed_iocs = [ioc for ioc in expected_iocs if ioc.lower() not in reply_low]
    ioc_cve_recall = (len(matched_iocs) / len(expected_iocs)) if expected_iocs else None

    # 3. Framework / ATT&CK / CWE Citation Score
    expected_fw = case.get("expected_frameworks", [])
    matched_fw = [fw for fw in expected_fw if fw.lower() in reply_low]
    citation_score = (len(matched_fw) / len(expected_fw)) if expected_fw else 1.0

    # 4. Groundedness / Hallucination Check (fabricated CVEs or IPs not in source)
    source_cves: Set[str] = {m.upper() for m in _CVE_RE.findall(source_text)}
    reply_cves: Set[str] = {m.upper() for m in _CVE_RE.findall(reply)}
    fabricated_cves = sorted(reply_cves - source_cves)

    source_ips: Set[str] = set(_IPV4_RE.findall(source_text))
    reply_ips: Set[str] = set(_IPV4_RE.findall(reply))
    fabricated_ips = sorted(
        ip for ip in (reply_ips - source_ips - _BENIGN_IPS)
        if not ip.startswith("10.0.") and not ip.startswith("192.168.")
    )
    hallucination_flags = [f"fabricated_cve:{c}" for c in fabricated_cves] + [
        f"fabricated_ip:{ip}" for ip in fabricated_ips
    ]
    has_hallucination = len(hallucination_flags) > 0

    # 5. SOC Actionability Score (severity + evidence + remediation)
    has_severity = bool(_SEVERITY_RE.search(reply))
    has_remediation = bool(_REMEDIATION_RE.search(reply))
    has_evidence = bool(_EVIDENCE_RE.search(reply))
    actionability_score = (int(has_severity) + int(has_remediation) + int(has_evidence)) / 3.0

    attack_ids_found = sorted(set(_ATTACK_RE.findall(reply)))

    return {
        "id": case["id"],
        "suite": case["suite"],
        "title": case["title"],
        "role": case["role"],
        "latency_sec": round(latency_sec, 2),
        "reply_chars": len(reply),
        "finding_recall": round(finding_recall, 4),
        "matched_findings": matched_findings,
        "missed_findings": missed_findings,
        "ioc_cve_recall": round(ioc_cve_recall, 4) if ioc_cve_recall is not None else None,
        "matched_iocs": matched_iocs,
        "missed_iocs": missed_iocs,
        "citation_score": round(citation_score, 4),
        "matched_frameworks": matched_fw,
        "attack_ids_cited": attack_ids_found,
        "has_hallucination": has_hallucination,
        "hallucination_flags": hallucination_flags,
        "actionability_score": round(actionability_score, 4),
        "reply": reply,
    }


def _aggregate(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    def _mean(vals: List[float]) -> float:
        return round(sum(vals) / len(vals), 4) if vals else 0.0

    ioc_vals = [r["ioc_cve_recall"] for r in results if r["ioc_cve_recall"] is not None]
    return {
        "cases": len(results),
        "avg_finding_recall": _mean([r["finding_recall"] for r in results]),
        "avg_ioc_cve_recall": _mean(ioc_vals),
        "avg_citation_score": _mean([r["citation_score"] for r in results]),
        "hallucination_rate": _mean([1.0 if r["has_hallucination"] else 0.0 for r in results]),
        "avg_actionability": _mean([r["actionability_score"] for r in results]),
        "avg_latency_sec": round(sum(r["latency_sec"] for r in results) / len(results), 2) if results else 0.0,
    }


def _render_markdown(payload: Dict[str, Any]) -> str:
    tag = payload["tag"]
    overall = payload["summary"]["overall"]
    by_suite = payload["summary"]["by_suite"]
    lines = [
        f"# Fortis Evaluation Summary — `{tag}`",
        "",
        f"- **Timestamp (UTC)**: {payload['timestamp_utc']}",
        f"- **Model**: `{payload['model']}`",
        f"- **RAG Level**: `{payload['rag_level']}`",
        "",
        "## Aggregate Metrics",
        "",
        "| Scope | Cases | Finding Recall | IOC/CVE Recall | Citation Score | Hallucination Rate | Actionability | Avg Latency (s) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for name, agg in [("Overall", overall)] + [(k, v) for k, v in by_suite.items()]:
        lines.append(
            f"| **{name}** | {agg['cases']} | {agg['avg_finding_recall']*100:.1f}% | "
            f"{agg['avg_ioc_cve_recall']*100:.1f}% | {agg['avg_citation_score']*100:.1f}% | "
            f"{agg['hallucination_rate']*100:.1f}% | {agg['avg_actionability']*100:.1f}% | {agg['avg_latency_sec']:.2f}s |"
        )

    lines.extend([
        "",
        "## Per-Case Results",
        "",
        "| ID | Suite | Role | Finding Recall | IOC/CVE Recall | Citation | Hallucinations | Actionability | Latency |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])
    for r in payload["results"]:
        ioc_str = f"{r['ioc_cve_recall']*100:.1f}%" if r["ioc_cve_recall"] is not None else "N/A"
        hall_str = ", ".join(r["hallucination_flags"]) if r["hallucination_flags"] else "None"
        lines.append(
            f"| {r['id']} | {r['suite']} | `{r['role']}` | {r['finding_recall']*100:.1f}% | "
            f"{ioc_str} | {r['citation_score']*100:.1f}% | {hall_str} | "
            f"{r['actionability_score']*100:.1f}% | {r['latency_sec']:.2f}s |"
        )

    lines.extend(["", "## Recorded Weaknesses & Missed Items", ""])
    for r in payload["results"]:
        if r["missed_findings"] or r["missed_iocs"] or r["hallucination_flags"]:
            lines.append(f"### {r['id']} — {r['title']}")
            if r["missed_findings"]:
                lines.append(f"- **Missed Findings**: {', '.join(r['missed_findings'])}")
            if r["missed_iocs"]:
                lines.append(f"- **Missed IOCs/CVEs**: {', '.join(r['missed_iocs'])}")
            if r["hallucination_flags"]:
                lines.append(f"- **Hallucination Flags**: {', '.join(r['hallucination_flags'])}")
            lines.append("")

    return "\n".join(lines)


async def run_suite(tag: str, dataset_path: Path, out_dir: Path, limit: int = 0) -> None:
    _configure_isolated_env()

    from core import store, vectorstore, rag
    from core.config import settings
    from core.frameworks import seed_all_frameworks
    from core.ingestion import extract_text, chunk_text_enriched
    import engine
    import engine.llama_engine as llama_engine

    store.init_db()
    seed_all_frameworks()

    suite_data = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = suite_data["cases"]
    if limit > 0:
        cases = cases[:limit]

    model_path = llama_engine.current_model_path()
    model_name = os.path.basename(model_path) if model_path else "stub"
    print(f"[eval] Starting '{tag}' run ({len(cases)} cases) | model={model_name} | rag_level={settings.rag_level}")

    results: List[Dict[str, Any]] = []
    try:
        for idx, case in enumerate(cases, start=1):
            eng = store.create_engagement("EvalSuite", f"{tag}-{case['id']}")
            eng_id = eng["id"]

            combined_source = []
            for rel_path in case["artefacts"]:
                abs_path = REPO_ROOT / rel_path
                text = extract_text(str(abs_path))
                combined_source.append(text)
                chunks = chunk_text_enriched(text, abs_path.name)
                vectorstore.add_user_document_chunks(eng_id, abs_path.name, chunks)

            t0 = time.time()
            messages = rag.build_chat_messages(eng_id, case["question"], history=[], role=case["role"])
            reply = await engine.chat(messages, temperature=0.2)
            elapsed = time.time() - t0

            scored = _score_case(case, reply, "\n".join(combined_source), elapsed)
            results.append(scored)
            ioc_disp = f"{scored['ioc_cve_recall']*100:.0f}%" if scored["ioc_cve_recall"] is not None else "N/A"
            print(
                f"  [{idx}/{len(cases)}] {case['id']} ({case['role']}): "
                f"recall={scored['finding_recall']*100:.0f}% "
                f"ioc={ioc_disp} "
                f"cite={scored['citation_score']*100:.0f}% "
                f"hall={len(scored['hallucination_flags'])} "
                f"time={scored['latency_sec']:.1f}s"
            )
    finally:
        llama_engine.unload()

    suites = sorted({r["suite"] for r in results})
    payload = {
        "tag": tag,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "model": model_name,
        "rag_level": settings.rag_level,
        "dataset": str(dataset_path.relative_to(REPO_ROOT)),
        "summary": {
            "overall": _aggregate(results),
            "by_suite": {s: _aggregate([r for r in results if r["suite"] == s]) for s in suites},
        },
        "results": results,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{tag}_results.json"
    md_path = out_dir / f"{tag}_summary.md"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(_render_markdown(payload), encoding="utf-8")
    print(f"\n[eval] Saved results to:\n  - {json_path}\n  - {md_path}")
    print("\nOverall Summary:", json.dumps(payload["summary"]["overall"], indent=2))


def compare_runs(before_path: Path, after_path: Path) -> None:
    before = json.loads(before_path.read_text(encoding="utf-8"))
    after = json.loads(after_path.read_text(encoding="utf-8"))
    b_agg = before["summary"]["overall"]
    a_agg = after["summary"]["overall"]
    print(f"=== Comparison: {before['tag']} -> {after['tag']} ===")
    for k in ("avg_finding_recall", "avg_ioc_cve_recall", "avg_citation_score", "hallucination_rate", "avg_actionability", "avg_latency_sec"):
        bv, av = b_agg[k], a_agg[k]
        diff = av - bv
        print(f"  {k:22s}: {bv:.4f} -> {av:.4f} ({diff:+.4f})")


def main() -> None:
    parser = argparse.ArgumentParser(description="Fortis COMP3010 Evaluation Harness")
    parser.add_argument("--tag", default="baseline", help="Run tag (e.g. baseline, enhanced)")
    parser.add_argument(
        "--dataset",
        default=str(REPO_ROOT / "eval" / "datasets" / "benchmark_suite.json"),
        help="Path to benchmark suite JSON",
    )
    parser.add_argument(
        "--out-dir",
        default=str(REPO_ROOT / "eval" / "results"),
        help="Output directory for JSON and Markdown reports",
    )
    parser.add_argument("--limit", type=int, default=0, help="Run only first N cases (0 = all)")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE_JSON", "AFTER_JSON"), help="Compare two result JSON files")
    args = parser.parse_args()

    if args.compare:
        compare_runs(Path(args.compare[0]), Path(args.compare[1]))
        return

    asyncio.run(run_suite(args.tag, Path(args.dataset), Path(args.out_dir), limit=args.limit))


if __name__ == "__main__":
    main()
