#API_KEY = os.environ.get("AI_DEFENSE_API_KEY", "b8a30fd0b1551f4cddc29b1b5d406af489f9eb2d3056a637fd7c5355445d6d3c")


#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""
Batch Hugging Face Repository Scanner for Cisco AI Defense.
Features Opcode Heuristics and Static Disassembly threat detection
with streamlined CLI tables (Artifact, Status, Severity, MDL Code, Format)
and machine-readable JSON reports.
"""

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

from aidefense import Config
from aidefense.modelscan import ModelScanClient
from aidefense.modelscan.models import (
    Auth,
    HuggingFaceAuth,
    ModelRepoConfig,
    ScanStatus,
    URLType,
)

# ----------------------------------------------------------------------
# Configuration & Credentials
# ----------------------------------------------------------------------
API_KEY = os.environ.get("AI_DEFENSE_API_KEY", "YOUR_MANAGEMENT_API_KEY")
BASE_URL = os.environ.get("AI_DEFENSE_BASE_URL", "https://api.security.cisco.com")
HF_TOKEN = os.environ.get("HF_TOKEN", None)

# Default Hugging Face repositories to scan
DEFAULT_REPOSITORIES = [
    "https://huggingface.co/drhyrum/bert-tiny-torch-vuln/tree/main",
    "https://huggingface.co/distilbert/distilbert-base-uncased",
    "https://huggingface.co/warmiros/unsafe_models",
    "https://huggingface.co/Madans/twitter-roberta-base-sentiment-unsafe",
]

def sanitize_hf_url(url: str) -> str:
    """Normalizes Hugging Face URLs by stripping branch/tree/blob path segments."""
    cleaned = url.strip()
    if cleaned.startswith("hf://"):
        cleaned = f"https://huggingface.co/{cleaned[5:]}"
    cleaned = re.sub(r"/(tree|blob)/[^/]+.*$", "", cleaned)
    return cleaned.rstrip("/")

def extract_repo_display_name(url: str) -> str:
    """Extracts a clean 'org/model-name' label from a full Hugging Face URL."""
    sanitized = sanitize_hf_url(url)
    parts = sanitized.split("huggingface.co/")
    return parts[-1] if len(parts) > 1 else sanitized

def detect_format(file_path: str) -> str:
    """Helper to detect model format from file extension."""
    ext = Path(file_path).suffix.lower()
    format_map = {
        ".bin": "PyTorch (.bin)",
        ".pt": "PyTorch (.pt)",
        ".pth": "PyTorch (.pth)",
        ".safetensors": "Safetensors",
        ".onnx": "ONNX (.onnx)",
        ".pkl": "Pickle (.pkl)",
        ".pickle": "Pickle (.pkl)",
        ".joblib": "Joblib (.joblib)",
        ".h5": "HDF5/Keras (.h5)",
        ".keras": "Keras v3",
        ".txt": "Manifest",
        ".toml": "Manifest",
        ".lock": "Manifest",
        ".yaml": "Manifest",
        ".json": "JSON Config",
    }
    return format_map.get(ext, ext.upper().lstrip(".") or "Unknown")

def load_repo_list() -> List[str]:
    """Loads target repositories from CLI args, repos.txt, or DEFAULT_REPOSITORIES."""
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return [sanitize_hf_url(u) for u in sys.argv[1:] if u.strip()]

    repo_file = Path("repos.txt")
    if repo_file.is_file():
        lines = repo_file.read_text().splitlines()
        repos = [sanitize_hf_url(line) for line in lines if line.strip() and not line.startswith("#")]
        if repos:
            return repos

    return [sanitize_hf_url(r) for r in DEFAULT_REPOSITORIES]

def extract_threats(threats_container: Any) -> List[Any]:
    """Recursively extracts threat objects from nested SDK containers or dicts."""
    flat_threats = []
    if not threats_container:
        return flat_threats

    items = getattr(threats_container, "items", None)
    if items is None and isinstance(threats_container, dict):
        items = threats_container.get("items", [threats_container])
    elif items is None:
        items = threats_container

    if isinstance(items, list):
        for entry in items:
            sub_items = getattr(entry, "items", None)
            if sub_items is None and isinstance(entry, dict):
                sub_items = entry.get("items", None)

            if sub_items:
                flat_threats.extend(extract_threats(sub_items))
            else:
                flat_threats.append(entry)
    else:
        flat_threats.append(threats_container)
    return flat_threats

def resolve_field(obj: Any, *field_names: str, default: Any = None) -> Any:
    """Safely extracts a field from an object or dictionary across SDK versions."""
    for name in field_names:
        if isinstance(obj, dict):
            val = obj.get(name)
        else:
            val = getattr(obj, name, None)
        if val is not None and str(val).strip().upper() not in ["NONE", "NULL", ""]:
            return val
    return default

def classify_detection_method(threat_obj: Any, desc_str: str, details_str: str) -> str:
    """Classifies if threat was uncovered via Opcode Heuristics or Static Disassembly."""
    threat_type = str(resolve_field(threat_obj, "threat_type", "rule_id", default="")).upper()
    combined_text = f"{threat_type} {desc_str} {details_str}".lower()

    opcode_keywords = ["opcode", "reduce", "pickle", "eval", "exec", "system", "posix", "bytecode", "arbitrary_code"]
    static_keywords = ["manifest", "header", "overflow", "safetensors", "ast", "dependency", "version"]

    if any(k in combined_text for k in opcode_keywords):
        return "Opcode Heuristics"
    elif any(k in combined_text for k in static_keywords):
        return "Static Disassembly"
    return "Heuristic Analysis"

def render_repo_threat_table(repo_name: str, threats: List[Dict[str, Any]]):
    """
    Renders a clean, low-noise threat table for a Hugging Face repository:
    - Minimalist REPOSITORY label
    - Single exact-fit dash divider
    - Header row: ARTIFACT | STATUS | SEVERITY | MDL CODE | FORMAT
    - Repeated header above each finding and sub-technique
    - Indented bullets for Description and Details
    """
    if not threats:
        return

    # Dynamic column widths matching exact longest values in specified order
    w_art = max([len(t["artifact"]) for t in threats] + [len("ARTIFACT")])
    w_stat = max([len(t["status"]) for t in threats] + [len("STATUS")])
    w_sev = max([len(t["severity"]) for t in threats] + [len("SEVERITY")])
    w_mdl = max([len(t["mdl_code"]) for t in threats] + [len("MDL CODE")])
    w_fmt = max([len(t["format"]) for t in threats] + [len("FORMAT")])

    COL_SEP = " | "

    header_cols = [
        f"{'ARTIFACT':<{w_art}}",
        f"{'STATUS':<{w_stat}}",
        f"{'SEVERITY':<{w_sev}}",
        f"{'MDL CODE':<{w_mdl}}",
        f"{'FORMAT':<{w_fmt}}",
    ]
    header = COL_SEP.join(header_cols)
    row_len = len(header)
    divider = "-" * row_len

    # Clean repository header with single divider
    print(f"REPOSITORY: {repo_name}")
    print(divider)

    for i, t in enumerate(threats):
        if i > 0:
            print()  # Subtle blank line between multi-threat findings

        print(header)
        print(divider)

        row_cols = [
            f"{t['artifact']:<{w_art}}",
            f"{t['status']:<{w_stat}}",
            f"{t['severity']:<{w_sev}}",
            f"{t['mdl_code']:<{w_mdl}}",
            f"{t['format']:<{w_fmt}}",
        ]
        print(COL_SEP.join(row_cols))

        if t.get("desc"):
            print(f"  • Description: {t['desc']}")
        if t.get("details"):
            print(f"  • Details:     {t['details']}")

        print(divider)

def main():
    client = ModelScanClient(api_key=API_KEY, config=Config(management_base_url=BASE_URL))
    auth_config = Auth(huggingface=HuggingFaceAuth(access_token=HF_TOKEN)) if HF_TOKEN else None

    repos_to_scan = load_repo_list()
    all_repo_data = []
    batch_summary_json = []

    total_scanned_artifacts = 0
    total_clean_artifacts = 0
    total_flagged_artifacts = 0

    print("🛡️  [Cisco AI Defense] Initiating Hugging Face Repository Audit...")
    print(f"[*] Total Repositories Queued: {len(repos_to_scan)}")

    for idx, repo_url in enumerate(repos_to_scan, start=1):
        repo_display = extract_repo_display_name(repo_url)
        print(f"🔄 [{idx}/{len(repos_to_scan)}] Scanning: '{repo_display}' ...")
        repo_config = ModelRepoConfig(url=repo_url, type=URLType.HUGGING_FACE, auth=auth_config)

        threat_rows = []
        findings_json = []

        try:
            result = client.scan_repo(repo_config)
            items = getattr(result.analysis_results, "items", []) if hasattr(result, "analysis_results") else []

            if not items:
                total_scanned_artifacts += 1
                total_clean_artifacts += 1
            else:
                for f in items:
                    total_scanned_artifacts += 1
                    file_name = resolve_field(f, "name", default="model_file")
                    fmt = detect_format(file_name)

                    threats_raw = getattr(f, "threats", None) or (f.get("threats") if isinstance(f, dict) else None)
                    threat_list = extract_threats(threats_raw) if threats_raw else []

                    if threat_list:
                        total_flagged_artifacts += 1
                        for t in threat_list:
                            # 1. Resolve Severity
                            severity = str(resolve_field(t, "severity", default="CRITICAL")).upper()

                            # 2. Resolve Threat Code / Rule Identifier
                            mdl_code = str(resolve_field(
                                t,
                                "mdl_code",
                                "threat_type",
                                "rule_id",
                                "rule",
                                default="MDL-001"
                            ))

                            # 3. Resolve Descriptions, Details & Locations
                            desc_raw = str(resolve_field(t, "description", default="") or "")
                            details_raw = str(resolve_field(t, "details", default="") or "")
                            location_raw = resolve_field(t, "location", "file_location", "member_name")

                            # Tag detection engine
                            engine_type = classify_detection_method(t, desc_raw, details_raw)
                            if engine_type not in desc_raw and engine_type not in details_raw:
                                desc_raw = f"[{engine_type}] {desc_raw}".strip()

                            if location_raw and str(location_raw) not in details_raw:
                                details_raw = f"Location: '{location_raw}'. {details_raw}".strip()

                            desc = (desc_raw[:85] + "..") if len(desc_raw) > 85 else desc_raw
                            details = (details_raw[:85] + "..") if len(details_raw) > 85 else details_raw

                            # CLI Table Row Entry (Order: Artifact, Status, Severity, MDL Code, Format)
                            threat_rows.append({
                                "artifact": file_name,
                                "status": "🔴 THREAT",
                                "severity": severity,
                                "mdl_code": mdl_code,
                                "format": fmt,
                                "desc": desc,
                                "details": details,
                            })

                            # Machine-readable JSON finding
                            findings_json.append({
                                "file": file_name,
                                "format": fmt,
                                "status": "THREAT",
                                "severity": severity,
                                "detection_engine": engine_type,
                                "threat_code": mdl_code,
                                "description": desc_raw,
                                "details": details_raw,
                            })
                    else:
                        total_clean_artifacts += 1

            all_repo_data.append({
                "repo_name": repo_display,
                "threat_rows": threat_rows,
            })

            batch_summary_json.append({
                "repository": repo_url,
                "status": "PASSED" if not threat_rows else "THREATS_DETECTED",
                "threats_count": len(threat_rows),
                "findings": findings_json,
            })

        except Exception as e:
            print(f"    └─ ⚠️ Scan error for '{repo_display}': {e}")
            batch_summary_json.append({
                "repository": repo_url,
                "status": "ERROR",
                "error": str(e),
            })

    # Render per-repository threat tables with a clean blank row between them
    repos_with_threats = [r for r in all_repo_data if r["threat_rows"]]
    if repos_with_threats:
        print()
        for idx, r in enumerate(repos_with_threats):
            if idx > 0:
                print()  # Blank row between repositories
            render_repo_threat_table(r["repo_name"], r["threat_rows"])
    else:
        print("" + "-" * 70)
        print("✅ ALL REPOSITORIES CLEAN: Zero threats detected across all repositories.")
        print("-" * 70)

    # Clean summary block
    summary_text = f"SUMMARY: Repositories: {len(repos_to_scan)} | Scanned Artifacts: {total_scanned_artifacts} | Clean: {total_clean_artifacts} | Flagged: {total_flagged_artifacts}"
    summary_divider = "-" * len(summary_text)

    print("" + summary_divider)
    print(summary_text)
    print(summary_divider + "")

    # Save JSON Report
    report_filename = "HF_repo_scan_report.json"
    Path(report_filename).write_text(json.dumps(batch_summary_json, indent=2))
    print(f"📄 Full scan report saved to: '{report_filename}'")

    # CI/CD Quality Gate Exit Code
    if total_flagged_artifacts > 0:
        sys.exit(1)
    else:
        sys.exit(0)

if __name__ == "__main__":
    main()