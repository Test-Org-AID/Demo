# b8a30fd0b1551f4cddc29b1b5d406af489f9eb2d3056a637fd7c5355445d6d3c

#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""
Cisco AI Defense - Local Model & Dependency Security Scanner
Features Opcode Heuristics and Static Disassembly threat detection
with streamlined CLI tables (Artifact, Status, Severity, MDL Code, Format).
"""

import os
from pathlib import Path
from aidefense import Config, ModelScanClient
from aidefense.modelscan.models import ScanStatus

# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------
API_KEY = os.environ.get("AI_DEFENSE_API_KEY", "YOUR_MANAGEMENT_API_KEY")
BASE_URL = os.environ.get("AI_DEFENSE_BASE_URL", "https://api.us.security.cisco.com")

# Target file to scan
FILE_PATH = "Test files/pytorch_model_2.bin"
FILE_PATH = "Test files/pytorch_model.bin"

# Initialize the client with Management API configuration
client = ModelScanClient(
    api_key=API_KEY,
    config=Config(management_base_url=BASE_URL),
)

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
    }
    return format_map.get(ext, ext.upper().lstrip(".") or "Unknown")

def extract_threats(threats_container):
    """Recursively extracts threat items from nested threat containers or dicts."""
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

def resolve_field(obj, *field_names, default=None):
    """Safely extracts a field from an object or dictionary across SDK versions."""
    for name in field_names:
        if isinstance(obj, dict):
            val = obj.get(name)
        else:
            val = getattr(obj, name, None)
        if val is not None and str(val).strip().upper() not in ["NONE", "NULL", ""]:
            return val
    return default

def classify_detection_method(threat_obj, desc_str: str, details_str: str) -> str:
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

# ----------------------------------------------------------------------
# Scan Execution & Table Rendering
# ----------------------------------------------------------------------
print("🔄 Starting Cisco AI Defense Model Scan...")
result = client.scan_file(file_path=FILE_PATH)

status = result.status
scanned_count = 0
clean_count = 0
flagged_count = 0
all_finding_rows = []

if status == ScanStatus.COMPLETED:
    analysis_results = result.analysis_results
    items = getattr(analysis_results, "items", [])

    for item in items:
        scanned_count += 1
        file_name = resolve_field(item, "name", default=Path(FILE_PATH).name)
        fmt = detect_format(file_name)

        threats_raw = getattr(item, "threats", None) or (item.get("threats") if isinstance(item, dict) else None)
        threat_list = extract_threats(threats_raw) if threats_raw else []

        if threat_list:
            flagged_count += 1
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

                # Detect if Opcode Heuristics or Static Disassembly was applied
                engine_type = classify_detection_method(t, desc_raw, details_raw)
                if engine_type not in desc_raw and engine_type not in details_raw:
                    desc_raw = f"[{engine_type}] {desc_raw}".strip()

                if location_raw and str(location_raw) not in details_raw:
                    details_raw = f"Location: '{location_raw}'. {details_raw}".strip()

                desc = (desc_raw[:85] + "..") if len(desc_raw) > 85 else desc_raw
                details = (details_raw[:85] + "..") if len(details_raw) > 85 else details_raw

                # Order: Artifact, Status, Severity, MDL Code, Format
                all_finding_rows.append({
                    "artifact": file_name,
                    "status": "🔴 THREAT",
                    "severity": severity,
                    "mdl_code": mdl_code,
                    "format": fmt,
                    "desc": desc,
                    "details": details,
                })
        else:
            clean_count += 1
            all_finding_rows.append({
                "artifact": file_name,
                "status": "🟢 CLEAN",
                "severity": "CLEAN",
                "mdl_code": "None",
                "format": fmt,
                "desc": None,
                "details": None,
            })

    # Calculate snug column widths matching exact longest values in specified order
    w_art = max([len(r["artifact"]) for r in all_finding_rows] + [len("ARTIFACT")])
    w_stat = max([len(r["status"]) for r in all_finding_rows] + [len("STATUS")])
    w_sev = max([len(r["severity"]) for r in all_finding_rows] + [len("SEVERITY")])
    w_mdl = max([len(r["mdl_code"]) for r in all_finding_rows] + [len("MDL CODE")])
    w_fmt = max([len(r["format"]) for r in all_finding_rows] + [len("FORMAT")])

    # Clean, balanced column delimiter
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
    divider = "=" * row_len
    sub_divider = "-" * row_len

    print("" + divider)

    # Render table header above each individual artifact / sub-technique row
    for i, r in enumerate(all_finding_rows):
        if i > 0:
            print()  # Subtle clean blank line between threat blocks

        print(header)
        print(sub_divider)

        row_cols = [
            f"{r['artifact']:<{w_art}}",
            f"{r['status']:<{w_stat}}",
            f"{r['severity']:<{w_sev}}",
            f"{r['mdl_code']:<{w_mdl}}",
            f"{r['format']:<{w_fmt}}",
        ]
        print(COL_SEP.join(row_cols))

        # Indented bullets for threat metadata
        if r["desc"]:
            print(f"  • Description: {r['desc']}")
        if r["details"]:
            print(f"  • Details:     {r['details']}")

        print(sub_divider)

    print(divider)
    print(f"SUMMARY: Scanned: {scanned_count} | Clean: {clean_count} | Flagged: {flagged_count}")
    print(divider + "")

elif status == ScanStatus.FAILED:
    err_msg = getattr(result, "error_message", "Unknown error")
    print(f"❌ Scan failed: {err_msg}")
else:
    print(f"ℹ️  Scan status: {status}")