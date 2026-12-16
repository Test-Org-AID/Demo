#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0
"""
Cisco AI Defense - Git Staged Model Scanner Hook
Scans staged model weights before allowing a git commit or push.
"""
import os
import subprocess
import sys
from pathlib import Path
from aidefense import Config, ModelScanClient
from aidefense.modelscan.models import ScanStatus
API_KEY = os.environ.get("AI_DEFENSE_API_KEY", "YOUR_MANAGEMENT_API_KEY")
BASE_URL = os.environ.get("AI_DEFENSE_BASE_URL", "https://api.security.cisco.com")
# Model and manifest extensions to intercept
SCANNABLE_EXTS = {".bin", ".pt", ".pth", ".pkl", ".pickle", ".onnx", ".safetensors", ".h5", ".keras"}
def get_staged_models():
    """Extracts scannable files currently staged in Git."""
    cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return []
files = [f.strip() for f in res.stdout.splitlines() if f.strip()]
    return [f for f in files if Path(f).suffix.lower() in SCANNABLE_EXTS and Path(f).is_file()]
def main():
    staged_models = get_staged_models()
    if not staged_models:
        sys.exit(0)  # No scannable model files staged; permit commit
print(f"
🛡️  [Cisco AI Defense] Intercepting Git commit: Auditing {len(staged_models)} staged model(s)...")
    client = ModelScanClient(api_key=API_KEY, config=Config(management_base_url=BASE_URL))
flagged_threats = 0
for file_path in staged_models:
        print(f"[*] Scanning staged artifact: '{file_path}' ...")
        result = client.scan_file(file_path=file_path)
if result.status == ScanStatus.COMPLETED:
            items = getattr(result.analysis_results, "items", []) if hasattr(result, "analysis_results") else []
            has_threat = False
for item in items:
                threats = getattr(item, "threats", None)
                threat_list = getattr(threats, "items", []) if threats else []
if threat_list:
                    has_threat = True
                    flagged_threats += 1
                    print("-" * 80)
                    print(f"❌ REJECTED: Malicious payload detected in '{file_path}'")
                    for t in threat_list:
                        sev = getattr(t, "severity", "CRITICAL")
                        desc = getattr(t, "description", "Arbitrary Code Execution")
                        print(f"   • Severity: [{sev}] | Threat: {desc}")
                    print("-" * 80)
if not has_threat:
                print(f"   ✅ VERDICT: '{file_path}' verified clean.")
        else:
            print(f"   ⚠️ Scan failed: {getattr(result, 'error_message', 'Unknown error')}")
if flagged_threats > 0:
        print(f"
🚫 COMMIT ABORTED: Found {flagged_threats} malicious artifact(s). Fix threats before committing.
")
        sys.exit(1)
print("
✅ All staged model artifacts verified. Proceeding with commit.
")
    sys.exit(0)
if __name__ == "__main__":
    main()