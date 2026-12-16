#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""
Cisco AI Defense - Direct Remote URL ModelScan Test Suite.
Hardcoded API Key for immediate testing.
"""

import os
import sys
import tempfile
import urllib.request
from pathlib import Path

from aidefense import Config
from aidefense.modelscan import ModelScanClient
import aidefense.modelscan.models as models

# -----------------------------------------------------------------------------
# HARDCODED CONFIGURATION (Ready to Run)
# -----------------------------------------------------------------------------
API_KEY = "YOUR_MANAGEMENT_API_KEY"
BASE_URL = "https://api.security.cisco.com"

# Public Direct HTTPS Model URLs
TEST_MODEL_URLS = [
    {
        "name": "1. DistilBERT (Safetensors Format)",
        "format": "Safetensors (.safetensors)",
        "url": "https://huggingface.co/distilbert/distilbert-base-uncased/resolve/main/model.safetensors"
    },
    {
        "name": "2. PyTorch Official Model Zoo ResNet-18 (.pth)",
        "format": "PyTorch TorchScript / State Dict (.pth)",
        "url": "https://download.pytorch.org/models/resnet18-f37072fd.pth"
    },
    {
        "name": "3. MiniLM Sentence Embeddings (ONNX Graph)",
        "format": "ONNX Computation Graph (.onnx)",
        "url": "https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/onnx/model.onnx"
    },
    {
        "name": "4. GPT-2 Language Model Binary (.bin)",
        "format": "PyTorch Binary (.bin)",
        "url": "https://huggingface.co/gpt2/resolve/main/pytorch_model.bin"
    },
    {
        "name": "5. PyTorch ResNet-18",
        "format": "PyTorch (.pth)",
        "url": "https://download.pytorch.org/models/resnet18-f37072fd.pth"
    },
    {
        "name": "6. PyTorch MobileNet V2",
        "format": "PyTorch (.pth)",
        "url": "https://download.pytorch.org/models/mobilenet_v2-b0353104.pth"
    },
    {
        "name": "7. BERT Base Uncased",
        "format": "Safetensors (.safetensors)",
        "url": "https://huggingface.co/google-bert/bert-base-uncased/resolve/main/model.safetensors"
    },
    {
        "name": "8. BART Large Transformer",
        "format": "PyTorch Binary (.bin)",
        "url": "https://huggingface.co/facebook/bart-large/resolve/main/pytorch_model.bin"
    },
    {
        "name": "9. YOLOv8 Nano Object Detection",
        "format": "PyTorch (.pt)",
        "url": "https://github.com/ultralytics/assets/releases/download/v8.2.0/yolov8n.pt"
    }
]

def dispatch_url_scan(client: ModelScanClient, url: str):
    """
    Attempts scan_url using discovered SDK models;
    Falls back to streaming download + scan_file if scan_url signature differs.
    """
    config_cls = (
        getattr(models, "ModelUrlConfig", None)
        or getattr(models, "UrlConfig", None)
        or getattr(models, "UrlScanConfig", None)
        or getattr(models, "RemoteUrlConfig", None)
    )

    url_type_enum = getattr(models, "URLType", None)

    # 1. Try with Config object if available
    if config_cls and hasattr(client, "scan_url"):
        try:
            if url_type_enum and hasattr(url_type_enum, "DIRECT_URL"):
                cfg = config_cls(url=url, type=url_type_enum.DIRECT_URL)
            else:
                cfg = config_cls(url=url)
            return client.scan_url(cfg)
        except Exception:
            pass

    # 2. Try direct scan_url(url=url)
    if hasattr(client, "scan_url"):
        try:
            return client.scan_url(url=url)
        except Exception:
            pass

    # 3. Universal Fallback: Stream to temp sandbox and scan_file
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        print(f"    • Streaming model for inspection to temporary sandbox...")
        urllib.request.urlretrieve(url, tmp_path)
        result = client.scan_file(file_path=tmp_path)
        return result
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

def run_tests():
    print("🛡️ [Cisco AI Defense] Initializing ModelScan Client...")
    client = ModelScanClient(
        api_key=API_KEY,
        config=Config(management_base_url=BASE_URL)
    )

    scan_status_enum = getattr(models, "ScanStatus", None)

    print(f"[*] Testing {len(TEST_MODEL_URLS)} public internet models...")

    for idx, item in enumerate(TEST_MODEL_URLS, start=1):
        print("=" * 85)
        print()
        print(f"[{idx}/{len(TEST_MODEL_URLS)}] Testing: {item['name']}")
        print(f"    • Format: {item['format']}")
        print(f"    • URL:    {item['url']}")

        try:
            result = dispatch_url_scan(client, item["url"])

            status = getattr(result, "status", None)
            status_val = status.value if hasattr(status, "value") else str(status)
            scan_id = getattr(result, "scan_id", "N/A")

            print(f"[*] Scan Status: {status_val} | Scan ID: {scan_id}")

            is_completed = (
                status_val.upper() == "COMPLETED"
                or (scan_status_enum and status == getattr(scan_status_enum, "COMPLETED", None))
            )

            if is_completed:
                analysis = getattr(result, "analysis_results", result)
                items = getattr(analysis, "items", [])

                threats = []
                for file_info in items:
                    container = getattr(file_info, "threats", None)
                    threat_items = getattr(container, "items", []) if container else []
                    for t in threat_items:
                        threats.append(t)

                if threats:
                    print(f"❌ [THREAT DETECTED] Found {len(threats)} threat signature(s):")
                    for t in threats:
                        print(f"   • [{getattr(t, 'severity', 'HIGH')}] {getattr(t, 'description', 'Threat')}")
                else:
                    print("✅ [VERDICT: CLEAN] Model verified clean. Zero threats detected.")
            else:
                print(f"⚠️ Scan did not complete: FAILED: {getattr(result, 'error_message', status_val)}")

        except Exception as e:
            print(f"⚠️ Exception scanning target: {e}")

if __name__ == "__main__":
    run_tests()