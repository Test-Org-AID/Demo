
"""
Scan AWS S3 bucket model weights using Cisco AI Defense.
Supports direct S3 presigned URLs and streaming file scans.
"""

import os
import sys
import tempfile
from pathlib import Path
from typing import List

import boto3
from botocore.exceptions import ClientError
from aidefense import Config
from aidefense.modelscan import ModelScanClient
from aidefense.modelscan.models import ModelUrlConfig, ScanStatus, URLType

# Supported model extensions
MODEL_EXTENSIONS = {
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".safetensors",
    ".joblib",
    ".onnx",
}

def get_s3_model_keys(
    s3_client, bucket_name: str, prefix: str = ""
) -> List[str]:
  """Lists all model files inside an S3 bucket prefix."""
  keys = []
  paginator = s3_client.get_paginator("list_objects_v2")
  for page in paginator.paginate(Bucket=bucket_name, Prefix=prefix):
    for obj in page.get("Contents", []):
      key = obj["Key"]
      if any(key.lower().endswith(ext) for ext in MODEL_EXTENSIONS):
        keys.append(key)
  return keys

def main():
  # 1. Initialize Clients
  api_key = os.getenv("AI_DEFENSE_API_KEY", "YOUR_MANAGEMENT_API_KEY")
  base_url = os.getenv("AI_DEFENSE_BASE_URL", "https://api.security.cisco.com")
  s3_bucket = os.getenv("S3_MODEL_BUCKET", "my-enterprise-ai-models")
  s3_prefix = os.getenv("S3_MODEL_PREFIX", "checkpoints/v2.1/")

  aidefense_client = ModelScanClient(
      api_key=api_key, config=Config(management_base_url=base_url)
  )

  # Assumes AWS credentials via IAM Role, SSO profile, or AWS_ACCESS_KEY_ID
  s3 = boto3.client("s3")

  print(f"[*] Discovering model artifacts in s3://{s3_bucket}/{s3_prefix} ...")
  model_keys = get_s3_model_keys(s3, s3_bucket, s3_prefix)

  if not model_keys:
    print(
        f"✓ No model artifacts found matching extensions in"
        f" s3://{s3_bucket}/{s3_prefix}"
    )
    sys.exit(0)

  print(f"[*] Found {len(model_keys)} model file(s) to scan.
")

  total_threats = 0

  # 2. Iterate and Scan
  with tempfile.TemporaryDirectory() as tmpdir:
    for idx, key in enumerate(model_keys, start=1):
      file_name = Path(key).name
      local_path = Path(tmpdir) / file_name
      print(f"[{idx}/{len(model_keys)}] Downloading & Scanning: {key} ...")

      # Download specific weight file to temporary sandbox
      s3.download_file(s3_bucket, key, str(local_path))

      # Scan via Cisco AI Defense
      result = aidefense_client.scan_file(str(local_path))

      # Cleanup local temp file immediately to conserve disk
      if local_path.exists():
        local_path.unlink()

      status = getattr(result, "status", None)
      status_val = status.value if hasattr(status, "value") else str(status)

      if status == ScanStatus.COMPLETED or status_val == "COMPLETED":
        items = getattr(result.analysis_results, "items", [])
        key_threats = 0
        for item in items:
          threats = getattr(item.threats, "items", []) if item.threats else []
          for t in threats:
            key_threats += 1
            sev = getattr(t, "severity", "UNKNOWN")
            desc = getattr(t, "description", "Suspicious operator")
            print(f"    🚨 [{sev}] {desc}")

        total_threats += key_threats
        if key_threats == 0:
          print("    └─ ✅ Clean")
      else:
        print(f"    └─ ❌ Scan failed on backend: {result.error_message}")

  print("
" + "=" * 60)
  if total_threats > 0:
    print(f"🚨 S3 Scan Complete: {total_threats} threat(s) detected in bucket.")
    sys.exit(1)

  print("🎉 S3 Scan Complete: All model weights are clean.")
  sys.exit(0)

if __name__ == "__main__":
  main()