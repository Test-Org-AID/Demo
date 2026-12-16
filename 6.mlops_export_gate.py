#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""
Enterprise AWS MLOps Post-Training Checkpoint Export Gate.
Audits local training checkpoints with Cisco AI Defense ModelScan before uploading to Amazon S3.
"""

import argparse
import hashlib
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import boto3
from botocore.exceptions import ClientError

from aidefense import Config
from aidefense.modelscan import ModelScanClient
from aidefense.modelscan.models import ScanStatus

# Supported ML weight file extensions
SUPPORTED_EXTENSIONS = {".pt", ".pth", ".bin", ".safetensors", ".pkl", ".pickle", ".onnx", ".joblib"}

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("MLOpsExportGate")

class MLOpsExportGate:
    def __init__(
        self,
        api_key: Optional[str] = None,
        secret_arn: Optional[str] = None,
        base_url: str = "https://api.security.cisco.com",
        aws_region: str = "us-east-1",
        sns_topic_arn: Optional[str] = None
    ):
        self.aws_region = aws_region
        self.sns_topic_arn = sns_topic_arn

        # Initialize AWS Clients
        self.s3_client = boto3.client("s3", region_name=self.aws_region)
        self.sns_client = boto3.client("sns", region_name=self.aws_region) if sns_topic_arn else None
        self.secrets_client = boto3.client("secretsmanager", region_name=self.aws_region)

        # Resolve API Key
        resolved_api_key = api_key or os.getenv("AI_DEFENSE_API_KEY")
        if not resolved_api_key and secret_arn:
            resolved_api_key = self._get_secret(secret_arn)

        if not resolved_api_key:
            logger.error("Missing Cisco AI Defense API Key. Provide via --api-key, AI_DEFENSE_API_KEY, or --secret-arn.")
            sys.exit(2)

        # Initialize Cisco AI Defense Client
        self.client = ModelScanClient(
            api_key=resolved_api_key,
            config=Config(management_base_url=base_url)
        )
        logger.info("🛡️ Cisco AI Defense ModelScan Client initialized for MLOps Export Gate.")

    def _get_secret(self, secret_arn: str) -> str:
        """Retrieves API Key from AWS Secrets Manager."""
        try:
            logger.info(f"Fetching API Key from Secrets Manager: {secret_arn}")
            response = self.secrets_client.get_secret_value(SecretId=secret_arn)
            secret_str = response.get("SecretString", "")
            try:
                data = json.loads(secret_str)
                return data.get("AI_DEFENSE_API_KEY", secret_str)
            except json.JSONDecodeError:
                return secret_str
        except ClientError as e:
            logger.error(f"Failed to retrieve secret from Secrets Manager: {e}")
            sys.exit(2)

    def calculate_sha256(self, file_path: Path) -> str:
        """Computes SHA-256 checksum of a local model weight file."""
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def parse_s3_destination(self, s3_uri: str) -> Tuple[str, str]:
        """Parses s3://bucket/prefix/ into (bucket, prefix)."""
        parsed = urlparse(s3_uri)
        if parsed.scheme != "s3" or not parsed.netloc:
            raise ValueError(f"Invalid S3 URI: '{s3_uri}'. Expected 's3://bucket-name/prefix/'.")
        return parsed.netloc, parsed.path.lstrip("/")

    def publish_sns_alert(self, checkpoint_dir: str, threats: List[Dict[str, Any]], run_id: Optional[str] = None):
        """Dispatches structured security alert to Amazon SNS."""
        if not self.sns_client or not self.sns_topic_arn:
            return

        payload = {
            "Event": "MLOpsExportGateThreatDetected",
            "CheckpointDirectory": checkpoint_dir,
            "TrainingRunId": run_id or "N/A",
            "Timestamp": datetime.utcnow().isoformat() + "Z",
            "ThreatCount": len(threats),
            "Threats": threats
        }
        try:
            logger.info(f"🚨 Publishing threat alert to Amazon SNS: {self.sns_topic_arn}")
            self.sns_client.publish(
                TopicArn=self.sns_topic_arn,
                Subject=f"🚨 MLOps Security Alert: Malicious Checkpoint Blocked ({run_id or checkpoint_dir})",
                Message=json.dumps(payload, indent=2)
            )
        except ClientError as e:
            logger.error(f"Failed to publish SNS alert: {e}")

    def audit_checkpoint_directory(self, checkpoint_dir: str) -> Tuple[bool, List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Scans all weight files in the local checkpoint directory using client.scan_file().
        Returns: (is_safe, passed_files_meta, all_threats)
        """
        base_path = Path(checkpoint_dir).resolve()
        if not base_path.exists():
            raise FileNotFoundError(f"Checkpoint directory does not exist: {base_path}")

        logger.info(f"[*] Enumerating model weights in local checkpoint directory: {base_path}")
        model_files = [f for f in base_path.rglob("*") if f.is_file() and f.suffix.lower() in SUPPORTED_EXTENSIONS]

        if not model_files:
            logger.warning(f"⚠️ No model weight files matching extensions {SUPPORTED_EXTENSIONS} found.")
            return True, [], []

        logger.info(f"[*] Found {len(model_files)} model weight file(s). Initiating static analysis...
")

        passed_files: List[Dict[str, Any]] = []
        all_threats: List[Dict[str, Any]] = []

        for idx, model_file in enumerate(model_files, start=1):
            rel_path = str(model_file.relative_to(base_path))
            file_sha256 = self.calculate_sha256(model_file)
            logger.info(f"[{idx}/{len(model_files)}] Scanning: {rel_path} (SHA-256: {file_sha256[:12]}...)")

            try:
                # ── KEY SDK CALL: Local File Scan ──
                result = self.client.scan_file(str(model_file))
                status = getattr(result, "status", None)
                status_val = status.value if hasattr(status, "value") else str(status)
                scan_id = str(getattr(result, "scan_id", "N/A"))

                if status == ScanStatus.COMPLETED or status_val == "COMPLETED":
                    analysis = getattr(result, "analysis_results", result)
                    items = getattr(analysis, "items", [])

                    file_threats = []
                    for item in items:
                        container = getattr(item, "threats", None)
                        threat_items = getattr(container, "items", []) if container else []
                        for t in threat_items:
                            file_threats.append({
                                "file": rel_path,
                                "sha256": file_sha256,
                                "severity": str(getattr(t, "severity", "CRITICAL")),
                                "threat_type": str(getattr(t, "threat_type", "MALICIOUS_PAYLOAD")),
                                "description": str(getattr(t, "description", "Suspicious bytecode detected")),
                                "details": getattr(t, "details", None),
                                "scan_id": scan_id
                            })

                    if file_threats:
                        all_threats.extend(file_threats)
                        logger.error(f"    🚨 [THREAT DETECTED] {rel_path}:")
                        for t in file_threats:
                            logger.error(f"       • [{t['severity']}] {t['threat_type']}: {t['description']}")
                    else:
                        logger.info(f"    └─ ✅ Clean (Scan ID: {scan_id})")
                        passed_files.append({
                            "local_path": model_file,
                            "relative_path": rel_path,
                            "sha256": file_sha256,
                            "scan_id": scan_id
                        })
                else:
                    err = getattr(result, "error_message", "Unknown scan error")
                    logger.error(f"    └─ ❌ Scan failed for {rel_path}: {err}")
                    all_threats.append({
                        "file": rel_path,
                        "sha256": file_sha256,
                        "severity": "CRITICAL",
                        "description": f"Scan failed: {err}",
                        "scan_id": scan_id
                    })

            except Exception as e:
                logger.error(f"    └─ ⚠️ Exception scanning {rel_path}: {e}")
                all_threats.append({
                    "file": rel_path,
                    "sha256": file_sha256,
                    "severity": "CRITICAL",
                    "description": f"Exception: {str(e)}",
                    "scan_id": "N/A"
                })

        is_safe = (len(all_threats) == 0)
        return is_safe, passed_files, all_threats

    def export_to_s3(
        self,
        checkpoint_dir: str,
        passed_files: List[Dict[str, Any]],
        s3_destination_uri: str,
        training_run_id: Optional[str] = None,
        git_commit: Optional[str] = None
    ):
        """
        Uploads verified clean files and non-weight metadata (config.json, tokenizer) to Amazon S3
        with approved compliance tags.
        """
        base_path = Path(checkpoint_dir).resolve()
        bucket, prefix = self.parse_s3_destination(s3_destination_uri)
        prefix = prefix.rstrip("/") + "/" if prefix else ""

        logger.info(f"
🚀 S3 EXPORT AUTHORIZED: Uploading verified artifacts to s3://{bucket}/{prefix}")

        # Map scanned files for quick tag lookup
        scanned_map = {item["relative_path"]: item for item in passed_files}

        # Walk entire directory to copy configs + verified weights
        for root, _, files in os.walk(base_path):
            for f in files:
                full_path = Path(root) / f
                rel_path = str(full_path.relative_to(base_path))
                s3_key = f"{prefix}{rel_path}"

                extra_args = {}
                if rel_path in scanned_map:
                    meta = scanned_map[rel_path]
                    tagging_str = (
                        f"SecurityStatus=Approved&"
                        f"ScanId={meta['scan_id']}&"
                        f"AuditedBy=CiscoAIDefense&"
                        f"SHA256={meta['sha256'][:16]}"
                    )
                    if training_run_id:
                        tagging_str += f"&TrainingRunId={training_run_id}"
                    if git_commit:
                        tagging_str += f"&GitCommit={git_commit[:8]}"

                    extra_args["Tagging"] = tagging_str

                logger.info(f"[*] Uploading: {rel_path} -> s3://{bucket}/{s3_key}")
                self.s3_client.upload_file(
                    str(full_path),
                    bucket,
                    s3_key,
                    ExtraArgs=extra_args if extra_args else None
                )

        logger.info("✅ Checkpoint synchronization to Amazon S3 completed successfully.")

# =============================================================================
# Hugging Face TrainerCallback Drop-In Hook
# =============================================================================
try:
    from transformers import TrainerCallback, TrainerControl, TrainerState, TrainingArguments

    class AiDefenseMLOpsExportCallback(TrainerCallback):
        """
        Hugging Face Trainer Callback:
        Automatically audits checkpoints and gates S3 export at on_train_end().
        """
        def __init__(
            self,
            s3_destination_uri: str,
            api_key: Optional[str] = None,
            secret_arn: Optional[str] = None,
            sns_topic_arn: Optional[str] = None,
            aws_region: str = "us-east-1",
            training_run_id: Optional[str] = None
        ):
            self.s3_destination_uri = s3_destination_uri
            self.training_run_id = training_run_id
            self.gate = MLOpsExportGate(
                api_key=api_key,
                secret_arn=secret_arn,
                sns_topic_arn=sns_topic_arn,
                aws_region=aws_region
            )

        def on_train_end(self, args: TrainingArguments, state: TrainerState, control: TrainerControl, **kwargs):
            logger.info("🎓 Training epoch sequence complete. Triggering Cisco AI Defense MLOps Export Gate...")
            checkpoint_dir = args.output_dir

            is_safe, passed_files, threats = self.gate.audit_checkpoint_directory(checkpoint_dir)

            if not is_safe:
                self.gate.publish_sns_alert(checkpoint_dir, threats, self.training_run_id)
                logger.error("🚨 TRAINING EXPORT BLOCKED: Security threats detected in checkpoints.")
                raise RuntimeError(f"Cisco AI Defense Export Gate rejected checkpoint in {checkpoint_dir}.")

            logger.info("✅ Checkpoints verified clean. Exporting to Amazon S3...")
            self.gate.export_to_s3(
                checkpoint_dir=checkpoint_dir,
                passed_files=passed_files,
                s3_destination_uri=self.s3_destination_uri,
                training_run_id=self.training_run_id
            )

except ImportError:
    # Transformers not installed in standalone environments
    pass

# =============================================================================
# CLI Entrypoint
# =============================================================================
def main():
    parser = argparse.ArgumentParser(description="MLOps Post-Training Checkpoint Export Gate (Cisco AI Defense & AWS S3).")

    # Required Arguments
    parser.add_argument("--checkpoint-dir", required=True, help="Local directory containing trained model checkpoints")
    parser.add_argument("--s3-destination", required=True, help="Target S3 destination URI (e.g. s3://my-bucket/models/bert-v1/)")

    # Metadata & Tracking
    parser.add_argument("--run-id", default=os.getenv("TRAINING_RUN_ID"), help="Training Run / Experiment ID (e.g. SageMaker Training Job Name)")
    parser.add_argument("--git-commit", default=os.getenv("GIT_COMMIT_SHA"), help="Git Commit SHA of the training code")

    # Security & Configuration
    parser.add_argument("--api-key", help="Cisco AI Defense API Key (or set AI_DEFENSE_API_KEY env)")
    parser.add_argument("--secret-arn", help="AWS Secrets Manager ARN storing Cisco AI Defense API Key")
    parser.add_argument("--sns-topic-arn", help="Amazon SNS Topic ARN for threat notification alerts")
    parser.add_argument("--region", default="us-east-1", help="AWS Region (Default: us-east-1)")
    parser.add_argument("--report-out", default="mlops_export_report.json", help="Path to write JSON audit deliverable")

    args = parser.parse_args()

    gate = MLOpsExportGate(
        api_key=args.api_key,
        secret_arn=args.secret_arn,
        aws_region=args.region,
        sns_topic_arn=args.sns_topic_arn
    )

    logger.info("=" * 80)
    logger.info(f"MLOPS EXPORT GATE: AUDITING '{args.checkpoint_dir}'")
    logger.info(f"TARGET S3 DESTINATION: '{args.s3_destination}'")
    logger.info("=" * 80)

    # 1. Run Static Binary Audit
    is_safe, passed_files, threats = gate.audit_checkpoint_directory(args.checkpoint_dir)

    # 2. Export Audit Deliverable
    report_data = {
        "checkpoint_dir": args.checkpoint_dir,
        "s3_destination": args.s3_destination,
        "training_run_id": args.run_id or "N/A",
        "git_commit": args.git_commit or "N/A",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "is_safe": is_safe,
        "scanned_files_count": len(passed_files),
        "threat_count": len(threats),
        "verified_files": [
            {"relative_path": f["relative_path"], "sha256": f["sha256"], "scan_id": f["scan_id"]}
            for f in passed_files
        ],
        "threats": threats
    }

    with open(args.report_out, "w") as f:
        json.dump(report_data, f, indent=2)
    logger.info(f"📄 Audit certificate written to: {args.report_out}")

    # 3. Policy Enforcement Decision
    if not is_safe:
        gate.publish_sns_alert(args.checkpoint_dir, threats, args.run_id)
        logger.error("
" + "=" * 80)
        logger.error("🚨 MLOPS EXPORT GATE FAILED: SECURITY THREATS DETECTED")
        logger.error(f"Flagged {len(threats)} threat signature(s):")
        for idx, t in enumerate(threats, start=1):
            logger.error(f"  [{idx}] File: '{t.get('file')}' | [{t.get('severity')}] {t.get('description')}")
        logger.error("=" * 80)
        logger.error("❌ ABORTING S3 EXPORT: Compromised weights quarantined locally. Zero files uploaded to S3.")
        sys.exit(1)

    logger.info("
" + "=" * 80)
    logger.info(f"✅ MLOPS EXPORT GATE PASSED: All {len(passed_files)} model weight(s) verified clean.")
    logger.info("=" * 80)

    # 4. Safe Upload to Amazon S3
    try:
        gate.export_to_s3(
            checkpoint_dir=args.checkpoint_dir,
            passed_files=passed_files,
            s3_destination_uri=args.s3_destination,
            training_run_id=args.run_id,
            git_commit=args.git_commit
        )
    except Exception as e:
        logger.error(f"❌ Failed to sync to Amazon S3: {e}")
        sys.exit(2)

    sys.exit(0)

if __name__ == "__main__":
    main()