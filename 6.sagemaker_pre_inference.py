#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""
Enterprise AWS Pre-Inference Security Gate.
Audits S3 model artifacts using Cisco AI Defense ModelScan before creating Amazon SageMaker Models.
"""

import argparse
import json
import logging
import os
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import boto3
from botocore.exceptions import ClientError

from aidefense import Config
from aidefense.modelscan import ModelScanClient
from aidefense.modelscan.models import ModelUrlConfig, ScanStatus, URLType

# Supported model weight extensions
SUPPORTED_EXTENSIONS = {".pt", ".pth", ".bin", ".safetensors", ".pkl", ".pickle", ".onnx", ".joblib"}

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("SageMakerPreInferenceGate")

class SageMakerPreInferenceGate:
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
        self.sm_client = boto3.client("sagemaker", region_name=self.aws_region)
        self.sns_client = boto3.client("sns", region_name=self.aws_region) if sns_topic_arn else None
        self.secrets_client = boto3.client("secretsmanager", region_name=self.aws_region)

        # Resolve Cisco AI Defense API Key
        resolved_api_key = api_key or os.getenv("AI_DEFENSE_API_KEY")
        if not resolved_api_key and secret_arn:
            resolved_api_key = self._get_secret(secret_arn)
            
        if not resolved_api_key:
            logger.error("Missing Cisco AI Defense API Key. Provide via --api-key, AI_DEFENSE_API_KEY, or --secret-arn.")
            sys.exit(2)

        # Initialize Cisco AI Defense ModelScan Client
        self.client = ModelScanClient(
            api_key=resolved_api_key,
            config=Config(management_base_url=base_url)
        )
        logger.info("🛡️ Cisco AI Defense ModelScan Client successfully initialized.")

    def _get_secret(self, secret_arn: str) -> str:
        """Retrieves API Key securely from AWS Secrets Manager."""
        try:
            logger.info(f"Fetching API Key from AWS Secrets Manager: {secret_arn}")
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

    def parse_s3_uri(self, s3_uri: str) -> Tuple[str, str]:
        """Parses an s3://bucket/key URI into (bucket, key)."""
        parsed = urlparse(s3_uri)
        if parsed.scheme != "s3" or not parsed.netloc or not parsed.path:
            raise ValueError(f"Invalid S3 URI format: '{s3_uri}'. Expected 's3://bucket-name/path/to/artifact'.")
        return parsed.netloc, parsed.path.lstrip("/")

    def generate_presigned_url(self, bucket: str, key: str, expires_in: int = 900) -> str:
        """Generates a short-lived (15-min) Presigned GET URL for zero-download remote scanning."""
        try:
            url = self.s3_client.generate_presigned_url(
                ClientMethod="get_object",
                Params={"Bucket": bucket, "Key": key},
                ExpiresIn=expires_in
            )
            return url
        except ClientError as e:
            logger.error(f"Error generating presigned URL for s3://{bucket}/{key}: {e}")
            raise

    def tag_s3_object(self, bucket: str, key: str, status: str, scan_id: str, threat_count: int = 0):
        """Applies immutable security audit tags to S3 model objects."""
        tag_set = [
            {"Key": "SecurityStatus", "Value": status},
            {"Key": "ScanId", "Value": str(scan_id)},
            {"Key": "AuditedBy", "Value": "CiscoAIDefenseModelScan"},
            {"Key": "ThreatCount", "Value": str(threat_count)}
        ]
        try:
            logger.info(f"Applying S3 metadata tags to s3://{bucket}/{key} -> SecurityStatus={status}")
            self.s3_client.put_object_tagging(
                Bucket=bucket,
                Key=key,
                Tagging={"TagSet": tag_set}
            )
        except ClientError as e:
            logger.warning(f"Could not apply S3 tagging (check s3:PutObjectTagging permissions): {e}")

    def publish_threat_alert(self, s3_uri: str, scan_id: str, threats: List[Dict[str, Any]]):
        """Publishes structured JSON security alert to Amazon SNS."""
        if not self.sns_client or not self.sns_topic_arn:
            return

        payload = {
            "Event": "PreInferenceGateSecurityViolation",
            "ModelDataUrl": s3_uri,
            "ScanId": scan_id,
            "Verdict": "BLOCKED_QUARANTINED",
            "ThreatCount": len(threats),
            "Threats": threats
        }
        try:
            logger.info(f"🚨 Publishing threat alert to Amazon SNS: {self.sns_topic_arn}")
            self.sns_client.publish(
                TopicArn=self.sns_topic_arn,
                Subject=f"🚨 AI Security Alert: Deployment Blocked for {s3_uri}",
                Message=json.dumps(payload, indent=2)
            )
        except ClientError as e:
            logger.error(f"Failed to publish alert to SNS: {e}")

    def audit_remote_s3_weight(self, bucket: str, key: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
        """Audits an uncompressed S3 weight file using zero-download scan_url."""
        logger.info(f"[*] Auditing remote S3 weight via Presigned URL: s3://{bucket}/{key}")
        presigned_url = self.generate_presigned_url(bucket, key, expires_in=900)

        url_config = ModelUrlConfig(url=presigned_url, type=URLType.DIRECT_URL)
        result = self.client.scan_url(url_config)

        status = getattr(result, "status", None)
        status_val = status.value if hasattr(status, "value") else str(status)
        scan_id = str(getattr(result, "scan_id", "N/A"))

        if status == ScanStatus.COMPLETED or status_val == "COMPLETED":
            analysis = getattr(result, "analysis_results", result)
            items = getattr(analysis, "items", [])

            threats = []
            for item in items:
                container = getattr(item, "threats", None)
                threat_items = getattr(container, "items", []) if container else []
                for t in threat_items:
                    threats.append({
                        "file": key,
                        "severity": str(getattr(t, "severity", "CRITICAL")),
                        "threat_type": str(getattr(t, "threat_type", "MALICIOUS_PAYLOAD")),
                        "description": str(getattr(t, "description", "Suspicious bytecode detected"))
                    })

            is_safe = (len(threats) == 0)
            return is_safe, scan_id, threats
        else:
            err = getattr(result, "error_message", "Unknown backend scan error")
            logger.error(f"Backend scan failed: {err}")
            return False, scan_id, [{"file": key, "severity": "CRITICAL", "description": err}]

    def audit_sagemaker_tarball(self, bucket: str, key: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
        """Downloads, unpacks, and scans constituent weights inside model.tar.gz."""
        logger.info(f"[*] Inspecting SageMaker compressed archive: s3://{bucket}/{key}")
        
        with tempfile.TemporaryDirectory() as tmpdir:
            local_tar = os.path.join(tmpdir, "model.tar.gz")
            logger.info(f"Downloading archive for internal weight audit...")
            self.s3_client.download_file(bucket, key, local_tar)

            logger.info("Extracting model archive...")
            with tarfile.open(local_tar, "r:gz") as tar:
                tar.extractall(path=tmpdir)

            all_threats = []
            last_scan_id = "N/A"
            scanned_files = 0

            for root, _, files in os.walk(tmpdir):
                for f in files:
                    _, ext = os.path.splitext(f)
                    if ext.lower() in SUPPORTED_EXTENSIONS:
                        scanned_files += 1
                        full_path = os.path.join(root, f)
                        rel_name = os.path.relpath(full_path, tmpdir)
                        logger.info(f"    ├─ Scanning extracted artifact: {rel_name}")

                        res = self.client.scan_file(full_path)
                        last_scan_id = str(getattr(res, "scan_id", last_scan_id))

                        if res.status == ScanStatus.COMPLETED:
                            analysis = getattr(res, "analysis_results", res)
                            items = getattr(analysis, "items", [])
                            for item in items:
                                container = getattr(item, "threats", None)
                                threat_items = getattr(container, "items", []) if container else []
                                for t in threat_items:
                                    all_threats.append({
                                        "file": rel_name,
                                        "severity": str(getattr(t, "severity", "CRITICAL")),
                                        "threat_type": str(getattr(t, "threat_type", "MALICIOUS_PAYLOAD")),
                                        "description": str(getattr(t, "description", "Malicious opcode"))
                                    })
                        else:
                            all_threats.append({
                                "file": rel_name,
                                "severity": "CRITICAL",
                                "description": f"Scan failed: {res.error_message}"
                            })

            logger.info(f"Completed inspection of {scanned_files} extracted model file(s).")
            is_safe = (len(all_threats) == 0)
            return is_safe, last_scan_id, all_threats

    def evaluate_and_enforce_gate(self, s3_model_data_url: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
        """Main enforcement method: Evaluates model artifacts and applies S3 metadata tags."""
        bucket, key = self.parse_s3_uri(s3_model_data_url)

        # Route to appropriate audit path
        if key.lower().endswith(".tar.gz") or key.lower().endswith(".tgz"):
            is_safe, scan_id, threats = self.audit_sagemaker_tarball(bucket, key)
        else:
            is_safe, scan_id, threats = self.audit_remote_s3_weight(bucket, key)

        # Tag S3 Object and Alert
        if is_safe:
            self.tag_s3_object(bucket, key, "Approved", scan_id, threat_count=0)
        else:
            self.tag_s3_object(bucket, key, "Quarantined", scan_id, threat_count=len(threats))
            self.publish_threat_alert(s3_model_data_url, scan_id, threats)

        return is_safe, scan_id, threats

    def create_sagemaker_model(
        self,
        model_name: str,
        s3_model_data_url: str,
        execution_role_arn: str,
        image_uri: str,
        environment: Optional[Dict[str, str]] = None
    ) -> str:
        """Provisions Amazon SageMaker Model entity only after security verification passes."""
        logger.info(f"🚀 Verification Passed! Creating Amazon SageMaker Model: '{model_name}'...")
        
        container_def = {
            "Image": image_uri,
            "ModelDataUrl": s3_model_data_url
        }
        if environment:
            container_def["Environment"] = environment

        try:
            response = self.sm_client.create_model(
                ModelName=model_name,
                PrimaryContainer=container_def,
                ExecutionRoleArn=execution_role_arn,
                Tags=[
                    {"Key": "SecurityAuditedBy", "Value": "CiscoAIDefense"},
                    {"Key": "SecurityStatus", "Value": "Approved"}
                ]
            )
            model_arn = response["ModelArn"]
            logger.info(f"🎉 Successfully created SageMaker Model entity: {model_arn}")
            return model_arn
        except ClientError as e:
            logger.error(f"❌ Failed to create SageMaker model: {e}")
            raise

# =============================================================================
# CLI Entrypoint & Pipeline Handler
# =============================================================================
def main():
    parser = argparse.ArgumentParser(description="Amazon SageMaker Pre-Inference Security Gate powered by Cisco AI Defense.")
    
    # Required Arguments
    parser.add_argument("--s3-model-url", required=True, help="S3 URI of the model artifact (e.g. s3://my-bucket/models/model.tar.gz)")
    
    # SageMaker Creation Arguments (Optional: If omitted, runs in verification-only mode)
    parser.add_argument("--model-name", help="Name of the SageMaker Model entity to create upon verification")
    parser.add_argument("--role-arn", help="IAM Execution Role ARN for SageMaker")
    parser.add_argument("--image-uri", help="ECR Container Image URI for inference (e.g. HuggingFace / Triton)")
    
    # Security & Configuration Arguments
    parser.add_argument("--api-key", help="Cisco AI Defense API Key (or set AI_DEFENSE_API_KEY env)")
    parser.add_argument("--secret-arn", help="AWS Secrets Manager ARN storing Cisco AI Defense API Key")
    parser.add_argument("--sns-topic-arn", help="Amazon SNS Topic ARN for security violation alerts")
    parser.add_argument("--region", default="us-east-1", help="AWS Region (Default: us-east-1)")
    parser.add_argument("--report-out", default="pre_inference_gate_report.json", help="Path to write JSON audit deliverable")

    args = parser.parse_args()

    gate = SageMakerPreInferenceGate(
        api_key=args.api_key,
        secret_arn=args.secret_arn,
        aws_region=args.region,
        sns_topic_arn=args.sns_topic_arn
    )

    logger.info("=" * 80)
    logger.info(f"AUDITING MODEL DATA URL: {args.s3_model_url}")
    logger.info("=" * 80)

    is_safe, scan_id, threats = gate.evaluate_and_enforce_gate(args.s3_model_url)

    # Export Audit Report Deliverable
    report_data = {
        "model_data_url": args.s3_model_url,
        "scan_id": scan_id,
        "is_safe": is_safe,
        "threat_count": len(threats),
        "threats": threats
    }
    with open(args.report_out, "w") as f:
        json.dump(report_data, f, indent=2)
    logger.info(f"📄 Audit certificate written to: {args.report_out}")

    # Enforce Gate Decision
    if not is_safe:
        logger.error("
" + "=" * 80)
        logger.error("🚨 PRE-INFERENCE GATE FAILED: SECURITY POLICY VIOLATION DETECTED")
        logger.error(f"Flagged {len(threats)} malicious threat signature(s):")
        for idx, t in enumerate(threats, start=1):
            logger.error(f"  [{idx}] File: '{t.get('file')}' | [{t.get('severity')}] {t.get('description')}")
        logger.error("=" * 80)
        logger.error("❌ ABORTING DEPLOYMENT: SageMaker Model creation blocked. Zero GPU instances provisioned.")
        sys.exit(1)

    logger.info("
" + "=" * 80)
    logger.info("✅ PRE-INFERENCE GATE PASSED: Model verified clean (0 threats detected).")
    logger.info("=" * 80)

    # Optional: Execute CreateModel if deployment parameters were provided
    if args.model_name and args.role_arn and args.image_uri:
        try:
            gate.create_sagemaker_model(
                model_name=args.model_name,
                s3_model_data_url=args.s3_model_url,
                execution_role_arn=args.role_arn,
                image_uri=args.image_uri
            )
        except Exception as e:
            logger.error(f"Deployment step failed: {e}")
            sys.exit(2)

    sys.exit(0)

if __name__ == "__main__":
    main()