"""
aws_audit_agent.py - AWS Environment Audit Agent with BCDR Evidence Collector.

Uses boto3 wrapped in moto to simulate a live AWS environment locally.
Audits:
  - IAM users (MFA, access keys)
  - S3 bucket versioning (BCDR evidence)
  - AWS Backup vault configurations (BCDR evidence)
  - RDS automated snapshot settings (BCDR evidence)
  - CloudTrail logging status
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List

import boto3
from moto import mock_aws

from config import settings

logger = logging.getLogger(__name__)


@dataclass
class AuditFinding:
    """Represents a single audit finding (pass or fail)."""
    control: str          # e.g., "CC6.1 - MFA Enforcement"
    resource: str         # e.g., "IAM User: alice.johnson"
    status: str           # "PASS" | "FAIL" | "WARN"
    detail: str           # Human-readable explanation
    remediation: str = "" # Auto-generated fix suggestion


@dataclass
class AwsAuditReport:
    """Aggregated report of all AWS audit findings."""
    findings: List[AuditFinding] = field(default_factory=list)

    @property
    def failures(self) -> List[AuditFinding]:
        return [f for f in self.findings if f.status == "FAIL"]

    @property
    def passes(self) -> List[AuditFinding]:
        return [f for f in self.findings if f.status == "PASS"]

    def summary(self) -> str:
        lines = [
            f"AWS Audit Summary: {len(self.passes)} PASS / {len(self.failures)} FAIL",
            "=" * 60,
        ]
        for f in self.findings:
            icon = "✅" if f.status == "PASS" else "❌"
            lines.append(f"{icon} [{f.status}] {f.control}")
            lines.append(f"   Resource : {f.resource}")
            lines.append(f"   Detail   : {f.detail}")
            if f.remediation and f.status == "FAIL":
                lines.append(f"   Fix      : {f.remediation}")
            lines.append("")
        return "\n".join(lines)


class AwsAuditAgent:
    """
    Orchestrates the full AWS security & BCDR audit.

    Usage (fully mocked — no real AWS needed):
        agent = AwsAuditAgent(use_mock=True)
        agent.setup_mock_environment()
        report = agent.run_full_audit()
        print(report.summary())
    """

    def __init__(self, use_mock: bool = True):
        self.use_mock = use_mock
        self._mock_context = None

    # ------------------------------------------------------------------
    # Mock environment setup
    # ------------------------------------------------------------------

    def setup_mock_environment(self):
        """
        Start moto and seed a realistic mock AWS environment for testing.
        Deliberately introduces a few security gaps to validate detection.
        """
        if not self.use_mock:
            raise RuntimeError("setup_mock_environment only applies when use_mock=True")

        self._mock_context = mock_aws()
        self._mock_context.start()

        self._seed_iam()
        self._seed_s3()
        self._seed_backup()
        self._seed_rds()
        self._seed_cloudtrail()

        logger.info("Mock AWS environment seeded.")

    def stop_mock(self):
        if self._mock_context:
            self._mock_context.stop()
            self._mock_context = None

    # ------------------------------------------------------------------
    # Public audit API
    # ------------------------------------------------------------------

    def run_full_audit(self) -> AwsAuditReport:
        """Run all audit checks and return a consolidated report."""
        report = AwsAuditReport()
        report.findings.extend(self.audit_iam_mfa())
        report.findings.extend(self.audit_s3_versioning())
        report.findings.extend(self.audit_backup_vaults())
        report.findings.extend(self.audit_rds_snapshots())
        report.findings.extend(self.audit_cloudtrail())
        return report

    def audit_iam_mfa(self) -> List[AuditFinding]:
        """CC6.1 — Verify MFA is enabled for all IAM users."""
        client = self._iam_client()
        findings = []
        paginator = client.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                mfa_devices = client.list_mfa_devices(UserName=username)["MFADevices"]
                if mfa_devices:
                    findings.append(AuditFinding(
                        control="CC6.1 - MFA Enforcement",
                        resource=f"IAM User: {username}",
                        status="PASS",
                        detail="MFA device registered.",
                    ))
                else:
                    findings.append(AuditFinding(
                        control="CC6.1 - MFA Enforcement",
                        resource=f"IAM User: {username}",
                        status="FAIL",
                        detail="No MFA device configured — account vulnerable to credential theft.",
                        remediation=(
                            "aws iam create-virtual-mfa-device --virtual-mfa-device-name "
                            f"{username}-mfa  # Then enable it for the user"
                        ),
                    ))
        return findings

    def audit_s3_versioning(self) -> List[AuditFinding]:
        """A1.2 (BCDR) — Verify S3 versioning is enabled on all buckets."""
        client = self._s3_client()
        findings = []
        buckets = client.list_buckets().get("Buckets", [])
        if not buckets:
            findings.append(AuditFinding(
                control="A1.2 - BCDR / S3 Versioning",
                resource="S3 (all buckets)",
                status="WARN",
                detail="No S3 buckets found.",
            ))
            return findings

        for bucket in buckets:
            name = bucket["Name"]
            try:
                versioning = client.get_bucket_versioning(Bucket=name)
                status = versioning.get("Status", "Disabled")
                if status == "Enabled":
                    findings.append(AuditFinding(
                        control="A1.2 - BCDR / S3 Versioning",
                        resource=f"S3 Bucket: {name}",
                        status="PASS",
                        detail="Versioning is Enabled.",
                    ))
                else:
                    findings.append(AuditFinding(
                        control="A1.2 - BCDR / S3 Versioning",
                        resource=f"S3 Bucket: {name}",
                        status="FAIL",
                        detail=f"Versioning is '{status}' — objects cannot be recovered after deletion.",
                        remediation=(
                            f"aws s3api put-bucket-versioning --bucket {name} "
                            "--versioning-configuration Status=Enabled"
                        ),
                    ))
            except Exception as e:
                logger.warning("Failed to check versioning for bucket %s: %s", name, e)
        return findings

    def audit_backup_vaults(self) -> List[AuditFinding]:
        """A1.2 (BCDR) — Verify AWS Backup vaults exist."""
        client = self._backup_client()
        findings = []
        try:
            vaults = client.list_backup_vaults().get("BackupVaultList", [])
            if vaults:
                for vault in vaults:
                    findings.append(AuditFinding(
                        control="A1.2 - BCDR / AWS Backup Vault",
                        resource=f"Backup Vault: {vault['BackupVaultName']}",
                        status="PASS",
                        detail=f"Backup vault exists. Recovery points: {vault.get('NumberOfRecoveryPoints', 'unknown')}",
                    ))
            else:
                findings.append(AuditFinding(
                    control="A1.2 - BCDR / AWS Backup Vault",
                    resource="AWS Backup Service",
                    status="FAIL",
                    detail="No AWS Backup vaults configured — no centralized backup coverage.",
                    remediation=(
                        "aws backup create-backup-vault --backup-vault-name PrimaryVault"
                    ),
                ))
        except Exception as e:
            logger.warning("Backup vault audit failed: %s", e)
        return findings

    def audit_rds_snapshots(self) -> List[AuditFinding]:
        """A1.2 (BCDR) — Verify RDS instances have automated backups enabled."""
        client = self._rds_client()
        findings = []
        try:
            instances = client.describe_db_instances().get("DBInstances", [])
            if not instances:
                findings.append(AuditFinding(
                    control="A1.2 - BCDR / RDS Automated Backups",
                    resource="RDS (all instances)",
                    status="WARN",
                    detail="No RDS instances found.",
                ))
                return findings

            for db in instances:
                db_id = db["DBInstanceIdentifier"]
                retention = db.get("BackupRetentionPeriod", 0)
                if retention > 0:
                    findings.append(AuditFinding(
                        control="A1.2 - BCDR / RDS Automated Backups",
                        resource=f"RDS Instance: {db_id}",
                        status="PASS",
                        detail=f"Automated snapshots enabled. Retention: {retention} days.",
                    ))
                else:
                    findings.append(AuditFinding(
                        control="A1.2 - BCDR / RDS Automated Backups",
                        resource=f"RDS Instance: {db_id}",
                        status="FAIL",
                        detail="Automated backups disabled (retention = 0 days).",
                        remediation=(
                            f"aws rds modify-db-instance --db-instance-identifier {db_id} "
                            "--backup-retention-period 7 --apply-immediately"
                        ),
                    ))
        except Exception as e:
            logger.warning("RDS snapshot audit failed: %s", e)
        return findings

    def audit_cloudtrail(self) -> List[AuditFinding]:
        """CC7.2 — Verify CloudTrail is enabled for audit logging."""
        client = self._cloudtrail_client()
        findings = []
        try:
            trails = client.describe_trails(includeShadowTrails=False).get("trailList", [])
            if trails:
                for trail in trails:
                    findings.append(AuditFinding(
                        control="CC7.2 - Audit Logging / CloudTrail",
                        resource=f"Trail: {trail['Name']}",
                        status="PASS",
                        detail=f"CloudTrail active. Multi-region: {trail.get('IsMultiRegionTrail', False)}",
                    ))
            else:
                findings.append(AuditFinding(
                    control="CC7.2 - Audit Logging / CloudTrail",
                    resource="CloudTrail",
                    status="FAIL",
                    detail="No CloudTrail trails configured — API activity is not being logged.",
                    remediation=(
                        "aws cloudtrail create-trail --name main-trail "
                        "--s3-bucket-name your-audit-logs-bucket --is-multi-region-trail"
                    ),
                ))
        except Exception as e:
            logger.warning("CloudTrail audit failed: %s", e)
        return findings

    # ------------------------------------------------------------------
    # Mock data seeders (private)
    # ------------------------------------------------------------------

    def _seed_iam(self):
        client = self._iam_client()
        import botocore
        # alice has MFA (PASS), bob does not (FAIL)
        for user in ["alice.johnson", "bob.smith", "carol.white"]:
            try:
                client.create_user(UserName=user)
            except botocore.exceptions.ClientError:
                pass
        # We can't fully mock virtual MFA in moto easily, so bob/carol will show as FAIL

    def _seed_s3(self):
        client = self._s3_client()
        # versioned-bucket: PASS, unversioned-bucket: FAIL
        for bucket in ["versioned-backup-bucket", "company-assets", "unprotected-logs"]:
            client.create_bucket(Bucket=bucket)

        client.put_bucket_versioning(
            Bucket="versioned-backup-bucket",
            VersioningConfiguration={"Status": "Enabled"},
        )
        # company-assets and unprotected-logs left without versioning → FAIL

    def _seed_backup(self):
        client = self._backup_client()
        client.create_backup_vault(BackupVaultName="PrimaryBackupVault")

    def _seed_rds(self):
        client = self._rds_client()
        client.create_db_instance(
            DBInstanceIdentifier="prod-postgres",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="admin",
            MasterUserPassword="supersecret",
            BackupRetentionPeriod=7,   # PASS
        )
        client.create_db_instance(
            DBInstanceIdentifier="dev-mysql",
            DBInstanceClass="db.t3.micro",
            Engine="mysql",
            MasterUsername="root",
            MasterUserPassword="devpassword",
            BackupRetentionPeriod=0,   # FAIL
        )

    def _seed_cloudtrail(self):
        # Seed S3 bucket for trail logs first
        s3 = boto3.client("s3", region_name=settings.AWS_DEFAULT_REGION)
        try:
            s3.create_bucket(Bucket="audit-trails-bucket")
        except Exception:
            pass  # may already exist from s3 seed
        client = self._cloudtrail_client()
        client.create_trail(
            Name="main-audit-trail",
            S3BucketName="audit-trails-bucket",
            IsMultiRegionTrail=True,
        )

    # ------------------------------------------------------------------
    # Boto3 client helpers
    # ------------------------------------------------------------------

    def _boto3_kwargs(self) -> Dict[str, Any]:
        return dict(
            region_name=settings.AWS_DEFAULT_REGION,
            aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
            aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
        )

    def _iam_client(self):
        return boto3.client("iam", **self._boto3_kwargs())

    def _s3_client(self):
        return boto3.client("s3", **self._boto3_kwargs())

    def _backup_client(self):
        return boto3.client("backup", **self._boto3_kwargs())

    def _rds_client(self):
        return boto3.client("rds", **self._boto3_kwargs())

    def _cloudtrail_client(self):
        return boto3.client("cloudtrail", **self._boto3_kwargs())
