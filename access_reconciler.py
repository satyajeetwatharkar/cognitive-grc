"""
access_reconciler.py - Access Reconciliation Checker.

Compares active IAM users in AWS (real or moto-mocked) against an HR
employee roster (CSV/JSON). Any active IAM user missing from the roster
is flagged as an access violation.
"""

import logging
from dataclasses import dataclass, field
from typing import List, Set

import boto3
import pandas as pd
from moto import mock_aws

from config import settings

logger = logging.getLogger(__name__)


@dataclass
class ReconciliationResult:
    """Result of an access reconciliation check."""
    total_iam_users: int = 0
    total_hr_users: int = 0
    matched_users: List[str] = field(default_factory=list)
    violation_users: List[str] = field(default_factory=list)   # IAM users not in HR
    offboarded_users: List[str] = field(default_factory=list)  # HR users not in IAM (informational)

    @property
    def has_violations(self) -> bool:
        return len(self.violation_users) > 0

    def summary(self) -> str:
        lines = [
            f"Total IAM Users   : {self.total_iam_users}",
            f"Total HR Users    : {self.total_hr_users}",
            f"Matched (OK)      : {len(self.matched_users)}",
            f"Violations (IAM not in HR): {len(self.violation_users)}",
            f"Offboarded (HR not in IAM): {len(self.offboarded_users)}",
        ]
        if self.violation_users:
            lines.append("\n🚨 ACCESS VIOLATIONS:")
            for u in self.violation_users:
                lines.append(f"  - {u}")
        return "\n".join(lines)


class AccessReconciler:
    """
    Compares IAM users (from AWS / moto mock) against an HR roster CSV.

    Usage (mocked):
        reconciler = AccessReconciler(use_mock=True)
        reconciler.setup_mock_iam()         # seed mock IAM users
        result = reconciler.reconcile("hr_roster.csv")
        print(result.summary())
    """

    def __init__(self, use_mock: bool = True):
        self.use_mock = use_mock
        self._mock_context = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def setup_mock_iam(self, usernames: List[str] = None):
        """
        Start the moto mock and seed IAM with test users.
        Call before reconcile() when use_mock=True.
        """
        if not self.use_mock:
            raise RuntimeError("setup_mock_iam only applies when use_mock=True")

        # Default test users that intentionally include a ghost account
        if usernames is None:
            usernames = [
                "alice.johnson",
                "bob.smith",
                "carol.white",
                "dave.brown",
                "eve.ghost",        # <-- This user is NOT on the HR roster
                "frank.contractor", # <-- Also a violation
            ]

        self._mock_context = mock_aws()
        self._mock_context.start()

        import botocore
        client = boto3.client("iam", region_name=settings.AWS_DEFAULT_REGION)
        for username in usernames:
            try:
                client.create_user(UserName=username)
                logger.debug("Mock IAM user created: %s", username)
            except botocore.exceptions.ClientError as e:
                pass


        logger.info("Mock IAM initialized with %d users.", len(usernames))

    def stop_mock(self):
        """Stop the moto mock context (if started)."""
        if self._mock_context:
            self._mock_context.stop()
            self._mock_context = None

    def reconcile(self, hr_roster_path: str) -> ReconciliationResult:
        """
        Main reconciliation method.

        Args:
            hr_roster_path: Path to a CSV file with at minimum a column
                            named 'username' containing IAM-style usernames.

        Returns:
            ReconciliationResult with violations highlighted.
        """
        iam_users = self._get_iam_users()
        hr_users = self._load_hr_roster(hr_roster_path)

        result = ReconciliationResult(
            total_iam_users=len(iam_users),
            total_hr_users=len(hr_users),
        )

        result.matched_users = sorted(iam_users & hr_users)
        result.violation_users = sorted(iam_users - hr_users)   # In IAM but NOT HR
        result.offboarded_users = sorted(hr_users - iam_users)  # In HR but NOT IAM

        if result.has_violations:
            logger.warning(
                "ACCESS RECONCILIATION: %d violation(s) found!",
                len(result.violation_users),
            )
        else:
            logger.info("Access reconciliation clean — no violations.")

        return result

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _get_iam_users(self) -> Set[str]:
        """Fetch all IAM usernames from AWS (real or mocked)."""
        client = boto3.client(
            "iam",
            region_name=settings.AWS_DEFAULT_REGION,
            aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
            aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
        )
        paginator = client.get_paginator("list_users")
        users: Set[str] = set()
        for page in paginator.paginate():
            for user in page["Users"]:
                users.add(user["UserName"])
        logger.info("IAM users fetched: %d", len(users))
        return users

    def _load_hr_roster(self, path: str) -> Set[str]:
        """
        Load the HR roster CSV. Expects a 'username' column.
        Strips whitespace and lowercases for robust matching.
        """
        df = pd.read_csv(path)
        if "username" not in df.columns:
            raise ValueError(
                f"HR roster CSV must have a 'username' column. Columns found: {list(df.columns)}"
            )
        usernames = set(df["username"].dropna().str.strip().str.lower())
        logger.info("HR roster loaded: %d employees.", len(usernames))
        return usernames
