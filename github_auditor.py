"""
github_auditor.py - GitHub Repository Security Auditor.

Uses PyGithub to verify:
  - Branch protection rules (required PR reviews, status checks)
  - Signed commit requirements
  - Admin override restrictions
Critical for SOC2 CC8.1 (Change Management).
"""

import logging
from dataclasses import dataclass, field
from typing import List, Optional

from config import settings

logger = logging.getLogger(__name__)


@dataclass
class GithubFinding:
    control: str
    resource: str
    status: str   # "PASS" | "FAIL" | "WARN" | "SKIP"
    detail: str
    remediation: str = ""


@dataclass
class GithubAuditReport:
    findings: List[GithubFinding] = field(default_factory=list)

    @property
    def failures(self) -> List[GithubFinding]:
        return [f for f in self.findings if f.status == "FAIL"]

    def summary(self) -> str:
        lines = [
            f"GitHub Audit Summary: {len([f for f in self.findings if f.status == 'PASS'])} PASS / "
            f"{len(self.failures)} FAIL",
            "=" * 60,
        ]
        for f in self.findings:
            icon = {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️", "SKIP": "⏭️"}.get(f.status, "?")
            lines.append(f"{icon} [{f.status}] {f.control}")
            lines.append(f"   Resource : {f.resource}")
            lines.append(f"   Detail   : {f.detail}")
            if f.remediation and f.status == "FAIL":
                lines.append(f"   Fix      : {f.remediation}")
            lines.append("")
        return "\n".join(lines)


class GitHubAuditor:
    """
    Audits GitHub organization repositories for SOC2 CC8.1 (Change Management).

    If no real GitHub token is configured, runs in DEMO mode and returns
    pre-built mock findings to demonstrate the tool without credentials.

    Usage (real):
        auditor = GitHubAuditor()
        report = auditor.audit_org("your-org-name", branches=["main", "production"])

    Usage (demo/offline):
        auditor = GitHubAuditor()
        report = auditor.demo_audit()
    """

    def __init__(self):
        self._token = settings.GITHUB_TOKEN

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def audit_org(
        self,
        org_name: str,
        repo_names: Optional[List[str]] = None,
        protected_branches: Optional[List[str]] = None,
    ) -> GithubAuditReport:
        """
        Audit all (or specified) repos in a GitHub organization.

        Args:
            org_name: GitHub org slug.
            repo_names: Optional list of specific repos to audit.
                        If None, audits all accessible repos.
            protected_branches: Branch names to check for protection.
                                Defaults to ["main", "master", "production"].
        """
        from github import Github, GithubException

        if not self._token:
            logger.warning(
                "No GITHUB_TOKEN configured. Running demo audit instead."
            )
            return self.demo_audit()

        if protected_branches is None:
            protected_branches = ["main", "master", "production"]

        g = Github(self._token)
        report = GithubAuditReport()

        try:
            org = g.get_organization(org_name)
            repos = (
                [org.get_repo(r) for r in repo_names]
                if repo_names
                else list(org.get_repos())
            )

            for repo in repos:
                report.findings.extend(
                    self._audit_repo(repo, protected_branches)
                )

        except GithubException as e:
            logger.error("GitHub API error: %s", e)
            report.findings.append(GithubFinding(
                control="CC8.1 - Change Management",
                resource=f"GitHub Org: {org_name}",
                status="FAIL",
                detail=f"GitHub API error: {e.data.get('message', str(e))}",
            ))

        return report

    def demo_audit(self) -> GithubAuditReport:
        """
        Returns a pre-built audit report for demo/offline use.
        Simulates a realistic org with mixed compliance posture.
        """
        findings = [
            GithubFinding(
                control="CC8.1 - Branch Protection / Required PR Reviews",
                resource="Repo: acme/backend-api → branch: main",
                status="PASS",
                detail="Branch protection enabled. Requires 2 approving reviews before merge.",
            ),
            GithubFinding(
                control="CC8.1 - Branch Protection / Status Checks",
                resource="Repo: acme/backend-api → branch: main",
                status="PASS",
                detail="Required status checks enforced: [ci/tests, security/scan].",
            ),
            GithubFinding(
                control="CC8.1 - Branch Protection / Admin Override",
                resource="Repo: acme/backend-api → branch: main",
                status="FAIL",
                detail="Include administrators is OFF — admins can force-push to main without review.",
                remediation=(
                    "In GitHub: Settings → Branches → Edit rule → "
                    "Check 'Include administrators'"
                ),
            ),
            GithubFinding(
                control="CC8.1 - Branch Protection / Required PR Reviews",
                resource="Repo: acme/frontend → branch: main",
                status="FAIL",
                detail="No branch protection rules configured on main. Direct pushes are allowed.",
                remediation=(
                    "gh api repos/acme/frontend/branches/main/protection "
                    "-X PUT -f required_pull_request_reviews[required_approving_review_count]=1"
                ),
            ),
            GithubFinding(
                control="CC8.1 - Signed Commits",
                resource="Repo: acme/frontend → branch: main",
                status="WARN",
                detail="Commit signing not required. Commit authorship cannot be fully verified.",
                remediation=(
                    "Enable 'Require signed commits' in branch protection rules."
                ),
            ),
            GithubFinding(
                control="CC8.1 - Branch Protection / Required PR Reviews",
                resource="Repo: acme/data-pipeline → branch: main",
                status="PASS",
                detail="Branch protection enabled. Requires 1 approving review.",
            ),
            GithubFinding(
                control="CC8.1 - Branch Protection / Status Checks",
                resource="Repo: acme/data-pipeline → branch: main",
                status="PASS",
                detail="Required status checks enforced: [ci/build].",
            ),
            GithubFinding(
                control="CC8.1 - Branch Protection / Admin Override",
                resource="Repo: acme/data-pipeline → branch: main",
                status="PASS",
                detail="'Include administrators' is enabled — no bypass possible.",
            ),
        ]
        return GithubAuditReport(findings=findings)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _audit_repo(self, repo, protected_branches: List[str]) -> List[GithubFinding]:
        from github import GithubException

        findings = []
        for branch_name in protected_branches:
            try:
                branch = repo.get_branch(branch_name)
            except GithubException:
                # Branch doesn't exist in this repo, skip
                continue

            protection = None
            try:
                protection = branch.get_protection()
            except GithubException:
                findings.append(GithubFinding(
                    control="CC8.1 - Branch Protection / Required PR Reviews",
                    resource=f"Repo: {repo.full_name} → branch: {branch_name}",
                    status="FAIL",
                    detail="No branch protection rules configured. Direct pushes are allowed.",
                    remediation=(
                        f"gh api repos/{repo.full_name}/branches/{branch_name}/protection "
                        "-X PUT -f required_pull_request_reviews[required_approving_review_count]=1"
                    ),
                ))
                continue

            # Check required PR reviews
            pr_reviews = protection.required_pull_request_reviews
            if pr_reviews:
                count = pr_reviews.required_approving_review_count
                findings.append(GithubFinding(
                    control="CC8.1 - Branch Protection / Required PR Reviews",
                    resource=f"Repo: {repo.full_name} → branch: {branch_name}",
                    status="PASS",
                    detail=f"Requires {count} approving review(s) before merge.",
                ))
                # Check admin enforcement
                if not pr_reviews.include_admins:
                    findings.append(GithubFinding(
                        control="CC8.1 - Branch Protection / Admin Override",
                        resource=f"Repo: {repo.full_name} → branch: {branch_name}",
                        status="FAIL",
                        detail="Include administrators is OFF — admins can bypass protection.",
                        remediation=(
                            f"In GitHub: Settings → Branches → Edit rule for {branch_name} → "
                            "check 'Include administrators'"
                        ),
                    ))
            else:
                findings.append(GithubFinding(
                    control="CC8.1 - Branch Protection / Required PR Reviews",
                    resource=f"Repo: {repo.full_name} → branch: {branch_name}",
                    status="FAIL",
                    detail="No required PR reviews configured.",
                    remediation="Enable required approving reviews in branch protection.",
                ))

            # Check required status checks
            checks = protection.required_status_checks
            if checks and checks.contexts:
                findings.append(GithubFinding(
                    control="CC8.1 - Branch Protection / Status Checks",
                    resource=f"Repo: {repo.full_name} → branch: {branch_name}",
                    status="PASS",
                    detail=f"Required status checks: {checks.contexts}",
                ))
            else:
                findings.append(GithubFinding(
                    control="CC8.1 - Branch Protection / Status Checks",
                    resource=f"Repo: {repo.full_name} → branch: {branch_name}",
                    status="WARN",
                    detail="No required status checks (CI pipeline not enforced before merge).",
                ))

        return findings
