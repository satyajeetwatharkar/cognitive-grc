"""
compliance_brain.py - Compliance Brain (Drift Detection Engine).

Uses Google Gemini via LangChain to:
  1. Accept audit data from the AWS Agent, GitHub Auditor, and Access Reconciler.
  2. Query the RAG pipeline for relevant policy context.
  3. Evaluate each control finding against internal policy.
  4. Generate a compliance verdict, IaC remediation code, and missing policy drafts.
"""

import asyncio
import logging
from dataclasses import dataclass, field
from typing import List, Optional

from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import HumanMessage, SystemMessage

from config import settings
from rag_pipeline import RagPipeline
from aws_audit_agent import AuditFinding, AwsAuditReport
from github_auditor import GithubFinding, GithubAuditReport
from access_reconciler import ReconciliationResult

logger = logging.getLogger(__name__)


SYSTEM_PROMPT = """You are an expert GRC (Governance, Risk, and Compliance) analyst specializing 
in SOC2 Type II and ISO 27001 frameworks. You are analyzing audit findings from a cloud 
environment and cross-referencing them against internal policies retrieved from a compliance 
knowledge base.

For each finding:
1. Determine if the finding represents a COMPLIANCE DRIFT (policy says one thing, environment does another).
2. Assign a risk severity: CRITICAL, HIGH, MEDIUM, or LOW.
3. Cite the specific SOC2 Trust Service Criteria (CC) or ISO control that is violated.
4. If the finding is a FAIL, generate an exact Terraform or AWS CLI remediation snippet.
5. If there is a missing policy, draft a concise policy statement in plain English.

Be precise, structured, and produce output formatted as clean JSON."""


@dataclass
class ComplianceVerdict:
    """The brain's evaluated verdict on a set of audit findings."""
    control: str
    resource: str
    raw_status: str         # Original status from the agent
    drift_detected: bool
    severity: str           # CRITICAL | HIGH | MEDIUM | LOW | OK
    framework_citation: str # e.g., "SOC2 CC6.1"
    explanation: str
    remediation_iac: str = ""
    missing_policy_draft: str = ""


@dataclass
class BrainReport:
    """Full output from the Compliance Brain."""
    verdicts: List[ComplianceVerdict] = field(default_factory=list)
    drift_alerts: List[ComplianceVerdict] = field(default_factory=list)
    executive_summary: str = ""

    def __post_init__(self):
        self.drift_alerts = [v for v in self.verdicts if v.drift_detected]

    def rebuild_drift_alerts(self):
        self.drift_alerts = [v for v in self.verdicts if v.drift_detected]

    def summary(self) -> str:
        lines = [
            f"Compliance Brain Report",
            f"Drift Alerts : {len(self.drift_alerts)} critical issues detected",
            f"Total Controls Evaluated: {len(self.verdicts)}",
            "=" * 60,
        ]
        if self.executive_summary:
            lines.append("\nEXECUTIVE SUMMARY:")
            lines.append(self.executive_summary)
            lines.append("")
        for v in self.verdicts:
            icon = "🔴" if v.severity == "CRITICAL" else "🟠" if v.severity == "HIGH" else "🟡" if v.severity == "MEDIUM" else "🟢"
            lines.append(f"{icon} [{v.severity}] {v.control}")
            lines.append(f"   Resource   : {v.resource}")
            lines.append(f"   Drift      : {'YES ⚠️' if v.drift_detected else 'No'}")
            lines.append(f"   Citation   : {v.framework_citation}")
            lines.append(f"   Analysis   : {v.explanation}")
            if v.remediation_iac:
                lines.append(f"   Remediation:\n{v.remediation_iac}")
            if v.missing_policy_draft:
                lines.append(f"   Policy Draft:\n{v.missing_policy_draft}")
            lines.append("")
        return "\n".join(lines)


class ComplianceBrain:
    """
    The central intelligence of the GRC tool.

    Connects audit data from all agents with the RAG knowledge base,
    then uses Gemini to produce a deep compliance analysis.

    Usage:
        brain = ComplianceBrain(rag_pipeline)
        report = await brain.evaluate(
            aws_report=aws_report,
            github_report=github_report,
            access_result=access_result,
        )
        print(report.summary())
    """

    def __init__(self, rag: RagPipeline):
        self._rag = rag
        self._llm = ChatGoogleGenerativeAI(
            model=settings.GEMINI_MODEL,
            google_api_key=settings.GOOGLE_API_KEY,
            temperature=0.1,  # Low temp for deterministic compliance output
        )
        # Limit concurrent Gemini API calls to prevent 429 Too Many Requests rate limits
        self._semaphore = asyncio.Semaphore(3)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def evaluate(
        self,
        aws_report: Optional[AwsAuditReport] = None,
        github_report: Optional[GithubAuditReport] = None,
        access_result: Optional[ReconciliationResult] = None,
    ) -> BrainReport:
        """
        Evaluate all findings concurrently, cross-reference with RAG, and produce verdicts.
        """
        brain_report = BrainReport()
        evaluation_tasks = []

        # Process AWS findings
        if aws_report:
            logger.info("Evaluating %d AWS findings concurrently...", len(aws_report.findings))
            for finding in aws_report.findings:
                evaluation_tasks.append(self._aevaluate_finding(
                    control=finding.control,
                    resource=finding.resource,
                    status=finding.status,
                    detail=finding.detail,
                    remediation_hint=finding.remediation,
                ))

        # Process GitHub findings
        if github_report:
            logger.info("Evaluating %d GitHub findings concurrently...", len(github_report.findings))
            for finding in github_report.findings:
                evaluation_tasks.append(self._aevaluate_finding(
                    control=finding.control,
                    resource=finding.resource,
                    status=finding.status,
                    detail=finding.detail,
                    remediation_hint=finding.remediation,
                ))

        # Process access violations
        if access_result and access_result.has_violations:
            logger.info("Evaluating %d access violations concurrently...", len(access_result.violation_users))
            for username in access_result.violation_users:
                evaluation_tasks.append(self._aevaluate_finding(
                    control="CC6.2 - Logical and Physical Access Controls",
                    resource=f"IAM User: {username}",
                    status="FAIL",
                    detail=(
                        f"User '{username}' has active AWS IAM access but is NOT in the HR roster. "
                        "This indicates a potential ghost account or incomplete offboarding."
                    ),
                    remediation_hint=f"aws iam delete-user --user-name {username}  # After verifying",
                ))

        # Run all LLM evaluations concurrently
        if evaluation_tasks:
            verdicts = await asyncio.gather(*evaluation_tasks)
            brain_report.verdicts.extend(verdicts)

        brain_report.rebuild_drift_alerts()

        # Generate executive summary asynchronously if we have findings
        if brain_report.verdicts:
            brain_report.executive_summary = await self._agenerate_executive_summary(brain_report)

        return brain_report

    async def agenerate_remediation_iac(self, finding_detail: str, control: str) -> str:
        """
        Standalone async method: generate Terraform or AWS CLI remediation for a specific finding.
        """
        prompt = f"""
        Generate the exact Terraform HCL or AWS CLI command to remediate the following compliance finding.
        Be precise — output only the code block with a brief one-line explanation above it.
        
        Control: {control}
        Finding: {finding_detail}
        """
        response = await self._llm.ainvoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=prompt),
        ])
        return response.content.strip()

    async def agenerate_missing_policy(self, control: str, gap_description: str) -> str:
        """
        Standalone async method: draft a missing policy statement.
        """
        prompt = f"""
        The following SOC2/ISO control lacks a supporting organizational policy.
        Draft a concise, professional policy statement (100-200 words) that would satisfy an auditor.
        
        Control: {control}
        Gap: {gap_description}
        
        Format as:
        POLICY TITLE: [title]
        EFFECTIVE DATE: [Today]
        POLICY STATEMENT: [text]
        """
        response = await self._llm.ainvoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=prompt),
        ])
        return response.content.strip()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _aevaluate_finding(
        self,
        control: str,
        resource: str,
        status: str,
        detail: str,
        remediation_hint: str = "",
    ) -> ComplianceVerdict:
        """
        Query RAG for relevant policy context async, then call Gemini to produce
        a structured verdict. Uses a semaphore to prevent rate limiting.
        """
        # OPTIMIZATION: If the deterministic auditor already marked this as a PASS,
        # skip the LLM entirely to save massive API quotas and execution time!
        if status.upper() in ("PASS", "OK"):
            return ComplianceVerdict(
                control=control,
                resource=resource,
                raw_status=status,
                drift_detected=False,
                severity="OK",
                framework_citation=control.split(" - ")[0] if " - " in control else control,
                explanation=detail,
            )

        async with self._semaphore:
            # Retrieve relevant policy context from ChromaDB
            policy_context = ""
            try:
                docs = await self._rag.asimilarity_search(f"{control} {detail}", k=3)
                if docs:
                    policy_context = "\n\n".join([d.page_content for d in docs])
            except Exception as e:
                logger.warning("RAG retrieval failed: %s", e)

        prompt = self._build_evaluation_prompt(
            control, resource, status, detail, remediation_hint, policy_context
        )

        # Retry loop for Gemini 429 Rate Limits
        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = await self._llm.ainvoke([
                    SystemMessage(content=SYSTEM_PROMPT),
                    HumanMessage(content=prompt),
                ])
                return self._parse_llm_verdict(response.content, control, resource, status)
            except Exception as e:
                if "429" in str(e) or "RetryInfo" in str(e):
                    if attempt < max_retries - 1:
                        logger.warning(f"Rate limited by Gemini on '{control}'. Retrying in 5 seconds...")
                        await asyncio.sleep(5)
                        continue
                logger.error("LLM evaluation failed for '%s': %s", control, e)
                break

        # Fallback: heuristic verdict if LLM failed or exhausted retries
        return ComplianceVerdict(
            control=control,
            resource=resource,
            raw_status=status,
            drift_detected=(status == "FAIL"),
            severity="HIGH" if status == "FAIL" else "OK",
            framework_citation=control.split(" - ")[0] if " - " in control else control,
            explanation=detail,
            remediation_iac=remediation_hint,
        )

    def _build_evaluation_prompt(
        self, control, resource, status, detail, remediation_hint, policy_context
    ) -> str:
        return f"""
Evaluate the following audit finding against our internal compliance policies.

AUDIT FINDING:
  Control    : {control}
  Resource   : {resource}
  Status     : {status}
  Detail     : {detail}
  Auto-Fix   : {remediation_hint if remediation_hint else "None provided"}

RELEVANT INTERNAL POLICY CONTEXT (from our knowledge base):
{policy_context if policy_context else "No matching internal policy found — this may indicate a missing policy."}

Respond ONLY with a JSON object in this exact format:
{{
  "drift_detected": true/false,
  "severity": "CRITICAL|HIGH|MEDIUM|LOW|OK",
  "framework_citation": "SOC2 CCX.X or ISO 27001 A.X.X",
  "explanation": "Brief explanation of the compliance impact",
  "remediation_iac": "Terraform HCL or AWS CLI snippet (only if FAIL, else empty string)",
  "missing_policy_draft": "Draft policy text if no internal policy was found, else empty string"
}}
"""

    def _parse_llm_verdict(
        self, llm_output: str, control: str, resource: str, raw_status: str
    ) -> ComplianceVerdict:
        """Parse LLM JSON output into a ComplianceVerdict."""
        import json
        import re

        # Extract JSON block (handle markdown code fences)
        json_match = re.search(r"\{.*\}", llm_output, re.DOTALL)
        if not json_match:
            raise ValueError(f"No JSON found in LLM output: {llm_output[:200]}")

        data = json.loads(json_match.group())
        return ComplianceVerdict(
            control=control,
            resource=resource,
            raw_status=raw_status,
            drift_detected=data.get("drift_detected", raw_status == "FAIL"),
            severity=data.get("severity", "MEDIUM"),
            framework_citation=data.get("framework_citation", control),
            explanation=data.get("explanation", ""),
            remediation_iac=data.get("remediation_iac", ""),
            missing_policy_draft=data.get("missing_policy_draft", ""),
        )

    async def _agenerate_executive_summary(self, report: BrainReport) -> str:
        """Generate a plain-English executive summary logically async."""
        total = len(report.verdicts)
        critical = sum(1 for v in report.verdicts if v.severity == "CRITICAL")
        high = sum(1 for v in report.verdicts if v.severity == "HIGH")
        drifts = len(report.drift_alerts)

        prompt = f"""
        You have just completed a full GRC audit. Produce a 3-paragraph executive summary for a CISO.
        
        Audit Statistics:
        - Total controls evaluated: {total}
        - Compliance drifts detected: {drifts}
        - CRITICAL severity issues: {critical}
        - HIGH severity issues: {high}
        
        Key failures:
        {chr(10).join([f"- {v.control}: {v.explanation}" for v in report.drift_alerts[:5]])}
        
        The summary should cover: (1) overall risk posture, (2) most critical findings, (3) recommended next steps.
        """
        try:
            response = await self._llm.ainvoke([
                SystemMessage(content=SYSTEM_PROMPT),
                HumanMessage(content=prompt),
            ])
            return response.content.strip()
        except Exception as e:
            logger.warning("Executive summary generation failed: %s", e)
            return (
                f"Audit complete. {total} controls evaluated. "
                f"{drifts} drift alerts detected ({critical} CRITICAL, {high} HIGH)."
            )
