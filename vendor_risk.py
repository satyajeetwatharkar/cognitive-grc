"""
vendor_risk.py - Vendor Risk Assessment Module.

Accepts a CSV of software vendors and uses the Tavily Search API (or a
demo mode) to perform OSINT on each vendor's SOC2/security posture.
Outputs a structured vendor risk matrix.
"""

import logging
from dataclasses import dataclass, field
from typing import List

import pandas as pd

from config import settings

logger = logging.getLogger(__name__)


@dataclass
class VendorRiskEntry:
    """Risk assessment for a single vendor."""
    vendor_name: str
    category: str                # e.g., "Cloud Infrastructure", "SaaS"
    soc2_status: str             # "Confirmed", "Unconfirmed", "N/A", "Unknown"
    iso27001: bool = False
    trust_center_url: str = ""
    risk_level: str = "MEDIUM"   # LOW | MEDIUM | HIGH | CRITICAL
    notes: str = ""
    osint_snippet: str = ""      # Raw excerpt from Tavily search result


@dataclass
class VendorRiskMatrix:
    """Aggregated vendor risk matrix."""
    entries: List[VendorRiskEntry] = field(default_factory=list)

    @property
    def high_risk_vendors(self) -> List[VendorRiskEntry]:
        return [e for e in self.entries if e.risk_level in ("HIGH", "CRITICAL")]

    def to_dataframe(self) -> pd.DataFrame:
        return pd.DataFrame([
            {
                "Vendor": e.vendor_name,
                "Category": e.category,
                "SOC2 Status": e.soc2_status,
                "ISO 27001": "Yes" if e.iso27001 else "No",
                "Trust Center": e.trust_center_url,
                "Risk Level": e.risk_level,
                "Notes": e.notes,
            }
            for e in self.entries
        ])

    def summary(self) -> str:
        df = self.to_dataframe()
        lines = [
            f"Vendor Risk Matrix — {len(self.entries)} vendors assessed",
            f"High/Critical Risk: {len(self.high_risk_vendors)}",
            "=" * 60,
            df.to_string(index=False),
        ]
        return "\n".join(lines)


class VendorRiskModule:
    """
    Assesses third-party vendor risk using Tavily OSINT.

    In demo mode (no Tavily key), returns a pre-built realistic matrix.

    Usage (real):
        module = VendorRiskModule()
        matrix = module.assess_from_csv("vendors.csv")

    Usage (demo):
        module = VendorRiskModule()
        matrix = module.demo_matrix()
    """

    def __init__(self):
        self._api_key = settings.TAVILY_API_KEY

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def assess_from_csv(self, csv_path: str) -> VendorRiskMatrix:
        """
        Load a vendor list CSV (must have a 'vendor' column, optionally 'category')
        and perform OSINT on each.
        """
        df = pd.read_csv(csv_path)
        if "vendor" not in df.columns:
            raise ValueError(
                f"Vendor CSV must have a 'vendor' column. Found: {list(df.columns)}"
            )

        vendors = df["vendor"].dropna().str.strip().tolist()
        categories = (
            df["category"].tolist()
            if "category" in df.columns
            else ["Unknown"] * len(vendors)
        )

        matrix = VendorRiskMatrix()
        for vendor, category in zip(vendors, categories):
            entry = self._assess_vendor(vendor, str(category))
            matrix.entries.append(entry)

        return matrix

    def demo_matrix(self) -> VendorRiskMatrix:
        """Returns a pre-built vendor risk matrix for demo/offline use."""
        demo_entries = [
            VendorRiskEntry(
                vendor_name="AWS",
                category="Cloud Infrastructure",
                soc2_status="Confirmed",
                iso27001=True,
                trust_center_url="https://aws.amazon.com/compliance/",
                risk_level="LOW",
                notes="Industry-leading compliance posture. SOC2 Type II annually audited.",
                osint_snippet="AWS maintains SOC2 Type I and Type II reports...",
            ),
            VendorRiskEntry(
                vendor_name="GitHub",
                category="Source Control / DevOps",
                soc2_status="Confirmed",
                iso27001=True,
                trust_center_url="https://githubstatus.com",
                risk_level="LOW",
                notes="GitHub (Microsoft) holds SOC2 Type II and ISO 27001 certifications.",
                osint_snippet="GitHub offers SOC2 Type 2 and ISO 27001 compliance reports...",
            ),
            VendorRiskEntry(
                vendor_name="Slack",
                category="Communication",
                soc2_status="Confirmed",
                iso27001=True,
                trust_center_url="https://slack.com/trust/compliance",
                risk_level="LOW",
                notes="SOC2 Type II + ISO 27001 certified. Regular penetration tests.",
                osint_snippet="Slack maintains SOC2 Type 2 compliance reports available via NDA...",
            ),
            VendorRiskEntry(
                vendor_name="Notion",
                category="Knowledge Management",
                soc2_status="Confirmed",
                iso27001=False,
                trust_center_url="https://www.notion.so/notion/Notion-s-Security-Practices-09e6cf170c424e6a8e47ca31d0a6b96f",
                risk_level="MEDIUM",
                notes="SOC2 Type II confirmed; no ISO 27001. Review data retention policies.",
                osint_snippet="Notion achieved SOC 2 Type II compliance in 2022...",
            ),
            VendorRiskEntry(
                vendor_name="Airtable",
                category="Database / Spreadsheet SaaS",
                soc2_status="Confirmed",
                iso27001=False,
                trust_center_url="https://airtable.com/security",
                risk_level="MEDIUM",
                notes="SOC2 Type II confirmed. Evaluate data classification before storing sensitive data.",
                osint_snippet="Airtable has achieved SOC 2 Type II compliance...",
            ),
            VendorRiskEntry(
                vendor_name="TinyMCE",
                category="UI Component / OSS",
                soc2_status="Unconfirmed",
                iso27001=False,
                trust_center_url="",
                risk_level="HIGH",
                notes="No SOC2 evidence found. OSS component — assess supply chain risk. Conduct vendor questionnaire.",
                osint_snippet="No public compliance documentation found for TinyMCE...",
            ),
            VendorRiskEntry(
                vendor_name="Zapier",
                category="Automation / iPaaS",
                soc2_status="Confirmed",
                iso27001=False,
                trust_center_url="https://zapier.com/security",
                risk_level="MEDIUM",
                notes="SOC2 Type II confirmed. High data-flow risk if used to transmit PII.",
                osint_snippet="Zapier is SOC 2 Type II certified. Data processed through workflows...",
            ),
        ]
        return VendorRiskMatrix(entries=demo_entries)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _assess_vendor(self, vendor: str, category: str) -> VendorRiskEntry:
        """Assess a single vendor via Tavily OSINT."""
        if not self._api_key:
            logger.warning(
                "No TAVILY_API_KEY configured. Using placeholder for vendor: %s", vendor
            )
            return VendorRiskEntry(
                vendor_name=vendor,
                category=category,
                soc2_status="Unknown",
                risk_level="MEDIUM",
                notes="Tavily API key not configured. Manual review required.",
            )

        try:
            from tavily import TavilyClient
            client = TavilyClient(api_key=self._api_key)

            query = f"{vendor} SOC2 Type 2 compliance status security trust center"
            result = client.search(query=query, search_depth="basic", max_results=3)

            snippet = ""
            soc2_confirmed = False
            iso_confirmed = False
            trust_url = ""

            for r in result.get("results", []):
                content = r.get("content", "").lower()
                snippet += r.get("content", "")[:300] + " "
                if "soc 2" in content or "soc2" in content:
                    soc2_confirmed = True
                if "iso 27001" in content:
                    iso_confirmed = True
                if not trust_url and ("trust" in r.get("url", "") or "security" in r.get("url", "") or "compliance" in r.get("url", "")):
                    trust_url = r.get("url", "")

            risk = "LOW" if (soc2_confirmed and iso_confirmed) else "MEDIUM" if soc2_confirmed else "HIGH"

            return VendorRiskEntry(
                vendor_name=vendor,
                category=category,
                soc2_status="Confirmed" if soc2_confirmed else "Unconfirmed",
                iso27001=iso_confirmed,
                trust_center_url=trust_url,
                risk_level=risk,
                notes=f"OSINT-based assessment via Tavily. {'SOC2 evidence found.' if soc2_confirmed else 'No SOC2 evidence found — manual questionnaire required.'}",
                osint_snippet=snippet[:500],
            )

        except Exception as e:
            logger.error("Tavily OSINT failed for vendor '%s': %s", vendor, e)
            return VendorRiskEntry(
                vendor_name=vendor,
                category=category,
                soc2_status="Unknown",
                risk_level="HIGH",
                notes=f"OSINT lookup failed: {e}. Manual review required.",
            )
