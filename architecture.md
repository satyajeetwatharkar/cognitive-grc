# Cognitive GRC - Architecture & Data Flow

## 1. Project Overview
Cognitive GRC: The Autopilot for SOC2 and ISO Compliance is a compliance mapping and drift detection engine designed to simplify SOC2 Type II and ISO 27001 auditing. It systematically evaluates an organization's cloud infrastructure, source control processes, employee access, and third-party vendor risks. 

It uses a Retrieval-Augmented Generation (RAG) pipeline to cross-check findings against internal policy documents and leverages the Google Gemini Large Language Model (LLM) to determine compliance verdicts, detect drifts, autogenerate IaC (Infrastructure as Code) remediation snippets, and draft missing policies.

## 2. High-Level Architecture
The system follows a modular, agent-based architecture coordinated by a central "Compliance Brain" and surfaced via a custom web dashboard.

```mermaid
graph TD
    UI[🖥️ HTML/JS Frontend] --> DB[🧠 Compliance Brain]
    
    %% Audit Modules (Data Sources)
    A1[☁️ AWS Audit Agent] --> UI
    A2[🐙 GitHub Auditor] --> UI
    A3[👤 Access Reconciler] --> UI
    
    %% RAG Pipeline
    RAG[📚 RAG Pipeline] <--> VDB[(ChromaDB)]
    RAG --> DB
    
    %% Output
    DB --> REP[📄 Report Engine]
    DB --> SLK[💬 Slack Alerts]
    
    %% Vendors
    VEN[🏢 Vendor Risk Module] --> UI
    VEN --> REP
```

## 3. Core Modules Explained

### 3.1. 🖥️ User Interface ([main.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/main.py))
- **Role:** The main orchestrator and entry point for the user. Built with Vanilla JS, HTML, and FastAPI.
- **Functionality:** Collects user configurations (API keys, toggles for which audits to run), accepts custom CSV/PDF uploads for dynamic data ingestion, triggers the underlying agents, and displays interactive tabs containing the audit results, drift alerts, and KPI metrics.

### 3.2. 📚 RAG Pipeline ([rag_pipeline.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/rag_pipeline.py))
- **Role:** Contextual knowledge base.
- **Functionality:** Ingests internal compliance frameworks and organizational policies (PDF, TXT, MD), chunks them, and embeds them into a local `ChromaDB` vector store using `GoogleGenerativeAIEmbeddings`. This allows the Compliance Brain to retrieve the exact internal policy context relevant to a specific audit finding.

### 3.3. ☁️ AWS Audit Agent ([aws_audit_agent.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/aws_audit_agent.py))
- **Role:** Cloud environment security scanner.
- **Functionality:** Simulates (via `moto`) or queries real AWS infrastructure using [boto3](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/aws_audit_agent.py#353-359). 
- **Checks Performed:** 
  - IAM user MFA enforcement (SOC2 CC6.1).
  - S3 object versioning for BCDR (Business Continuity & Disaster Recovery).
  - AWS Backup vault existence.
  - RDS automated snapshot retention.
  - CloudTrail audit logging status (SOC2 CC7.2).

### 3.4. 🐙 GitHub Auditor ([github_auditor.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/github_auditor.py))
- **Role:** Source control and change management inspector.
- **Functionality:** Uses `PyGithub` to verify repository configurations (SOC2 CC8.1).
- **Checks Performed:** 
  - Validates branch protection rules (e.g., `main`, `production`).
  - Ensures required PR reviews and status checks (CI pipelines) are enforced.
  - Verifies that administrators cannot override these protections.

### 3.5. 👤 Access Reconciler ([access_reconciler.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/access_reconciler.py))
- **Role:** Identity and access management auditor.
- **Functionality:** Reconciles active AWS IAM users against an HR employee roster (CSV). Flags any active IAM accounts that do not correspond to an active employee (ghost accounts or incomplete offboarding scenarios) as high-risk access violations (SOC2 CC6.2).

### 3.6. 🏢 Vendor Risk Assessor ([vendor_risk.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/vendor_risk.py))
- **Role:** Third-party supply chain risk evaluator.
- **Functionality:** Uses the `Tavily` OSINT search API to query the security posture (SOC2/ISO 27001 status) of software vendors provided in a CSV format. Evaluates trust centers and categorizes vendors into Low, Medium, or High-risk tiers.

### 3.7. 🧠 Compliance Brain ([compliance_brain.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/compliance_brain.py))
- **Role:** The analytical core / Drift Detection Engine.
- **Functionality:** 
  - Accepts raw audit findings from AWS, GitHub, and Access agents.
  - For each finding, queries the RAG pipeline to pull the organization's stated policy.
  - Passes the finding + internal policy context into the **Gemini 2.5 LLM**.
  - **Output:** Outputs a structured JSON verdict determining if there is a "Compliance Drift" (i.e., reality doesn't match policy), assigns a severity, cites the framework, and dynamically generates exact Terraform/AWS CLI remediation code or drafts a missing policy.

### 3.8. 📄 Report Engine ([report_engine.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/report_engine.py)) & 💬 Slack Alerts ([slack_alerts.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/slack_alerts.py))
- **Report Engine:** Uses `ReportLab` to produce formatted, styled, multi-page PDF executive reports containing KPIs, compliance summary tables, and detailed IAaC remediation snippets.
- **Slack Alerts:** Uses standard Slack webhooks to push critical compliance drift alerts directly to engineering/security channels in real-time.

---

## 4. Execution & Data Flow

1. **Initialization:** The user launches the FastAPI app. ChromaDB is initialized through [rag_pipeline.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/rag_pipeline.py). Internal policies are embedded.
2. **Data Collection:**
   - The user clicks **"Run Full Audit"**.
   - [aws_audit_agent.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/aws_audit_agent.py) fetches the cloud state -> returns lists of [AuditFinding](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/aws_audit_agent.py#25-33)s.
   - [github_auditor.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/github_auditor.py) fetches repo configurations -> returns [GithubFinding](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/github_auditor.py#20-27)s.
   - [access_reconciler.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/access_reconciler.py) cross-checks IAM vs. HR CSV -> returns a [ReconciliationResult](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/access_reconciler.py#22-48).
   - [vendor_risk.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/vendor_risk.py) scans vendors -> returns a [VendorRiskMatrix](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/vendor_risk.py#33-65).
3. **Analysis via LLM & RAG (The "Brain"):**
   - The collected findings are passed to [compliance_brain.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/compliance_brain.py).
   - For every finding, the brain asks ChromaDB: *"What does our policy say about this?"*
   - The LLM receives the prompt: `[Finding Status] + [RAG Policy Context]`. 
   - The LLM returns a structured [ComplianceVerdict](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/compliance_brain.py#42-54) determining drift severity and generating fixes.
4. **Presentation & Action:**
   - The web UI dynamically updates to display visually styled metrics and cards for all findings.
   - [slack_alerts.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/slack_alerts.py) fires off webhook messages to a Slack channel for any findings deemed severe.
   - The user can click "Generate PDF Report", which invokes [report_engine.py](file:///c:/Users/Satyajeet/.gemini/antigravity/scratch/grc-tool/report_engine.py) to bundle everything into an auditor-ready file.
