# Cognitive GRC: Automated SOC2 and ISO Compliance Engine

Cognitive GRC is an automated compliance mapping and drift detection engine designed to streamline the evidence-gathering process for SOC2 Type II and ISO 27001 audits. By integrating directly with live infrastructure, source control systems, identity providers, and internal policy documents, Cognitive GRC programmatically identifies compliance violations and generates actionable remediation steps.

---

## Core Capabilities

Cognitive GRC orchestrates parallel audits across multiple layers of your technology stack, surfacing results through a unified assessment dashboard:

1. **Cloud Infrastructure Evaluation (AWS):** Validates configurations against security best practices, including S3 object versioning (Business Continuity & Disaster Recovery), IAM MFA enforcement, CloudTrail audit logging, and RDS snapshot retention policies.
2. **Source Control & CI/CD Auditing (GitHub):** Analyzes repository configurations to ensure the strict enforcement of branch protection rules, required pull request reviews, and change management lifecycle controls.
3. **Identity & Access Reconciliation (IAM vs. HRIS):** Performs automated comparative analysis between active AWS IAM users and human resources employee rosters. This process highlights ghost accounts, incomplete offboarding sequences, and anomalous access permissions.
4. **Third-Party Vendor Risk Assessment (OSINT):** Utilizes Open-Source Intelligence to query the compliance posture (SOC2/ISO certifiable status) of listed software supply chain vendors.

The platform's analytical core, the **Compliance Brain**, leverages a Retrieval-Augmented Generation (RAG) architecture. It cross-references the live audit data against ingested corporate policy documents, utilizing a Large Language Model (LLM) to detect compliance drift, determine risk severity, and auto-generate precise Infrastructure-as-Code (IaC) block remediations.

---

## System Architecture

The project employs a modular, agent-based architecture designed for extensibility, allowing for seamless integration of additional data sources and audit protocols.

```mermaid
graph TD
    UI[Web Application Dashboard] --> API[FastAPI Orchestration Layer]
    API --> DB[Cognitive Compliance Engine]
    
    %% Audit Modules
    A1[AWS Security Agent] --> API
    A2[GitHub Configuration Auditor] --> API
    A3[Access & Identity Reconciler] --> API
    VEN[Vendor Risk OSINT Module] --> API
    
    %% RAG Pipeline
    RAG[Document Retrieval Pipeline] <--> VDB[(ChromaDB Vector Store)]
    RAG --> DB
    
    %% AI Evaluation
    DB <--> LLM[Google Gemini 2.5 API]
    
    %% Outputs
    DB --> REP[PDF Report Generator]
    DB --> SLK[Slack Alerting Webhook]
```

---

## Technology Stack

The application is built upon a modern, performance-oriented technology stack:

*   **Backend & Orchestration:** Python 3.10+, FastAPI, Asyncio
*   **Frontend Interface:** Vanilla JavaScript, HTML5, CSS3
*   **Artificial Intelligence & RAG:** LangChain, Google Gemini GenAI API, ChromaDB
*   **Infrastructure Interaction:** Boto3, Moto (Mocking framework), PyGithub
*   **External Intelligence:** Tavily Search API
*   **Documentation & Reporting:** ReportLab

---

## Deployment & Setup Instructions

The application can be executed entirely in a localized environment. The default configuration operates in a safe demonstration mode, utilizing `.csv` data mockups, `moto`-based AWS API simulations, and placeholder GitHub repositories.

### 1. Repository Initialization
Clone the source code and establish the Python virtual environment:

```bash
git clone https://github.com/your-organization/cognitive-grc.git
cd cognitive-grc
python -m venv .venv
source .venv/bin/activate  # Windows environments: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Environment Configuration
Duplicate the provided environment template and supply the requisite API credentials. At a minimum, a Google Gemini API key is required to initialize the Compliance Brain engine.

```bash
cp .env.example .env
```
*Note: The AWS credential variables (`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`) can comfortably remain as `"testing"` during local execution of the `moto` virtualization environment.*

### 3. Application Execution
Start the FastAPI server:

```bash
python main.py
# Alternatively, using the ASGI server directly: uvicorn main:app --reload
```

Navigate to `http://localhost:8000` in your web browser to access the dashboard. To test the RAG pipeline capabilities, deposit relevant corporate policy documents (.pdf, .txt) into the `data/policies` directory before executing an audit.
