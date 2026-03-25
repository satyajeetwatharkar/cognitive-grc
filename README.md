# Cognitive GRC: The Autopilot for SOC2 & ISO Compliance

Hey there! 👋 Welcome to **Cognitive GRC**. 

I built this project because I was tired of the manual, soul-crushing spreadsheet work involved in gathering evidence for SOC2 Type II and ISO 27001 audits. I wanted an engine that could look at my live infrastructure, look at my company's written policies, and automatically tell me where we drifted from compliance—without me having to take a hundred screenshots.

So, I built Cognitive GRC. It's a localized, AI-driven compliance brain that orchestrates various specialized audit agents to map your real-world environment against your documented security policies.

---

## 🚀 What it Does

Cognitive GRC acts as your automated compliance analyst. With a single click on the dashboard, it fires off parallel security audits across different layers of your tech stack:

1. **Cloud Infrastructure (AWS):** Checks for S3 versioning (BCDR), IAM MFA enforcement, CloudTrail logging, and RDS backup retention.
2. **Code & CI/CD (GitHub):** Analyzes your repositories to ensure branch protection, required PR reviews, and change management controls are strictly enforced.
3. **Identity & Access Management:** Reconciles active AWS IAM accounts against your HR employee roster (CSV) to catch ghost accounts or incomplete offboarding.
4. **Vendor Risk (OSINT):** Takes your third-party vendor list and uses OSINT searching to automatically assess if your vendors are SOC2 or ISO 27001 certified.

Once the data is gathered, the **Compliance Brain** comes in. It uses a Retrieval-Augmented Generation (RAG) pipeline to search through your actual policy PDFs/documents. It cross-references the live audit findings with your policies using an LLM, detects "Compliance Drifts", and even auto-generates Terraform snippets to fix the issues.

---

## 🏗️ Architecture

I designed the system to be modular so that you can easily plug in new data sources (like GCP, Azure, or Okta) later. 

```mermaid
graph TD
    UI[🖥️ HTML/JS Dashboard] --> API[⚡ FastAPI Backend]
    API --> DB[🧠 Cognitive Compliance Brain]
    
    %% Audit Modules
    A1[☁️ AWS Agent] --> API
    A2[🐙 GitHub Auditor] --> API
    A3[👤 Access Reconciler] --> API
    VEN[🏢 Vendor OSINT Assessor] --> API
    
    %% RAG Pipeline
    RAG[📚 RAG Pipeline] <--> VDB[(ChromaDB)]
    RAG --> DB
    
    %% AI Evaluation
    DB <--> LLM[🤖 Google Gemini 2.5]
    
    %% Outputs
    DB --> REP[📄 PDF Report Engine]
    DB --> SLK[💬 Slack Alerter]
```

---

## 🛠️ Technologies Used

I wanted to keep the stack modern, fast, and local where possible.

*   **Backend:** Python 3, FastAPI, asyncio (for parallel agent execution)
*   **Frontend:** Vanilla JS, HTML, CSS (clean, Apple-inspired aesthetic)
*   **AI & RAG:** LangChain, Google Gemini API, ChromaDB (local vector store)
*   **Cloud Interaction:** Boto3 (AWS), PyGithub
*   **OSINT Search:** Tavily API
*   **Reporting:** ReportLab (for throwing everything into auditor-ready PDFs)

---

## 💻 Getting Started

You can run the entire platform locally. Out of the box, it's configured to run in "Demo Mode" (using `.csv` data, mock AWS responses via `moto`, and placeholder GitHub constraints) so you can test the AI evaluation without needing production credentials!

### 1. Clone & Setup
```bash
git clone https://github.com/yourusername/cognitive-grc.git
cd cognitive-grc
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Environment Variables
Copy the `.env.example` file to `.env` and fill in your keys. At a minimum, you'll need a Google Gemini API key for the brain.
```bash
cp .env.example .env
```
_Note: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` can be left as `"testing"` if you just want to run the mock environment._

### 3. Run the App!
```bash
python main.py
# Or using uvicorn: uvicorn main:app --reload
```
Then navigate to `http://localhost:8000` in your browser. Throw some policy PDFs into the `data/policies` folder to see the RAG pipeline in action!

---

Enjoy automating your audits! Feel free to open PRs or issues if you want to add new audit agents or integrations.
