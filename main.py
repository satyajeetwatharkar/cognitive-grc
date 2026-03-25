"""
main.py - FastAPI orchestration backend for Cognitive GRC.
"""

import asyncio
import logging
import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, Form, UploadFile, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from config import settings
from aws_audit_agent import AwsAuditAgent
from github_auditor import GitHubAuditor
from access_reconciler import AccessReconciler
from vendor_risk import VendorRiskModule
from compliance_brain import ComplianceBrain
from rag_pipeline import RagPipeline
from report_engine import ReportEngine
from slack_alerts import SlackAlerter

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Cognitive GRC API")

# Allow CORS for local dev testing
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Ensure data directories exist
Path("./data/uploads").mkdir(parents=True, exist_ok=True)


def run_aws_sync():
    logger.info("Starting AWS audit...")
    agent = AwsAuditAgent(use_mock=True)
    agent.setup_mock_environment()
    report = agent.run_full_audit()
    agent.stop_mock()
    return report

def run_github_sync():
    logger.info("Starting GitHub audit...")
    gh = GitHubAuditor()
    return gh.demo_audit()

def run_access_sync(hr_path: str):
    logger.info("Starting Access Reconciliation...")
    access_reconciler = AccessReconciler(use_mock=True)
    access_reconciler.setup_mock_iam()
    result = access_reconciler.reconcile(hr_path)
    access_reconciler.stop_mock()
    return result

def run_vendors_sync(vendor_path: str):
    logger.info("Starting Vendor Risk Assessment...")
    vendor_mod = VendorRiskModule()
    if vendor_path:
        return vendor_mod.assess_from_csv(vendor_path)
    else:
        return vendor_mod.demo_matrix()


# API Endpoint
@app.post("/api/run_audit")
async def run_audit(
    run_aws: bool = Form(True),
    run_github: bool = Form(True),
    run_access_reconciliation: bool = Form(True),
    run_vendors: bool = Form(True),
    hr_file: UploadFile = File(None),
    vendor_file: UploadFile = File(None),
    policy_file: UploadFile = File(None),
):
    try:
        # 1. Initialize RAG & Caching Mechanism
        logger.info("Initializing RAG pipeline (ChromaDB)...")
        rag = RagPipeline()
        rag.initialize()

        # RAG Optimization: Only ingest static policies if ChromaDB is empty
        chunk_count = rag.collection_count()
        if chunk_count == 0:
            logger.info("Vector DB is empty. Ingesting static policies...")
            policies_dir = Path("./data/policies")
            if policies_dir.exists():
                rag.ingest_directory(str(policies_dir))
        else:
            logger.info(f"Vector DB cached. Skipping static ingestion. {chunk_count} chunks present.")

        # Ingest custom proxy policy if provided (we always ingest user uploads dynamically)
        if policy_file and policy_file.filename:
            logger.info(f"Ingesting newly uploaded user document: {policy_file.filename}")
            suffix = Path(policy_file.filename).suffix
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                content = await policy_file.read()
                tmp.write(content)
                tmp_path = tmp.name
            rag.ingest_directory(os.path.dirname(tmp_path), glob=f"**/*{suffix}")

        # 2. Setup paths for concurrent executions
        hr_path = "./data/mock_hr_roster.csv"
        if hr_file and hr_file.filename:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".csv", mode="wb") as tmp:
                content = await hr_file.read()
                tmp.write(content)
                hr_path = tmp.name

        v_path = None
        if vendor_file and vendor_file.filename:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".csv", mode="wb") as tmp:
                content = await vendor_file.read()
                tmp.write(content)
                v_path = tmp.name

        # 3. Concurrent Audit Executions
        aws_task, github_task, access_task, vendor_task = None, None, None, None
        
        async with asyncio.TaskGroup() as tg:
            if run_aws:
                aws_task = tg.create_task(asyncio.to_thread(run_aws_sync))
            if run_github:
                github_task = tg.create_task(asyncio.to_thread(run_github_sync))
            if run_access_reconciliation:
                access_task = tg.create_task(asyncio.to_thread(run_access_sync, hr_path))
            if run_vendors:
                vendor_task = tg.create_task(asyncio.to_thread(run_vendors_sync, v_path))

        aws_report = aws_task.result() if aws_task else None
        github_report = github_task.result() if github_task else None
        access_result = access_task.result() if access_task else None
        vendor_matrix = vendor_task.result() if vendor_task else None

        # 4. Concurrent Brain Evaluation
        logger.info("Evaluating Compliance Brain concurrently...")
        brain = ComplianceBrain(rag)
        brain_report = await brain.evaluate(
            aws_report=aws_report,
            github_report=github_report,
            access_result=access_result,
        )

        # 5. Slack Alert & PDF (Synchronous, could be background tasks, but keep fast)
        if settings.SLACK_WEBHOOK_URL:
            logger.info("Posting Slack alert...")
            alerter = SlackAlerter()
            alerter.post_audit_summary(brain_report)

        logger.info("Generating PDF report...")
        engine = ReportEngine()
        pdf_path = engine.generate(
            brain_report=brain_report,
            vendor_matrix=vendor_matrix,
        )

        # Build response JSON
        import dataclasses
        def safe_dump(model):
            if hasattr(model, 'model_dump'):
                return model.model_dump()
            if dataclasses.is_dataclass(model):
                return dataclasses.asdict(model)
            return dict(model)
            
        response_data = {
            "status": "success",
            "pdf_report": pdf_path,
            "drift_alerts": [safe_dump(v) for v in brain_report.drift_alerts],
            "verdicts": [safe_dump(v) for v in brain_report.verdicts],
            "executive_summary": brain_report.executive_summary,
            "aws_report": safe_dump(aws_report) if aws_report else None,
            "github_report": safe_dump(github_report) if github_report else None,
            "access_result": {
                "total_iam_users": access_result.total_iam_users,
                "total_hr_users": access_result.total_hr_users,
                "violation_users": access_result.violation_users,
                "offboarded_users": access_result.offboarded_users,
            } if access_result else None,
            "vendor_matrix": [safe_dump(e) for e in vendor_matrix.entries] if vendor_matrix else None,
        }
        return JSONResponse(content=response_data)

    except Exception as e:
        logger.exception("Error during audit process")
        return JSONResponse(status_code=500, content={"status": "error", "message": str(e)})


# Mount the frontend directory at the root
frontend_path = Path("frontend")
frontend_path.mkdir(exist_ok=True)

@app.get("/")
def read_root():
    index_file = frontend_path / "index.html"
    if index_file.exists():
        return HTMLResponse(content=index_file.read_text(encoding="utf-8"), status_code=200)
    return HTMLResponse(content="<h1>Cognitive GRC API Running. Frontend directory is empty.</h1>")

app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
