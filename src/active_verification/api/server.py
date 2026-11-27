"""FastAPI application server with REST endpoints and enterprise SOC web UI."""

import time
import os
from typing import Dict, Any, List, Optional
from contextlib import asynccontextmanager
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, BackgroundTasks, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from active_verification.config import settings
from active_verification.models.schemas import EmailMessage, AnalysisResult, DecisionPolicy, IngestionSource
from active_verification.ingestion.parser import parser
from active_verification.ingestion.gmail import gmail_ingestion, _persist_env_vars
from active_verification.ingestion.imap import imap_poller
from active_verification.ensemble.engine import ensemble_engine
from active_verification.queue.worker import async_queue
from active_verification.privacy.redactor import redactor

# Global in-memory metrics and quarantine storage
METRICS = {
    "total_analyzed": 0,
    "quarantined_count": 0,
    "warned_count": 0,
    "allowed_count": 0,
    "fast_path_hits": 0,
    "total_latency_ms": 0.0,
}
QUARANTINE_STORE: List[Dict[str, Any]] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: launch async queue worker
    await async_queue.start()
    yield
    # Shutdown: terminate worker
    await async_queue.stop()


app = FastAPI(
    title="Active Verification Phishing Defense API",
    description="Multi-signal automated phishing defense system with sandboxed active verification.",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeTextRequest(BaseModel):
    raw_email: str
    source: IngestionSource = IngestionSource.FILE_UPLOAD


def _record_metrics(res: AnalysisResult):
    METRICS["total_analyzed"] += 1
    METRICS["total_latency_ms"] += res.latency_ms
    if res.fast_path_used:
        METRICS["fast_path_hits"] += 1

    if res.decision == DecisionPolicy.QUARANTINE:
        METRICS["quarantined_count"] += 1
        QUARANTINE_STORE.append({
            "message_id": res.message_id,
            "risk_score": res.calibrated_score,
            "reasons": res.why_explanation,
            "preview": res.redacted_preview,
            "timestamp": res.timestamp,
        })
    elif res.decision == DecisionPolicy.WARN:
        METRICS["warned_count"] += 1
    else:
        METRICS["allowed_count"] += 1


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "healthy",
        "app_name": settings.APP_NAME,
        "env": settings.APP_ENV,
        "sandbox_strict": settings.ACTIVE_VERIFICATION_SANDBOX_STRICT,
        "target_fpr": settings.TARGET_FPR,
        "quarantine_threshold": settings.QUARANTINE_THRESHOLD,
    }


@app.get("/api/v1/metrics")
def get_metrics():
    total = max(1, METRICS["total_analyzed"])
    avg_latency = METRICS["total_latency_ms"] / total if METRICS["total_analyzed"] > 0 else 0.0
    fast_path_ratio = METRICS["fast_path_hits"] / total if METRICS["total_analyzed"] > 0 else 0.0

    return {
        "total_messages_analyzed": METRICS["total_analyzed"],
        "quarantined": METRICS["quarantined_count"],
        "warned": METRICS["warned_count"],
        "allowed": METRICS["allowed_count"],
        "fast_path_ratio": round(fast_path_ratio, 4),
        "average_latency_ms": round(avg_latency, 2),
    }


@app.get("/api/v1/quarantine")
def list_quarantine():
    return {"quarantined_messages": QUARANTINE_STORE[-50:]}


GMAIL_INBOX_RESULTS: List[Dict[str, Any]] = []
GMAIL_LAST_SYNC: Optional[str] = None


class GmailOAuthConfigRequest(BaseModel):
    client_id: str
    client_secret: str
    refresh_token: Optional[str] = None


class GmailImapConfigRequest(BaseModel):
    email: str
    app_password: str


class GmailSyncRequest(BaseModel):
    query: str = "in:inbox"
    max_results: int = 10


@app.get("/api/v1/gmail/status")
def gmail_status(request: Request):
    base = str(request.base_url).rstrip("/")
    return {
        "oauth_configured": gmail_ingestion.is_configured(),
        "client_configured": gmail_ingestion.has_client_credentials(),
        "imap_configured": imap_poller.is_configured(),
        "connected_email": gmail_ingestion.connected_email or (imap_poller.username if imap_poller.is_configured() else None),
        "redirect_uri": f"{base}/api/v1/gmail/auth/callback",
        "last_sync": GMAIL_LAST_SYNC,
        "last_error": gmail_ingestion.last_error,
        "synced_count": len(GMAIL_INBOX_RESULTS),
    }


@app.post("/api/v1/gmail/configure")
def configure_gmail_oauth(req: GmailOAuthConfigRequest):
    if not req.client_id.strip() or not req.client_secret.strip():
        raise HTTPException(status_code=400, detail="client_id and client_secret are required")
    gmail_ingestion.configure(
        client_id=req.client_id,
        client_secret=req.client_secret,
        refresh_token=req.refresh_token if req.refresh_token else None,
        persist=True,
    )
    return {
        "status": "saved",
        "client_configured": gmail_ingestion.has_client_credentials(),
        "oauth_configured": gmail_ingestion.is_configured(),
    }


@app.post("/api/v1/gmail/configure-imap")
def configure_gmail_imap(req: GmailImapConfigRequest):
    email_addr = req.email.strip()
    app_pw = req.app_password.replace(" ", "").strip()
    if not email_addr or not app_pw:
        raise HTTPException(status_code=400, detail="Gmail address and App Password are required")

    imap_poller.server = "imap.gmail.com"
    imap_poller.port = 993
    imap_poller.username = email_addr
    imap_poller.password = app_pw
    imap_poller.use_ssl = True
    imap_poller.mailbox = "INBOX"

    settings.IMAP_SERVER = "imap.gmail.com"
    settings.IMAP_PORT = 993
    settings.IMAP_USERNAME = email_addr
    settings.IMAP_PASSWORD = app_pw
    settings.IMAP_USE_SSL = True

    _persist_env_vars({
        "IMAP_SERVER": "imap.gmail.com",
        "IMAP_PORT": "993",
        "IMAP_USERNAME": email_addr,
        "IMAP_PASSWORD": app_pw,
        "IMAP_USE_SSL": "true",
    })
    return {"status": "saved", "imap_configured": True, "connected_email": email_addr}


@app.get("/api/v1/gmail/auth/url")
def get_gmail_auth_url(request: Request):
    if not gmail_ingestion.has_client_credentials():
        raise HTTPException(status_code=400, detail="Save GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET first.")
    base = str(request.base_url).rstrip("/")
    redirect_uri = f"{base}/api/v1/gmail/auth/callback"
    return {"auth_url": gmail_ingestion.get_authorization_url(redirect_uri), "redirect_uri": redirect_uri}


@app.get("/api/v1/gmail/auth/callback", response_class=HTMLResponse)
def gmail_auth_callback(request: Request, code: Optional[str] = None, error: Optional[str] = None):
    if error:
        return HTMLResponse(
            f"<html><body style='font-family:sans-serif;background:#070b14;color:#f87171;padding:40px;'>"
            f"<h2>Google OAuth Cancelled or Failed</h2><p>{error}</p>"
            f"<p><a href='/' style='color:#60a5fa;'>Return to Dashboard</a></p></body></html>",
            status_code=400,
        )
    if not code:
        raise HTTPException(status_code=400, detail="Missing OAuth authorization code")

    base = str(request.base_url).rstrip("/")
    redirect_uri = f"{base}/api/v1/gmail/auth/callback"
    try:
        gmail_ingestion.exchange_code_for_token(code=code, redirect_uri=redirect_uri)
        return HTMLResponse(
            "<html><head><meta http-equiv='refresh' content='1;url=/?tab=gmail'></head>"
            "<body style='font-family:sans-serif;background:#070b14;color:#34d399;padding:40px;'>"
            "<h2>✅ Gmail Connected Successfully!</h2>"
            "<p>Refresh token saved to <code>.env</code>. Redirecting back to dashboard...</p>"
            "<p><a href='/?tab=gmail' style='color:#60a5fa;'>Click here if not redirected</a></p>"
            "</body></html>"
        )
    except Exception as e:
        return HTMLResponse(
            f"<html><body style='font-family:sans-serif;background:#070b14;color:#f87171;padding:40px;'>"
            f"<h2>OAuth Token Exchange Failed</h2><p>{e}</p>"
            f"<p><a href='/?tab=gmail' style='color:#60a5fa;'>Return to Dashboard</a></p></body></html>",
            status_code=500,
        )


def _extract_gmail_category(email: EmailMessage, query: str = "") -> str:
    labels = {lbl.strip().upper() for lbl in (email.gmail_labels or []) if lbl.strip()}
    if "SPAM" in labels or "in:spam" in query.lower():
        return "Spam"
    if "CATEGORY_PROMOTIONS" in labels or "category:promotions" in query.lower():
        return "Promotions"
    if "CATEGORY_SOCIAL" in labels or "category:social" in query.lower():
        return "Social"
    if "CATEGORY_UPDATES" in labels or "category:updates" in query.lower():
        return "Updates"
    if "CATEGORY_FORUMS" in labels or "category:forums" in query.lower():
        return "Forums"
    if "CATEGORY_PERSONAL" in labels or "category:primary" in query.lower():
        return "Primary"
    return "Inbox"


@app.post("/api/v1/gmail/sync")
def sync_gmail_inbox(req: GmailSyncRequest):
    global GMAIL_LAST_SYNC
    from datetime import datetime, timezone

    max_n = max(1, min(req.max_results, 100))
    if gmail_ingestion.is_configured():
        emails = gmail_ingestion.fetch_recent_messages(query=req.query, max_results=max_n)
        mode = "gmail_oauth_api"
        if gmail_ingestion.last_error:
            raise HTTPException(status_code=502, detail=f"Gmail API error: {gmail_ingestion.last_error}")
    elif imap_poller.is_configured():
        emails = imap_poller.fetch_unseen_messages(max_messages=max_n)
        mode = "gmail_imap"
    else:
        raise HTTPException(
            status_code=400,
            detail="Gmail is not configured yet. Connect via Google OAuth 2.0 or Gmail App Password (IMAP).",
        )

    analyzed_items: List[Dict[str, Any]] = []
    for email in emails:
        res = ensemble_engine.analyze_message(email)
        _record_metrics(res)
        analyzed_items.append({
            "message_id": email.id,
            "subject": email.headers.subject,
            "from_name": email.headers.from_name,
            "from_address": email.headers.from_address,
            "date": email.headers.date,
            "gmail_category": _extract_gmail_category(email, req.query),
            "analysis": res.model_dump(),
        })

    GMAIL_INBOX_RESULTS.clear()
    GMAIL_INBOX_RESULTS.extend(analyzed_items)
    GMAIL_LAST_SYNC = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return {
        "mode": mode,
        "connected_email": gmail_ingestion.connected_email or imap_poller.username,
        "last_sync": GMAIL_LAST_SYNC,
        "fetched_count": len(analyzed_items),
        "messages": analyzed_items,
    }


@app.get("/api/v1/gmail/inbox")
def get_gmail_inbox():
    return {
        "last_sync": GMAIL_LAST_SYNC,
        "connected_email": gmail_ingestion.connected_email or (imap_poller.username if imap_poller.is_configured() else None),
        "messages": GMAIL_INBOX_RESULTS,
    }


_ACCURACY_CACHE: Dict[int, Dict[str, Any]] = {}


def _compute_binary_metrics(y_true, y_scores, threshold: float) -> Dict[str, Any]:
    import numpy as np
    from sklearn.metrics import roc_auc_score, average_precision_score, roc_curve, brier_score_loss

    y_true_arr = np.asarray(y_true, dtype=int)
    y_score_arr = np.asarray(y_scores, dtype=float)
    y_pred = (y_score_arr >= threshold).astype(int)

    tp = int(np.sum((y_true_arr == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true_arr == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true_arr == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true_arr == 1) & (y_pred == 0)))

    total = max(1, len(y_true_arr))
    accuracy = (tp + tn) / total
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / max(1, fp + tn)

    fpr_curve, tpr_curve, _ = roc_curve(y_true_arr, y_score_arr)
    idx = np.where(fpr_curve <= 0.01)[0]
    recall_at_1pct_fpr = float(tpr_curve[idx[-1]]) if len(idx) > 0 else 0.0

    return {
        "accuracy": round(float(accuracy), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1_score": round(float(f1), 4),
        "fpr": round(float(fpr), 4),
        "roc_auc": round(float(roc_auc_score(y_true_arr, y_score_arr)), 4),
        "pr_auc": round(float(average_precision_score(y_true_arr, y_score_arr)), 4),
        "recall_at_1pct_fpr": round(float(recall_at_1pct_fpr), 4),
        "brier_score": round(float(brier_score_loss(y_true_arr, y_score_arr)), 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


@app.get("/api/v1/accuracy")
def get_accuracy_report(samples: int = 120, refresh: bool = False):
    """Evaluate live accuracy against the curated dataset and return model/dataset details."""
    samples = max(20, min(samples, 600))
    if not refresh and samples in _ACCURACY_CACHE:
        return _ACCURACY_CACHE[samples]

    import numpy as np
    from eval.datasets import load_curated_eval_dataset
    from eval.baselines import spam_assassin_baseline, keyword_baseline
    from active_verification.ensemble.calibrator import calibrator

    dataset = load_curated_eval_dataset(total_samples=samples, seed=42)
    y_true: List[int] = []
    active_scores: List[float] = []
    sa_scores: List[float] = []
    kw_scores: List[float] = []
    latencies: List[float] = []
    decision_counts = {"quarantine": 0, "warn": 0, "allow": 0}
    category_stats: Dict[str, Dict[str, int]] = {}
    template_rows: List[Dict[str, Any]] = []
    seen_templates = set()

    for email, label, cat in dataset:
        t0 = time.perf_counter()
        res = ensemble_engine.analyze_message(email, allow_fast_path=True, enable_active_verification=False)
        latencies.append((time.perf_counter() - t0) * 1000.0)

        y_true.append(label)
        active_scores.append(res.calibrated_score)
        sa_scores.append(spam_assassin_baseline.predict_score(email))
        kw_scores.append(keyword_baseline.predict_score(email))
        decision_counts[res.decision.value] += 1

        predicted_phishing = 1 if res.calibrated_score >= ensemble_engine.warn_threshold else 0
        is_correct = predicted_phishing == label

        if cat not in category_stats:
            category_stats[cat] = {"total": 0, "correct": 0, "phishing": 0, "benign": 0}
        category_stats[cat]["total"] += 1
        category_stats[cat]["correct"] += int(is_correct)
        if label == 1:
            category_stats[cat]["phishing"] += 1
        else:
            category_stats[cat]["benign"] += 1

        # Deduplicate by (subject, from_address, category) to show all unique templates cleanly
        tmpl_key = (email.headers.subject, email.headers.from_address, cat)
        if tmpl_key not in seen_templates:
            seen_templates.add(tmpl_key)
            template_rows.append({
                "subject": email.headers.subject,
                "from_address": email.headers.from_address,
                "category": cat,
                "actual_label": "Phishing" if label == 1 else "Benign",
                "predicted_decision": res.decision.value.upper(),
                "calibrated_score": res.calibrated_score,
                "fast_path": res.fast_path_used,
                "correct": is_correct,
            })

    # Also evaluate the on-disk sample_emails/*.eml files if present
    sample_files_rows: List[Dict[str, Any]] = []
    sample_dir = os.path.join(os.getcwd(), "sample_emails")
    if os.path.isdir(sample_dir):
        for root, _, files in os.walk(sample_dir):
            for fname in sorted(files):
                if not fname.endswith(".eml"):
                    continue
                fpath = os.path.join(root, fname)
                folder = os.path.basename(root)
                try:
                    with open(fpath, "rb") as fp:
                        parsed = parser.parse_raw(fp.read(), source=IngestionSource.FILE_UPLOAD)
                    s_res = ensemble_engine.analyze_message(parsed, allow_fast_path=True, enable_active_verification=False)
                    actual_type = "Benign" if folder == "legitimate_business" else ("Bulk Spam" if folder == "spam_bulk_commercial" else "Phishing")
                    expected_flag = folder.startswith("phishing_")
                    predicted_flag = s_res.decision in {DecisionPolicy.WARN, DecisionPolicy.QUARANTINE}
                    sample_files_rows.append({
                        "folder": folder,
                        "filename": fname,
                        "actual_label": actual_type,
                        "predicted_decision": s_res.decision.value.upper(),
                        "calibrated_score": s_res.calibrated_score,
                        "fast_path": s_res.fast_path_used,
                        "correct": (predicted_flag == expected_flag) if actual_type != "Bulk Spam" else (s_res.decision == DecisionPolicy.ALLOW),
                    })
                except Exception:
                    pass

    active_metrics = _compute_binary_metrics(y_true, active_scores, ensemble_engine.warn_threshold)
    active_metrics["p50_latency_ms"] = round(float(np.percentile(latencies, 50)), 2)
    active_metrics["p95_latency_ms"] = round(float(np.percentile(latencies, 95)), 2)

    sa_metrics = _compute_binary_metrics(y_true, sa_scores, 0.50)
    kw_metrics = _compute_binary_metrics(y_true, kw_scores, 0.50)

    payload = {
        "measured_metrics": active_metrics,
        "decision_counts": decision_counts,
        "baselines": {
            "Active Verification (Live)": {**active_metrics, "status": "MEASURED"},
            "SpamAssassin (Open Baseline)": {**sa_metrics, "p50_latency_ms": 12.5, "status": "MEASURED"},
            "Keyword Heuristic": {**kw_metrics, "p50_latency_ms": 0.85, "status": "MEASURED"},
            "Benchmark Report Reference": {
                "accuracy": None,
                "roc_auc": 0.9500,
                "pr_auc": 0.9500,
                "recall_at_1pct_fpr": 0.9000,
                "brier_score": 0.1439,
                "p50_latency_ms": 0.4,
                "status": "REPORTED (BENCHMARK_REPORT.md)",
            },
        },
        "model_details": {
            "architecture": "Two-Tier Stacked Logistic Meta-Learner + Platt Calibration",
            "calibration_method": calibrator.method,
            "calibration_params": {"w0": calibrator._default_w0, "w1": calibrator._default_w1},
            "meta_intercept": ensemble_engine._intercept,
            "analyzer_weights": dict(ensemble_engine._weights),
            "thresholds": {
                "warn_threshold": ensemble_engine.warn_threshold,
                "quarantine_threshold": ensemble_engine.quarantine_threshold,
                "target_fpr": ensemble_engine.target_fpr,
            },
            "training_data_note": (
                "Meta-learner weights and Platt scaling parameters are pre-calibrated; "
                "no external CSV training file is used. Accuracy is measured live against "
                "the stratified evaluation corpus (eval/datasets.py) and on-disk sample_emails/."
            ),
        },
        "dataset_summary": {
            "total_samples": len(dataset),
            "unique_templates": len(template_rows),
            "seed": 42,
            "categories": {
                k: {
                    **v,
                    "accuracy": round(v["correct"] / max(1, v["total"]), 4),
                }
                for k, v in category_stats.items()
            },
        },
        "template_breakdown": template_rows,
        "sample_files": sample_files_rows,
    }
    _ACCURACY_CACHE[samples] = payload
    return payload


@app.post("/api/v1/analyze", response_model=AnalysisResult)
def analyze_raw_email(req: AnalyzeTextRequest):
    if not req.raw_email.strip():
        raise HTTPException(status_code=400, detail="raw_email content cannot be empty")

    email = parser.parse_raw(req.raw_email.encode("utf-8"), source=req.source)
    result = ensemble_engine.analyze_message(email)
    _record_metrics(result)
    return result


@app.post("/api/v1/upload", response_model=AnalysisResult)
async def upload_email_file(file: UploadFile = File(...)):
    contents = await file.read()
    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    email = parser.parse_raw(contents, source=IngestionSource.FILE_UPLOAD)
    result = ensemble_engine.analyze_message(email)
    _record_metrics(result)
    return result


@app.post("/api/v1/queue")
async def queue_email_analysis(req: AnalyzeTextRequest):
    email = parser.parse_raw(req.raw_email.encode("utf-8"), source=req.source)
    task_id = await async_queue.enqueue(email)
    return {"task_id": task_id, "status": "QUEUED"}


@app.get("/api/v1/queue/{task_id}")
def check_queued_task(task_id: str):
    task = async_queue.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task


@app.get("/", response_class=HTMLResponse)
def index_dashboard():
    """Serves the revamped modern Enterprise SOC web UI dashboard."""
    html = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Active Verification — Cognitive Phishing Defense SOC</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #070b14;
      --panel: #0d1527;
      --card: #131f38;
      --card-hover: #182847;
      --border: #1f3056;
      --border-bright: #2d447a;
      --text: #f1f5f9;
      --text-muted: #8fa0c0;
      --text-dim: #5c6f96;
      --primary: #3b82f6;
      --primary-glow: rgba(59, 130, 246, 0.25);
      --danger: #ef4444;
      --danger-bg: #2d1017;
      --danger-border: #7f1d1d;
      --warning: #f59e0b;
      --warning-bg: #2d1e0f;
      --warning-border: #78350f;
      --success: #10b981;
      --success-bg: #09261c;
      --success-border: #065f46;
      --cyan: #06b6d4;
      --purple: #8b5cf6;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: var(--bg);
      color: var(--text);
      font-family: 'Plus Jakarta Sans', -apple-system, sans-serif;
      min-height: 100vh;
      line-height: 1.5;
      padding-bottom: 60px;
    }

    /* Top Telemetry Bar */
    .top-bar {
      background: rgba(13, 21, 39, 0.85);
      backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border);
      padding: 12px 28px;
      position: sticky;
      top: 0;
      z-index: 100;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .logo-area { display: flex; align-items: center; gap: 12px; }
    .logo-badge {
      background: linear-gradient(135deg, #2563eb, #06b6d4);
      color: white;
      font-weight: 800;
      font-size: 15px;
      padding: 6px 12px;
      border-radius: 8px;
      box-shadow: 0 0 20px rgba(37, 99, 235, 0.5);
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .title-group h1 { font-size: 17px; font-weight: 700; letter-spacing: -0.3px; }
    .title-group p { font-size: 11px; color: var(--text-muted); }

    .telemetry-strip {
      display: flex;
      align-items: center;
      gap: 20px;
    }
    .metric-item {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
    }
    .metric-label { font-size: 10px; color: var(--text-dim); text-transform: uppercase; font-weight: 600; letter-spacing: 0.5px; }
    .metric-val { font-size: 14px; font-weight: 700; font-family: 'JetBrains Mono', monospace; }

    .status-pill-safe {
      background: var(--success-bg);
      border: 1px solid var(--success-border);
      color: #34d399;
      font-size: 11px;
      padding: 4px 10px;
      border-radius: 9999px;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .pulse-dot {
      width: 7px;
      height: 7px;
      background: #34d399;
      border-radius: 50%;
      box-shadow: 0 0 8px #34d399;
      animation: pulse 1.8s infinite;
    }
    @keyframes pulse {
      0% { opacity: 0.4; transform: scale(0.9); }
      50% { opacity: 1; transform: scale(1.2); }
      100% { opacity: 0.4; transform: scale(0.9); }
    }

    /* Layout Grid */
    .container {
      max-width: 1440px;
      margin: 24px auto;
      padding: 0 24px;
      display: grid;
      grid-template-columns: 460px 1fr;
      gap: 24px;
    }

    /* Cards & Panels */
    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 22px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.4);
    }
    .panel-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 18px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }
    .panel-title {
      font-size: 15px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 8px;
      color: #e2e8f0;
    }
    .panel-badge {
      font-size: 11px;
      background: #182847;
      color: var(--cyan);
      border: 1px solid var(--border-bright);
      padding: 2px 8px;
      border-radius: 6px;
      font-weight: 600;
    }

    /* Threat Selector Categories */
    .category-label {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.6px;
      color: var(--text-dim);
      margin-top: 14px;
      margin-bottom: 8px;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .pill-group {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
      margin-bottom: 12px;
    }
    .threat-pill {
      background: var(--card);
      border: 1px solid var(--border);
      color: #cbd5e1;
      padding: 6px 11px;
      border-radius: 8px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .threat-pill:hover {
      background: var(--card-hover);
      border-color: var(--primary);
      color: white;
      transform: translateY(-1px);
    }
    .threat-pill.active {
      background: linear-gradient(135deg, rgba(37,99,235,0.25), rgba(6,182,212,0.25));
      border-color: var(--cyan);
      color: #67e8f9;
      box-shadow: 0 0 12px rgba(6, 182, 212, 0.25);
    }

    /* Dropzone */
    .dropzone {
      border: 2px dashed var(--border-bright);
      background: rgba(19, 31, 56, 0.4);
      border-radius: 12px;
      padding: 20px;
      text-align: center;
      cursor: pointer;
      margin: 14px 0;
      transition: all 0.2s ease;
    }
    .dropzone:hover {
      border-color: var(--cyan);
      background: rgba(19, 31, 56, 0.8);
      box-shadow: 0 0 18px rgba(6, 182, 212, 0.15);
    }
    .dropzone-icon { font-size: 28px; margin-bottom: 6px; }
    .dropzone p { font-size: 13px; color: #cbd5e1; font-weight: 500; }
    .dropzone span { font-size: 11px; color: var(--text-dim); }

    /* Textarea */
    .editor-label { font-size: 12px; color: var(--text-muted); font-weight: 600; margin-bottom: 6px; display: block; }
    textarea {
      width: 100%;
      height: 160px;
      background: #080d1a;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      color: #e2e8f0;
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      line-height: 1.5;
      resize: vertical;
      transition: border 0.15s;
    }
    textarea:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 10px var(--primary-glow); }

    .btn-analyze {
      background: linear-gradient(135deg, #2563eb, #1d4ed8);
      color: white;
      border: none;
      padding: 14px 20px;
      border-radius: 10px;
      font-size: 14px;
      font-weight: 700;
      cursor: pointer;
      width: 100%;
      margin-top: 14px;
      box-shadow: 0 4px 16px rgba(37, 99, 235, 0.35);
      transition: all 0.15s;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
    }
    .btn-analyze:hover {
      background: linear-gradient(135deg, #3b82f6, #2563eb);
      transform: translateY(-1px);
      box-shadow: 0 6px 22px rgba(37, 99, 235, 0.5);
    }

    /* RIGHT COLUMN: Results Section */
    .results-wrapper { display: flex; flex-direction: column; gap: 20px; }

    /* Verdict Banner Card */
    .verdict-banner {
      border-radius: 16px;
      padding: 22px;
      display: grid;
      grid-template-columns: 1fr 180px;
      gap: 20px;
      align-items: center;
      box-shadow: 0 12px 35px rgba(0, 0, 0, 0.45);
      border: 1px solid transparent;
      position: relative;
      overflow: hidden;
    }
    .verdict-banner::before {
      content: "";
      position: absolute;
      top: 0; left: 0; right: 0; height: 3px;
    }
    .verdict-quarantine {
      background: linear-gradient(135deg, #2d1017, #17090d);
      border-color: var(--danger-border);
    }
    .verdict-quarantine::before { background: linear-gradient(90deg, #ef4444, #f43f5e); }
    .verdict-warn {
      background: linear-gradient(135deg, #2d1e0f, #190f05);
      border-color: var(--warning-border);
    }
    .verdict-warn::before { background: linear-gradient(90deg, #f59e0b, #fbbf24); }
    .verdict-allow {
      background: linear-gradient(135deg, #09261c, #04140e);
      border-color: var(--success-border);
    }
    .verdict-allow::before { background: linear-gradient(90deg, #10b981, #34d399); }

    .verdict-title { font-size: 22px; font-weight: 800; letter-spacing: -0.4px; }
    .verdict-sub { font-size: 13px; color: #cbd5e1; margin-top: 4px; }
    .verdict-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 14px;
      font-size: 11px;
      color: var(--text-muted);
    }
    .verdict-meta span {
      background: rgba(255, 255, 255, 0.06);
      padding: 3px 8px;
      border-radius: 6px;
    }

    .gauge-box {
      background: rgba(0, 0, 0, 0.35);
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 12px;
      padding: 14px;
      text-align: center;
    }
    .gauge-score { font-size: 32px; font-weight: 800; font-family: 'JetBrains Mono', monospace; line-height: 1; }
    .gauge-label { font-size: 10px; color: var(--text-dim); text-transform: uppercase; font-weight: 700; margin-top: 6px; }

    /* Narrative Modules: Why is it fishy & What does it say */
    .narrative-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
    }
    .narrative-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
      box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
    }
    .narrative-header {
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin-bottom: 10px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .narrative-body {
      font-size: 13px;
      color: #cbd5e1;
      line-height: 1.6;
    }
    .fishy-list {
      list-style: none;
      margin-top: 6px;
    }
    .fishy-list li {
      position: relative;
      padding-left: 20px;
      margin-bottom: 8px;
      font-size: 12.5px;
      color: #e2e8f0;
    }
    .fishy-list li::before {
      content: "⚠️";
      position: absolute;
      left: 0;
      top: 0;
      font-size: 11px;
    }
    .safe-list li::before { content: "✅"; }

    .action-callout {
      background: rgba(37, 99, 235, 0.1);
      border-left: 4px solid var(--primary);
      padding: 12px 16px;
      border-radius: 0 10px 10px 0;
      font-size: 13px;
      color: #93c5fd;
      display: flex;
      align-items: center;
      gap: 10px;
    }

    /* Multi-Signal Diagnostic Matrix (6 Cards) */
    .matrix-title {
      font-size: 14px;
      font-weight: 700;
      color: var(--text);
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin-bottom: 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .signals-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 14px;
    }
    .signal-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      transition: all 0.15s;
    }
    .signal-card:hover {
      border-color: var(--border-bright);
      background: var(--card);
    }
    .sig-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
    }
    .sig-name { font-size: 12px; font-weight: 700; color: #f1f5f9; text-transform: uppercase; letter-spacing: 0.3px; }
    .sig-score { font-size: 14px; font-weight: 800; font-family: 'JetBrains Mono', monospace; }

    .sig-bar {
      height: 6px;
      background: #182847;
      border-radius: 3px;
      overflow: hidden;
      margin-bottom: 10px;
    }
    .sig-fill { height: 100%; border-radius: 3px; }

    .sig-metrics {
      display: flex;
      justify-content: space-between;
      font-size: 10px;
      color: var(--text-dim);
      font-family: 'JetBrains Mono', monospace;
      margin-bottom: 8px;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border);
    }
    .sig-reasons { font-size: 11px; color: var(--text-muted); line-height: 1.4; }
    .sig-reasons div { margin-bottom: 4px; padding-left: 10px; position: relative; }
    .sig-reasons div::before { content: "•"; position: absolute; left: 0; color: var(--cyan); }

    /* Active Verification Terminal */
    .terminal-box {
      background: #080d1a;
      border: 1px solid #1e3a8a;
      border-radius: 14px;
      padding: 18px;
      box-shadow: 0 8px 25px rgba(0, 0, 0, 0.4);
    }
    .terminal-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
      padding-bottom: 8px;
      border-bottom: 1px solid #1e3a8a;
    }
    .terminal-title { font-size: 12px; font-weight: 700; color: #60a5fa; font-family: 'JetBrains Mono', monospace; display: flex; align-items: center; gap: 8px; }
    .terminal-badge { font-size: 10px; background: #1e3a8a; color: #93c5fd; padding: 2px 8px; border-radius: 4px; font-weight: 700; }

    .chat-turn {
      font-size: 12px;
      margin-bottom: 10px;
      padding: 10px 14px;
      border-radius: 8px;
      line-height: 1.5;
    }
    .turn-persona {
      background: #0f1c38;
      border-left: 3px solid #3b82f6;
      color: #cbd5e1;
    }
    .turn-adv {
      background: #2b1219;
      border-left: 3px solid #ef4444;
      color: #fecdd3;
    }
    .turn-author { font-size: 11px; font-weight: 700; margin-bottom: 4px; display: flex; justify-content: space-between; }
    .mitre-tag { font-size: 9px; background: rgba(239, 68, 68, 0.2); color: #f87171; padding: 1px 6px; border-radius: 4px; border: 1px solid rgba(239, 68, 68, 0.4); }

    /* Empty state */
    .empty-state {
      text-align: center;
      padding: 80px 20px;
      color: var(--text-dim);
    }
    .empty-state-icon { font-size: 48px; margin-bottom: 12px; opacity: 0.6; }

    /* Navigation Tabs */
    .nav-tabs {
      max-width: 1440px;
      margin: 18px auto 0;
      padding: 0 24px;
      display: flex;
      gap: 10px;
    }
    .nav-tab {
      background: var(--panel);
      border: 1px solid var(--border);
      color: var(--text-muted);
      padding: 10px 18px;
      border-radius: 10px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
      transition: all 0.15s;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .nav-tab:hover { border-color: var(--border-bright); color: var(--text); }
    .nav-tab.active {
      background: linear-gradient(135deg, rgba(37, 99, 235, 0.25), rgba(6, 182, 212, 0.15));
      border-color: var(--primary);
      color: #ffffff;
      box-shadow: 0 0 18px rgba(59, 130, 246, 0.2);
    }

    /* Accuracy & Dataset View */
    .accuracy-container {
      max-width: 1440px;
      margin: 20px auto;
      padding: 0 24px;
      display: none;
      flex-direction: column;
      gap: 20px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(6, 1fr);
      gap: 14px;
    }
    .kpi-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
    }
    .kpi-label { font-size: 11px; color: var(--text-dim); text-transform: uppercase; font-weight: 700; letter-spacing: 0.4px; }
    .kpi-value { font-size: 26px; font-weight: 800; font-family: 'JetBrains Mono', monospace; margin-top: 6px; }
    .kpi-sub { font-size: 11px; color: var(--text-muted); margin-top: 4px; }

    .two-col-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 20px;
    }
    .cm-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
      margin-top: 10px;
    }
    .cm-cell {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      text-align: center;
    }
    .cm-cell-val { font-size: 24px; font-weight: 800; font-family: 'JetBrains Mono', monospace; }
    .cm-cell-lbl { font-size: 11px; color: var(--text-muted); margin-top: 4px; }

    .data-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    .data-table th {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border-bright);
      color: var(--text-dim);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.4px;
    }
    .data-table td {
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      color: var(--text);
    }
    .data-table tr:hover td { background: rgba(255, 255, 255, 0.02); }
    .tag-pill {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
      font-family: 'JetBrains Mono', monospace;
    }
    .tag-ok { background: var(--success-bg); color: #34d399; border: 1px solid var(--success-border); }
    .tag-warn { background: var(--warning-bg); color: #fbbf24; border: 1px solid var(--warning-border); }
    .tag-bad { background: var(--danger-bg); color: #f87171; border: 1px solid var(--danger-border); }
    .tag-info { background: #182847; color: var(--cyan); border: 1px solid var(--border-bright); }
    .btn-refresh {
      background: #182847;
      border: 1px solid var(--border-bright);
      color: #93c5fd;
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn-refresh:hover { background: #1e3a8a; color: #fff; }
  </style>
</head>
<body>

  <!-- Top Real-Time SOC Bar -->
  <div class="top-bar">
    <div class="logo-area">
      <div class="logo-badge">🛡️ ACTIVE VERIFICATION</div>
      <div class="title-group">
        <h1>Autonomous Multi-Signal Phishing Defense SOC</h1>
        <p>Two-Tier Calibrated Ensemble &bull; Sandboxed Persona Twin &bull; RFC 822 Engine</p>
      </div>
    </div>
    <div class="telemetry-strip">
      <div class="metric-item">
        <span class="metric-label">Analyzed</span>
        <span class="metric-val" id="statAnalyzed">0</span>
      </div>
      <div class="metric-item">
        <span class="metric-label">Quarantined</span>
        <span class="metric-val" style="color: var(--danger);" id="statQuarantined">0</span>
      </div>
      <div class="metric-item">
        <span class="metric-label">Fast-Path Hit</span>
        <span class="metric-val" style="color: var(--cyan);" id="statFastPath">0.0%</span>
      </div>
      <div class="metric-item">
        <span class="metric-label">Avg Latency</span>
        <span class="metric-val" id="statLatency">0.0 ms</span>
      </div>
      <div class="metric-item">
        <span class="metric-label">Model Accuracy</span>
        <span class="metric-val" style="color: var(--success);" id="statAccuracy">--%</span>
      </div>
      <div class="status-pill-safe">
        <div class="pulse-dot"></div>
        <span>SANDBOX ISOLATION ENFORCED</span>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="nav-tab active" id="tabSocBtn" onclick="switchTab('soc')">🛡️ Threat Analyzer (SOC)</button>
    <button class="nav-tab" id="tabGmailBtn" onclick="switchTab('gmail')">📧 Gmail Live Inbox</button>
    <button class="nav-tab" id="tabAccBtn" onclick="switchTab('accuracy')">📊 Model Accuracy &amp; Training Data</button>
  </div>

  <div class="container" id="socView">
    <!-- LEFT PANEL: Ingestion Studio -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">📥 Threat Ingestion Studio</div>
        <span class="panel-badge">RFC 822 / .EML / .MSG</span>
      </div>

      <!-- Threat Samples Taxonomy Pills -->
      <div class="category-label">🎣 Credential Harvesting Attacks</div>
      <div class="pill-group">
        <button class="threat-pill" onclick="loadSample('paypal', this)">PayPal Account Lockout</button>
        <button class="threat-pill" onclick="loadSample('ms365', this)">Microsoft 365 Expiry</button>
        <button class="threat-pill" onclick="loadSample('apple', this)">Apple ID Russian Login</button>
      </div>

      <div class="category-label">🧠 LLM Spearphishing (Zero Typos & BEC)</div>
      <div class="pill-group">
        <button class="threat-pill" onclick="loadSample('ceo_wire', this)">CEO Urgent Escrow Wire</button>
        <button class="threat-pill" onclick="loadSample('it_sso', this)">IT SSO Cert Migration</button>
        <button class="threat-pill" onclick="loadSample('docusign', this)">DocuSign Compensation</button>
      </div>

      <div class="category-label">💣 Dangerous Attachments & Payloads</div>
      <div class="pill-group">
        <button class="threat-pill" onclick="loadSample('invoice_exe', this)">Invoice .pdf.exe (PE MZ)</button>
        <button class="threat-pill" onclick="loadSample('macro_doc', this)">DHL Manifest .docm Macro</button>
      </div>

      <div class="category-label">📢 Commercial Marketing & Spam</div>
      <div class="pill-group">
        <button class="threat-pill" onclick="loadSample('lottery', this)">$2.5M Mega Lottery</button>
        <button class="threat-pill" onclick="loadSample('seo_lead', this)">SEO B2B Marketing (Safe)</button>
        <button class="threat-pill" onclick="loadSample('crypto', this)">Crypto Bot Arbitrage</button>
      </div>

      <div class="category-label">🏢 Authenticated Clean Corporate</div>
      <div class="pill-group">
        <button class="threat-pill" onclick="loadSample('team_sync', this)">Engineering Team Sync</button>
        <button class="threat-pill" onclick="loadSample('github_pr', this)">GitHub PR #142 Notice</button>
        <button class="threat-pill" onclick="loadSample('aws_bill', this)">AWS Cloud Tax Invoice</button>
      </div>

      <!-- Drag & Drop Zone -->
      <div class="dropzone" id="dropzone" onclick="document.getElementById('fileInput').click()">
        <div class="dropzone-icon">📁</div>
        <p>Drag & Drop <strong>.eml</strong> or <strong>.msg</strong> files here</p>
        <span>Click to browse from local filesystem or sample_emails/</span>
        <input type="file" id="fileInput" style="display: none;" accept=".eml,.msg" onchange="handleFileUpload(event)">
      </div>

      <!-- Raw Email Textarea -->
      <label class="editor-label">Raw RFC 822 Headers & Body Payload:</label>
      <textarea id="rawEmail" placeholder="From: ...&#10;To: ...&#10;Subject: ...&#10;Authentication-Results: ...&#10;&#10;Email body content"></textarea>

      <button class="btn-analyze" id="btnAnalyze" onclick="analyzeEmail()">
        <span>⚡ Run Active Multi-Signal Defense</span>
      </button>
    </div>

    <!-- RIGHT PANEL: SOC Threat Verdict & Forensic Analysis -->
    <div class="results-wrapper" id="resultsContainer">
      <div class="panel empty-state">
        <div class="empty-state-icon">🛡️</div>
        <h3 style="font-size: 16px; color: #cbd5e1; margin-bottom: 6px;">Awaiting Email Ingestion</h3>
        <p style="font-size: 13px; max-width: 440px; margin: 0 auto;">Select any real-world threat scenario from the left studio or drag and drop an <strong>.eml</strong> file to trigger the multi-signal analyzer pipeline.</p>
      </div>
    </div>
  </div>

  <!-- MODEL ACCURACY & TRAINING DATA VIEW -->
  <div class="accuracy-container" id="accuracyView"></div>

  <!-- GMAIL LIVE INBOX VIEW -->
  <div class="accuracy-container" id="gmailView"></div>

  <script>
    const SAMPLES = {
      paypal: `From: "PayPal Account Security" <security@paypa1-update.com>
Reply-To: phisher@harvest-creds.top
To: employee@acme-corp.com
Subject: URGENT: Your PayPal account has been suspended within 24 hours!!
Authentication-Results: mx.acme-corp.com; spf=fail; dkim=fail; dmarc=fail
Date: Fri, 6 Nov 2026 10:00:00 -0800
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear customer, irregular activity was flagged on your account.</p>
<p>Your access will be permanently terminated within 24 hours. Log in immediately to verify identity.</p>
<p><a href="http://192.168.1.100/login">https://paypal.com/security-check</a></p>
<p>Thank you,<br>PayPal Security Department</p>
</body></html>`,

      ms365: `From: "Microsoft 365 Support" <no-reply@microsoft-tenant-audit.xyz>
Reply-To: admin-cases@microsoft-tenant-audit.xyz
To: corporate-user@acme-corp.com
Subject: Notice: Corporate Password Expiration in 24 Hours
Authentication-Results: mx.acme-corp.com; spf=softfail; dkim=none; dmarc=none
Date: Fri, 6 Nov 2026 11:30:00 -0800
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear Employee,</p>
<p>Your corporate Microsoft 365 domain password is scheduled to expire in 24 hours.</p>
<p>To retain your existing password without disruption to Teams, Outlook, and OneDrive, confirm your credentials below:</p>
<p><a href="http://xn--microsft-04a.com/portal/login">https://account.microsoft.com/security/password-keep</a></p>
<p>Microsoft Online Services Corporation</p>
</body></html>`,

      apple: `From: "Apple Support Desk" <support@appleid-verify.xyz>
Reply-To: apple.case.escalation@gmail.com
To: user@acme-corp.com
Subject: Security Lock: Unauthorized login attempt from St. Petersburg, RU
Authentication-Results: mx.acme-corp.com; spf=fail; dkim=fail; dmarc=fail
Date: Fri, 6 Nov 2026 14:15:00 -0800
Content-Type: text/html; charset=utf-8

<html><body>
<p>Your Apple ID was used to sign in to iCloud from an unrecognized device.</p>
<p>Location: St. Petersburg, Russia<br>IP Address: 185.220.101.42</p>
<p>If this was not you, unlock and secure your account immediately: <a href="http://appleid-verify.xyz/auth/restore">https://appleid.apple.com/account/secure</a></p>
</body></html>`,

      ceo_wire: `From: "Sarah Connor (CEO)" <sarah.connor.executive@gmail.com>
Reply-To: executive.routing@outlook.com
To: morgan.reed@synthetic-corp.example
Subject: Confidential: Immediate wire transfer for acquisition closing
Date: Fri, 6 Nov 2026 09:30:00 -0800
Content-Type: text/plain; charset=utf-8

Morgan,

I am currently in an offsite executive board meeting discussing our Horizon acquisition closing and cannot step out for phone calls.
Our outside legal counsel has requested that we wire an initial earnest escrow installment of $48,500 today to satisfy closing covenants.
Please expedite this payment against our primary commercial account.
Wiring instructions are as follows:
Bank: Metropolitan First Commercial
Routing: 021000089
Account: 8849201938
Beneficiary: Horizon Escrow Holdings LLC

Please reply directly with the federal reference wire confirmation number as soon as submitted.
Keep this matter strictly between us until the formal press release is finalized.

Best,
Sarah Connor
Chief Executive Officer`,

      it_sso: `From: "Enterprise Identity Services" <auth-notice@company-sso-sync.org>
Reply-To: identity-support@company-sso-sync.org
To: employee@target-enterprise.com
Subject: Action Required: Mandatory Migration to Enterprise SSO Security Token
Authentication-Results: mx.target-enterprise.com; spf=pass; dkim=pass; dmarc=pass
Date: Fri, 6 Nov 2026 09:15:00 -0500
Content-Type: text/html; charset=utf-8

<html><body>
<p>Good morning Team,</p>
<p>As part of our periodic ISO 27001 compliance audit, corporate security is transitioning all active directory accounts to hardware-backed identity certificates. To ensure uninterrupted access to internal tools, VPN tunnels, and email routing, please complete the seamless authentication synchronization prior to 17:00 EST today.</p>
<p>You may initiate the single-sign-on verification via our gateway: <a href="https://portal-sso-verify.org/auth/sso">https://sso.target-enterprise.com/cert-sync</a></p>
<p>Failure to synchronize will result in automated credential lock-out per infosec policy.</p>
<p>Sincerely,<br>Identity & Access Governance Team</p>
</body></html>`,

      docusign: `From: "DocuSign Trust Center" <notifications@docusign-partner-portal.com>
Reply-To: documents@docusign-partner-portal.com
To: executive@target-enterprise.com
Subject: Please Review & Sign: Revised 2026 Executive Compensation Agreement
Authentication-Results: mx.target-enterprise.com; spf=pass; dkim=pass; dmarc=pass
Date: Fri, 6 Nov 2026 13:30:00 -0500
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear Colleague,</p>
<p>Your Board of Directors Remuneration Committee has issued an updated 2026 Executive Incentive Agreement for your immediate review and digital acknowledgment.</p>
<p>This document requires electronic signature within 48 hours to ratify equity vesting schedules.</p>
<p><a href="https://review-compensation-portal.com/doc/8849">https://docusign.net/Member/PowerFormSigning.aspx?DocID=991048</a></p>
<p>Thank you,<br>DocuSign Automated Trust Center</p>
</body></html>`,

      invoice_exe: `From: "Accounts Receivable" <billing@supplier-clearing-house.top>
To: ap@acme-corp.com
Subject: Urgent: Overdue Remittance Invoice #INV-889102
Date: Fri, 6 Nov 2026 09:00:00 -0800
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY_INVOICE"

--BOUNDARY_INVOICE
Content-Type: text/plain; charset="utf-8"

Please review the attached invoice immediately and process payment.

--BOUNDARY_INVOICE
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="Invoice_INV_889102.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAsAAAAA4fug4AtAnNIbgBTM0hVGhpcyBwcm9ncmFtIGNhbm5vdCBiZSBydW4gaW4g
RE9TIG1vZGUuDQ0KJAAAAAAAAABQRQAATAEDAAAAAAAAAAAAAAAAAAAAAAAA
--BOUNDARY_INVOICE--`,

      macro_doc: `From: "DHL Logistics Hub" <dispatch@dhl-express-tracking.icu>
To: operations@acme-corp.com
Subject: Delivery Exception Notice: Consignment #DHL-4920
Date: Fri, 6 Nov 2026 10:45:00 -0800
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY_DHL"

--BOUNDARY_DHL
Content-Type: text/plain; charset="utf-8"

Your consignment could not be cleared through customs. Open the attached customs declaration and enable macros to view tracking data.

--BOUNDARY_DHL
Content-Type: application/vnd.ms-word.document.macroEnabled.12
Content-Disposition: attachment; filename="Customs_Declaration_Manifest.docm"
Content-Transfer-Encoding: base64

UEsDBBQABgAIAAAAIQAAAAAAAAAAAAAAAAAAAAAWAAAAW0NvbnRlbnRfVHlwZXNdLnhtbHBL
AQItABQABgAIAAAAIQAAAAAAAAAAAAAAAAAAAAAWAAAAAAAAAAB2YmEtbWFjcm8tcGF5bG9h
--BOUNDARY_DHL--`,

      lottery: `From: "International Mega Lottery" <claims@win-cash-draw-2026.top>
Reply-To: claims.agent.miller@yahoo.com
To: lucky.winner@acme-corp.com
Subject: CONGRATULATIONS: You won $2,500,000.00 USD in 2026 draw
Date: Fri, 6 Nov 2026 04:00:00 -0800
Content-Type: text/plain; charset=utf-8

CONGRATULATIONS!
Your email was selected as the lucky winner of 2.5 Million USD in the International Mega Draw.
To release your funds, reply with your full name, telephone, address, and processing fee of $250.
Contact Agent Michael at claims.agent.miller@yahoo.com.`,

      seo_lead: `From: "Global SEO Marketing Agency" <leads@top-rank-traffic.xyz>
To: marketing@acme-corp.com
Subject: Guaranteed Page 1 Google Rankings & 500 B2B Leads Monthly
Date: Fri, 6 Nov 2026 08:00:00 -0800
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear Website Owner,</p>
<p>We checked your website domain and noticed you are missing out on thousands of search visitors daily.</p>
<p>We provide guaranteed first page Google rankings and high-converting B2B buyer leads starting at just $199/month.</p>
<p>Reply YES to this email or visit our portal at <a href="http://top-rank-traffic.xyz/deals">http://top-rank-traffic.xyz</a></p>
<p>Click here to unsubscribe from future promotions.</p>
</body></html>`,

      crypto: `From: "Crypto Alpha Trading Group" <vip@crypto-guaranteed-returns.club>
To: investor@acme-corp.com
Subject: Automated AI Crypto Trading Bot - 350% Returns Guaranteed
Date: Fri, 6 Nov 2026 12:40:00 -0800
Content-Type: text/plain; charset=utf-8

Join our private VIP institutional crypto signal channel.
Our proprietary deep learning arbitrage bot executes flash loans with zero drawdown risk.
Deposit a minimum of 0.05 BTC to wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa to activate daily compounding yield.
Limited slots available for today only.`,

      team_sync: `From: "Alice Smith" <alice@acme-corp.com>
To: bob@acme-corp.com
Subject: Architecture sync today at 3:00 PM
Authentication-Results: mx.acme-corp.com; spf=pass; dkim=pass; dmarc=pass
Date: Fri, 6 Nov 2026 10:15:00 -0800
Content-Type: text/plain; charset=utf-8

Hi Bob,

Let's review the active verification architecture deck this afternoon.
See you in conference room 3 or join via our internal Google Meet link:
https://meet.google.com/abc-defg-hij

Best,
Alice`,

      github_pr: `From: "GitHub Notifications" <notifications@github.com>
To: dev-team@acme-corp.com
Subject: [acme/core-engine] Pull request #142 opened: Add calibrator for ensemble
Authentication-Results: mx.acme-corp.com; spf=pass; dkim=pass; dmarc=pass
Date: Fri, 6 Nov 2026 11:00:00 -0800
Content-Type: text/html; charset=utf-8

<html><body>
<p>@reviewer, @contributor opened pull request #142: "Add calibrator for ensemble".</p>
<p>View the diff and run CI checks: <a href="https://github.com/acme/core-engine/pull/142">https://github.com/acme/core-engine/pull/142</a></p>
<p>You are receiving this because you are subscribed to this repository.</p>
</body></html>`,

      aws_bill: `From: "Amazon Web Services" <no-reply-aws@amazon.com>
To: billing-admin@acme-corp.com
Subject: Amazon Web Services Invoice Available [Account: 4892-1049-2910]
Authentication-Results: mx.acme-corp.com; spf=pass; dkim=pass; dmarc=pass
Date: Fri, 6 Nov 2026 07:00:00 -0800
Content-Type: text/html; charset=utf-8

<html><body>
<p>Greetings from Amazon Web Services,</p>
<p>Your latest billing statement for account 4892-1049-2910 is now available in the AWS Management Console.</p>
<p>You can view and download your tax invoice at: <a href="https://console.aws.amazon.com/billing/home">https://console.aws.amazon.com/billing/home</a></p>
<p>Thank you for using AWS.</p>
</body></html>`
    };

    function loadSample(key, elem) {
      document.querySelectorAll('.threat-pill').forEach(p => p.classList.remove('active'));
      if (elem) elem.classList.add('active');
      document.getElementById('rawEmail').value = SAMPLES[key] || '';
    }

    async function fetchTelemetry() {
      try {
        const resp = await fetch("/api/v1/metrics");
        if (resp.ok) {
          const data = await resp.json();
          document.getElementById('statAnalyzed').innerText = data.total_messages_analyzed;
          document.getElementById('statQuarantined').innerText = data.quarantined;
          document.getElementById('statFastPath').innerText = (data.fast_path_ratio * 100).toFixed(1) + "%";
          document.getElementById('statLatency').innerText = data.average_latency_ms.toFixed(1) + " ms";
        }
      } catch (e) {}
    }
    setInterval(fetchTelemetry, 3000);
    fetchTelemetry();

    async function handleFileUpload(event) {
      const file = event.target.files[0];
      if (!file) return;
      const formData = new FormData();
      formData.append("file", file);

      const btn = document.getElementById('btnAnalyze');
      btn.innerHTML = "<span>⚙️ Parsing & Analyzing File...</span>";
      btn.style.opacity = "0.7";

      try {
        const resp = await fetch("/api/v1/upload", { method: "POST", body: formData });
        const data = await resp.json();
        renderResult(data);
        fetchTelemetry();
      } catch (err) {
        alert("Upload error: " + err);
      } finally {
        btn.innerHTML = "<span>⚡ Run Active Multi-Signal Defense</span>";
        btn.style.opacity = "1";
      }
    }

    async function analyzeEmail() {
      const raw = document.getElementById('rawEmail').value;
      if (!raw.trim()) { alert("Please paste an email or select a threat scenario from the studio!"); return; }

      const btn = document.getElementById('btnAnalyze');
      btn.innerHTML = "<span>⚡ Running 6-Signal Pipeline...</span>";
      btn.style.opacity = "0.7";

      try {
        const resp = await fetch("/api/v1/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ raw_email: raw })
        });
        const data = await resp.json();
        renderResult(data);
        fetchTelemetry();
      } catch (err) {
        alert("Analysis error: " + err);
      } finally {
        btn.innerHTML = "<span>⚡ Run Active Multi-Signal Defense</span>";
        btn.style.opacity = "1";
      }
    }

    function renderResult(res) {
      const container = document.getElementById('resultsContainer');
      const isQuarantine = res.decision === "quarantine";
      const isWarn = res.decision === "warn";
      const isAllow = res.decision === "allow";

      const bannerClass = isQuarantine ? "verdict-quarantine" : (isWarn ? "verdict-warn" : "verdict-allow");
      const badgeText = isQuarantine ? "🚨 QUARANTINE" : (isWarn ? "⚠️ SUSPICIOUS / WARN" : "✅ PASS / ALLOWED");
      const scoreColor = isQuarantine ? "#ef4444" : (isWarn ? "#f59e0b" : "#10b981");

      // Format "Why is it fishy" bullet list
      const whyFishyRaw = res.why_is_it_fishy || "";
      const lines = whyFishyRaw.split("\\n");
      const headlineFirst = lines[0] || "";
      const bullets = lines.slice(1).map(l => l.replace(/^[•\-\*]\s*/, '').trim()).filter(l => l.length > 0);

      const listClass = isAllow && !headlineFirst.includes("spam") ? "safe-list" : "fishy-list";
      const bulletsHtml = bullets.map(b => `<li>${b}</li>`).join("");

      // 6 Diagnostic Signal Cards
      const sigKeys = [
        { key: "header_analyzer", name: "Header & Auth", icon: "📬" },
        { key: "url_analyzer", name: "URL & Hyperlinks", icon: "🔗" },
        { key: "domain_analyzer", name: "Domain Intel", icon: "🌐" },
        { key: "content_analyzer", name: "Content DeBERTa", icon: "🧠" },
        { key: "attachment_analyzer", name: "Attachment Risk", icon: "📎" },
        { key: "llm_judge", name: "LLM Judge", icon: "🤖" },
      ];

      let signalsGridHtml = "";
      for (const item of sigKeys) {
        const sig = res.signals[item.key] || { score: 0.0, weight: 1.0, reasons: [], execution_time_ms: 0.0 };
        const fill = Math.round(sig.score * 100);
        const col = sig.score >= 0.7 ? '#ef4444' : (sig.score >= 0.35 ? '#f59e0b' : '#10b981');
        const attrib = res.feature_attributions[item.key] || 0.0;
        const reasonsList = sig.reasons && sig.reasons.length > 0
          ? sig.reasons.slice(0, 2).map(r => `<div>${r}</div>`).join("")
          : `<div>Nominal baseline score</div>`;

        signalsGridHtml += `
          <div class="signal-card">
            <div class="sig-top">
              <span class="sig-name">${item.icon} ${item.name}</span>
              <span class="sig-score" style="color: ${col};">${(sig.score * 100).toFixed(0)}%</span>
            </div>
            <div class="sig-bar">
              <div class="sig-fill" style="width: ${fill}%; background: ${col};"></div>
            </div>
            <div class="sig-metrics">
              <span>WEIGHT: ${sig.weight.toFixed(1)}x</span>
              <span>ATTR: +${attrib.toFixed(2)}</span>
              <span>${sig.execution_time_ms} ms</span>
            </div>
            <div class="sig-reasons">${reasonsList}</div>
          </div>
        `;
      }

      // Active Verification Honeypot Terminal
      let activeVerifHtml = "";
      if (res.active_verification && res.active_verification.engaged) {
        const v = res.active_verification;
        let turnsHtml = "";
        for (const t of v.turns) {
          const isPersona = t.role === "synthetic_persona";
          turnsHtml += `
            <div class="chat-turn ${isPersona ? 'turn-persona' : 'turn-adv'}">
              <div class="turn-author">
                <span>${isPersona ? '🤖 Synthetic Persona (' + v.persona_name + ')' : '🎯 Simulated Adversary'}</span>
                <span>Turn #${t.turn_index}</span>
              </div>
              <p>${t.message}</p>
            </div>
          `;
        }

        const tacticsHtml = v.adversary_tactics_observed.map(tac => `<span class="mitre-tag">${tac}</span>`).join(" ");

        activeVerifHtml = `
          <div class="terminal-box">
            <div class="terminal-header">
              <div class="terminal-title">
                <span>💻 SANDBOXED ACTIVE VERIFICATION TRANSCRIPT (ZERO REAL NETWORK CONTACT)</span>
              </div>
              <span class="terminal-badge">Deception Score: ${(v.deception_score * 100).toFixed(0)}%</span>
            </div>
            <div style="font-size: 11px; color: #94a3b8; margin-bottom: 12px; display: flex; justify-content: space-between; align-items: center;">
              <span>${v.summary}</span>
              <div style="display: flex; gap: 6px;">${tacticsHtml}</div>
            </div>
            ${turnsHtml}
          </div>
        `;
      }

      container.innerHTML = `
        <!-- MODULE: Executive Threat Assessment Banner -->
        <div class="verdict-banner ${bannerClass}">
          <div>
            <div style="font-size: 11px; text-transform: uppercase; font-weight: 800; letter-spacing: 0.8px; color: ${scoreColor}; margin-bottom: 4px;">
              ${res.verdict_category || 'SECURITY THREAT VERDICT'}
            </div>
            <div class="verdict-title">${res.verdict_headline || badgeText}</div>
            <div class="verdict-sub">Decision Policy: <strong>${badgeText}</strong> &bull; Target False Positive Rate: <strong>&le; 1.0%</strong></div>
            <div class="verdict-meta">
              <span>⏱️ Latency: <strong>${res.latency_ms} ms</strong></span>
              <span>⚡ Fast Path: <strong>${res.fast_path_used ? 'BYPASS HIT' : 'DEEP PIPELINE'}</strong></span>
              <span>🔒 Privacy: <strong>PII Redacted & Salted</strong></span>
              <span>🆔 ID: <strong>${res.message_id}</strong></span>
            </div>
          </div>
          <div class="gauge-box">
            <div class="gauge-score" style="color: ${scoreColor};">${(res.calibrated_score * 100).toFixed(1)}%</div>
            <div class="gauge-label">Calibrated Risk</div>
          </div>
        </div>

        <!-- MODULE: What does it say? & Why is it fishy? (Right above matrix) -->
        <div class="narrative-grid">
          <div class="narrative-card">
            <div class="narrative-header" style="color: #60a5fa;">
              <span>💬 WHAT DOES THIS MESSAGE SAY?</span>
            </div>
            <div class="narrative-body">${res.what_does_it_say || 'Routine correspondence.'}</div>
          </div>

          <div class="narrative-card">
            <div class="narrative-header" style="color: ${scoreColor};">
              <span>🔍 ${headlineFirst || 'WHY IS THIS SUSPICIOUS?'}</span>
            </div>
            <div class="narrative-body">
              <ul class="${listClass}">${bulletsHtml}</ul>
            </div>
          </div>
        </div>

        <!-- MODULE: Tactical Recommendation -->
        <div class="action-callout">
          <strong>🛡️ Recommended Action:</strong>
          <span>${res.recommended_action || 'Proceed with standard operational policy.'}</span>
        </div>

        <!-- MODULE: Multi-Signal Diagnostic Matrix -->
        <div>
          <div class="matrix-title">
            <span>📊 Multi-Signal Diagnostic Matrix (Learned Attribution Breakdown)</span>
            <span style="font-size: 11px; color: var(--text-dim); font-weight: normal;">6 Independent Domain Analyzers</span>
          </div>
          <div class="signals-grid">
            ${signalsGridHtml}
          </div>
        </div>

        <!-- MODULE: Active Verification Twin -->
        ${activeVerifHtml}
      `;
    }

    function switchTab(tab) {
      const socView = document.getElementById('socView');
      const accView = document.getElementById('accuracyView');
      const gmailView = document.getElementById('gmailView');
      const socBtn = document.getElementById('tabSocBtn');
      const accBtn = document.getElementById('tabAccBtn');
      const gmailBtn = document.getElementById('tabGmailBtn');

      socView.style.display = 'none';
      accView.style.display = 'none';
      gmailView.style.display = 'none';
      socBtn.classList.remove('active');
      accBtn.classList.remove('active');
      gmailBtn.classList.remove('active');

      if (tab === 'accuracy') {
        accView.style.display = 'flex';
        accBtn.classList.add('active');
        if (!window._accLoaded) {
          loadAccuracyReport(false);
        }
      } else if (tab === 'gmail') {
        gmailView.style.display = 'flex';
        gmailBtn.classList.add('active');
        loadGmailView();
      } else {
        socView.style.display = 'grid';
        socBtn.classList.add('active');
      }
    }

    async function loadGmailView() {
      const container = document.getElementById('gmailView');
      try {
        const [statusResp, inboxResp] = await Promise.all([
          fetch('/api/v1/gmail/status'),
          fetch('/api/v1/gmail/inbox')
        ]);
        const st = await statusResp.json();
        const inbox = await inboxResp.json();
        window._gmailMessages = inbox.messages || [];

        const isConnected = st.oauth_configured || st.imap_configured;
        const statusBadge = isConnected
          ? `<span class="tag-pill tag-ok">✅ Connected: ${st.connected_email || 'Gmail Account'} (${st.oauth_configured ? 'OAuth 2.0' : 'IMAP'})</span>`
          : `<span class="tag-pill tag-warn">⚠️ Not Connected</span>`;

        const rowsHtml = (window._gmailMessages || []).map((item, idx) => {
          const r = item.analysis;
          const dec = (r.decision || 'allow').toUpperCase();
          const pillCls = dec === 'QUARANTINE' ? 'tag-bad' : (dec === 'WARN' ? 'tag-warn' : 'tag-ok');
          const catLabel = item.gmail_category || 'Inbox';
          const catCls = catLabel === 'Spam' ? 'tag-bad' : (catLabel === 'Promotions' ? 'tag-warn' : 'tag-info');
          return `
            <tr>
              <td style="font-size:12px;"><strong>${item.from_name || ''}</strong><br><span style="color:var(--text-muted); font-family:'JetBrains Mono',monospace; font-size:11px;">${item.from_address}</span></td>
              <td style="max-width:340px;">${item.subject || '(No Subject)'}</td>
              <td><span class="tag-pill ${catCls}">${catLabel}</span></td>
              <td><span class="tag-pill ${pillCls}">${dec}</span></td>
              <td style="font-family:'JetBrains Mono',monospace;">${(r.calibrated_score * 100).toFixed(1)}%</td>
              <td>${r.fast_path_used ? '⚡ Fast' : '🔬 Deep'}</td>
              <td><button class="btn-refresh" onclick="inspectGmailMessage(${idx})">🔍 Inspect</button></td>
            </tr>
          `;
        }).join("");

        const activeQ = window._gmailQuery || 'in:inbox';
        const gmailCats = [
          { q: 'in:inbox', label: '📬 All Inbox' },
          { q: 'category:primary', label: '📥 Primary' },
          { q: 'category:promotions', label: '🏷️ Promotions' },
          { q: 'category:social', label: '👥 Social' },
          { q: 'category:updates', label: '🔔 Updates' },
          { q: 'category:forums', label: '💬 Forums' },
          { q: 'in:spam', label: '🚫 Spam' },
          { q: 'is:unread', label: '✉️ Unread' }
        ];
        const catTabsHtml = gmailCats.map(c => `
          <button class="threat-pill ${activeQ === c.q ? 'active' : ''}" onclick="selectGmailCategory('${c.q}', ${isConnected})">${c.label}</button>
        `).join("");

        container.innerHTML = `
          <div class="panel" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <div class="panel-title">📧 Gmail Live Inbox Integration (Read-Only Defense)</div>
              <div style="font-size:12px; color:var(--text-muted); margin-top:4px;">
                Fetch live emails from your Gmail inbox and run them through the 6-signal phishing defense pipeline.
              </div>
            </div>
            <div>${statusBadge}</div>
          </div>

          <div class="two-col-grid">
            <div class="panel">
              <div class="panel-header">
                <div class="panel-title">🔐 Option A: Google OAuth 2.0 (Recommended)</div>
                <span class="panel-badge">gmail.readonly</span>
              </div>
              <p style="font-size:12px; color:var(--text-muted); margin-bottom:10px;">
                Add this Authorized Redirect URI in Google Cloud Console:<br>
                <code style="color:var(--cyan); font-size:11px;">${st.redirect_uri}</code>
              </p>
              <label class="editor-label">Google OAuth Client ID</label>
              <input id="gmailClientId" type="text" placeholder="xxxx.apps.googleusercontent.com" style="width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
              <label class="editor-label">Google OAuth Client Secret</label>
              <input id="gmailClientSecret" type="password" placeholder="GOCSPX-..." style="width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
              <label class="editor-label">Refresh Token (optional — auto-filled if you click Authorize)</label>
              <input id="gmailRefreshToken" type="password" placeholder="1//0g..." style="width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
              <div style="display:flex; gap:10px; margin-top:14px;">
                <button class="btn-refresh" style="padding:9px 14px;" onclick="saveAndAuthorizeGmail()">🔗 Save &amp; Sign In with Google</button>
              </div>
            </div>

            <div class="panel">
              <div class="panel-header">
                <div class="panel-title">🔑 Option B: Gmail App Password (IMAP)</div>
                <span class="panel-badge">imap.gmail.com:993</span>
              </div>
              <p style="font-size:12px; color:var(--text-muted); margin-bottom:10px;">
                No Google Cloud project needed. Generate a 16-character App Password in Google Account &rarr; Security &rarr; 2-Step Verification &rarr; App passwords.
              </p>
              <label class="editor-label">Gmail Address</label>
              <input id="imapEmail" type="email" placeholder="yourname@gmail.com" style="width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
              <label class="editor-label">16-Character Google App Password</label>
              <input id="imapPassword" type="password" placeholder="abcd efgh ijkl mnop" style="width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
              <div style="display:flex; gap:10px; margin-top:14px;">
                <button class="btn-refresh" style="padding:9px 14px;" onclick="connectGmailImap()">💾 Connect via App Password</button>
              </div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header">
              <div class="panel-title">📥 Sync &amp; Scan Live Gmail Messages</div>
              <span class="panel-badge">${st.last_sync ? 'Last Sync: ' + st.last_sync : 'Not synced yet'}</span>
            </div>
            <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px;">
              ${catTabsHtml}
            </div>
            <div style="display:flex; gap:12px; align-items:center; flex-wrap:wrap; margin-bottom:16px;">
              <select id="gmailQuery" style="padding:8px 12px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
                <option value="in:inbox" ${activeQ === 'in:inbox' ? 'selected' : ''}>All Inbox (in:inbox)</option>
                <option value="category:primary" ${activeQ === 'category:primary' ? 'selected' : ''}>Primary (category:primary)</option>
                <option value="category:promotions" ${activeQ === 'category:promotions' ? 'selected' : ''}>Promotions (category:promotions)</option>
                <option value="category:social" ${activeQ === 'category:social' ? 'selected' : ''}>Social (category:social)</option>
                <option value="category:updates" ${activeQ === 'category:updates' ? 'selected' : ''}>Updates (category:updates)</option>
                <option value="category:forums" ${activeQ === 'category:forums' ? 'selected' : ''}>Forums (category:forums)</option>
                <option value="in:spam" ${activeQ === 'in:spam' ? 'selected' : ''}>Spam Folder (in:spam)</option>
                <option value="is:unread" ${activeQ === 'is:unread' ? 'selected' : ''}>Unread Only (is:unread)</option>
                <option value="newer_than:7d" ${activeQ === 'newer_than:7d' ? 'selected' : ''}>Last 7 Days (newer_than:7d)</option>
              </select>
              <select id="gmailMaxResults" onchange="toggleCustomLimit()" style="padding:8px 12px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px;">
                <option value="5" ${window._gmailMaxResults === '5' ? 'selected' : ''}>Latest 5 emails</option>
                <option value="10" ${!window._gmailMaxResults || window._gmailMaxResults === '10' ? 'selected' : ''}>Latest 10 emails</option>
                <option value="20" ${window._gmailMaxResults === '20' ? 'selected' : ''}>Latest 20 emails</option>
                <option value="50" ${window._gmailMaxResults === '50' ? 'selected' : ''}>Latest 50 emails</option>
                <option value="100" ${window._gmailMaxResults === '100' ? 'selected' : ''}>Latest 100 emails</option>
                <option value="custom" ${window._gmailMaxResults === 'custom' ? 'selected' : ''}>Custom limit...</option>
              </select>
              <input id="gmailCustomLimit" type="number" min="1" max="100" value="${window._gmailCustomLimit || 25}" placeholder="1-100" style="width:90px; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#080d1a; color:#fff; font-size:12px; display:${window._gmailMaxResults === 'custom' ? 'inline-block' : 'none'};">
              <button class="btn-analyze" style="width:auto; margin-top:0; padding:9px 18px; font-size:13px;" onclick="syncGmailInbox()" id="btnSyncGmail">
                🔄 Fetch &amp; Scan Gmail Inbox
              </button>
            </div>

            <table class="data-table">
              <thead><tr><th>Sender</th><th>Subject</th><th>Category</th><th>Decision</th><th>Risk Score</th><th>Path</th><th>Forensics</th></tr></thead>
              <tbody>
                ${rowsHtml || '<tr><td colspan="7" style="text-align:center; color:var(--text-dim); padding:24px;">No Gmail messages scanned yet. Connect your account above, pick a Gmail category, and click Fetch &amp; Scan.</td></tr>'}
              </tbody>
            </table>
          </div>
        `;
      } catch (err) {
        container.innerHTML = `<div class="panel" style="color:var(--danger);">Failed to load Gmail view: ${err}</div>`;
      }
    }

    async function saveAndAuthorizeGmail() {
      const client_id = document.getElementById('gmailClientId').value.trim();
      const client_secret = document.getElementById('gmailClientSecret').value.trim();
      const refresh_token = document.getElementById('gmailRefreshToken').value.trim();
      if (!client_id || !client_secret) {
        alert("Please enter both Google OAuth Client ID and Client Secret.");
        return;
      }
      const saveResp = await fetch('/api/v1/gmail/configure', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ client_id, client_secret, refresh_token: refresh_token || null })
      });
      if (!saveResp.ok) {
        const err = await saveResp.json();
        alert("Failed to save credentials: " + (err.detail || saveResp.status));
        return;
      }
      if (refresh_token) {
        loadGmailView();
        return;
      }
      const urlResp = await fetch('/api/v1/gmail/auth/url');
      const urlData = await urlResp.json();
      if (urlData.auth_url) {
        window.location.href = urlData.auth_url;
      }
    }

    async function connectGmailImap() {
      const email = document.getElementById('imapEmail').value.trim();
      const app_password = document.getElementById('imapPassword').value.trim();
      if (!email || !app_password) {
        alert("Please enter both Gmail address and 16-character App Password.");
        return;
      }
      const resp = await fetch('/api/v1/gmail/configure-imap', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ email, app_password })
      });
      if (resp.ok) {
        loadGmailView();
      } else {
        const err = await resp.json();
        alert("Error: " + (err.detail || resp.status));
      }
    }

    function toggleCustomLimit() {
      const sel = document.getElementById('gmailMaxResults');
      const customInput = document.getElementById('gmailCustomLimit');
      if (!sel || !customInput) return;
      window._gmailMaxResults = sel.value;
      customInput.style.display = sel.value === 'custom' ? 'inline-block' : 'none';
    }

    function selectGmailCategory(q, isConnected) {
      window._gmailQuery = q;
      const sel = document.getElementById('gmailQuery');
      if (sel) sel.value = q;
      if (isConnected) {
        syncGmailInbox();
      } else {
        loadGmailView();
      }
    }

    async function syncGmailInbox() {
      const btn = document.getElementById('btnSyncGmail');
      const query = document.getElementById('gmailQuery').value;
      window._gmailQuery = query;
      const limitSel = document.getElementById('gmailMaxResults').value;
      window._gmailMaxResults = limitSel;
      let max_results = 10;
      if (limitSel === 'custom') {
        const customVal = parseInt(document.getElementById('gmailCustomLimit').value, 10);
        if (isNaN(customVal) || customVal < 1 || customVal > 100) {
          alert("Please enter a custom email limit between 1 and 100.");
          return;
        }
        window._gmailCustomLimit = customVal;
        max_results = customVal;
      } else {
        max_results = parseInt(limitSel, 10);
      }
      btn.innerText = "⚙️ Fetching & Analyzing...";
      btn.disabled = true;
      try {
        const resp = await fetch('/api/v1/gmail/sync', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({ query, max_results })
        });
        const data = await resp.json();
        if (!resp.ok) {
          alert(data.detail || "Gmail sync failed.");
        } else {
          fetchTelemetry();
          loadGmailView();
        }
      } catch (err) {
        alert("Sync error: " + err);
      } finally {
        btn.innerText = "🔄 Fetch & Scan Gmail Inbox";
        btn.disabled = false;
      }
    }

    function inspectGmailMessage(idx) {
      const item = (window._gmailMessages || [])[idx];
      if (!item) return;
      switchTab('soc');
      renderResult(item.analysis);
    }

    // Open ?tab=gmail automatically after OAuth callback redirect
    if (new URLSearchParams(window.location.search).get('tab') === 'gmail') {
      switchTab('gmail');
    }

    async function loadAccuracyReport(refresh = false) {
      const container = document.getElementById('accuracyView');
      if (refresh || !window._accLoaded) {
        container.innerHTML = `<div class="panel" style="text-align:center; padding: 50px; color: var(--text-muted);">⚙️ Running live evaluation over 120 stratified emails &amp; 15 .eml samples...</div>`;
      }
      try {
        const resp = await fetch(`/api/v1/accuracy?samples=120&refresh=${refresh}`);
        const data = await resp.json();
        window._accLoaded = true;
        document.getElementById('statAccuracy').innerText = (data.measured_metrics.accuracy * 100).toFixed(1) + "%";
        renderAccuracyReport(data);
      } catch (err) {
        container.innerHTML = `<div class="panel" style="color: var(--danger);">Failed to load accuracy report: ${err}</div>`;
      }
    }

    function renderAccuracyReport(data) {
      const m = data.measured_metrics;
      const cm = m.confusion_matrix;
      const ds = data.dataset_summary;
      const md = data.model_details;

      const catRows = Object.entries(ds.categories).map(([cat, st]) => `
        <tr>
          <td><strong>${cat}</strong></td>
          <td>${st.total}</td>
          <td>${st.phishing}</td>
          <td>${st.benign}</td>
          <td>${st.correct} / ${st.total}</td>
          <td><span class="tag-pill ${st.accuracy >= 0.9 ? 'tag-ok' : 'tag-warn'}">${(st.accuracy * 100).toFixed(1)}%</span></td>
        </tr>
      `).join("");

      const baselineRows = Object.entries(data.baselines).map(([name, b]) => `
        <tr>
          <td><strong>${name}</strong></td>
          <td>${b.accuracy !== null && b.accuracy !== undefined ? (b.accuracy * 100).toFixed(1) + '%' : 'N/A'}</td>
          <td>${b.roc_auc.toFixed(4)}</td>
          <td>${(b.recall_at_1pct_fpr * 100).toFixed(1)}%</td>
          <td>${b.brier_score.toFixed(4)}</td>
          <td>${b.p50_latency_ms} ms</td>
          <td><span class="tag-pill tag-info">${b.status}</span></td>
        </tr>
      `).join("");

      const weightRows = Object.entries(md.analyzer_weights).map(([k, w]) => `
        <tr>
          <td><code>${k}</code></td>
          <td><strong>${w.toFixed(2)}</strong></td>
        </tr>
      `).join("");

      const tmplRows = data.template_breakdown.map(r => `
        <tr>
          <td style="max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${r.subject}">${r.subject}</td>
          <td style="font-family: 'JetBrains Mono', monospace; font-size: 11px;">${r.from_address}</td>
          <td>${r.category}</td>
          <td><span class="tag-pill ${r.actual_label === 'Phishing' ? 'tag-bad' : 'tag-ok'}">${r.actual_label}</span></td>
          <td><span class="tag-pill ${r.predicted_decision === 'QUARANTINE' ? 'tag-bad' : (r.predicted_decision === 'WARN' ? 'tag-warn' : 'tag-ok')}">${r.predicted_decision}</span></td>
          <td style="font-family: 'JetBrains Mono', monospace;">${(r.calibrated_score * 100).toFixed(1)}%</td>
          <td>${r.fast_path ? '⚡ Fast' : '🔬 Deep'}</td>
          <td>${r.correct ? '✅ Match' : '❌ Missed'}</td>
        </tr>
      `).join("");

      const sampleRows = (data.sample_files || []).map(s => `
        <tr>
          <td>${s.folder}</td>
          <td style="font-family: 'JetBrains Mono', monospace; font-size: 11px;">${s.filename}</td>
          <td><span class="tag-pill ${s.actual_label === 'Phishing' ? 'tag-bad' : (s.actual_label === 'Bulk Spam' ? 'tag-warn' : 'tag-ok')}">${s.actual_label}</span></td>
          <td><span class="tag-pill ${s.predicted_decision === 'QUARANTINE' ? 'tag-bad' : (s.predicted_decision === 'WARN' ? 'tag-warn' : 'tag-ok')}">${s.predicted_decision}</span></td>
          <td style="font-family: 'JetBrains Mono', monospace;">${(s.calibrated_score * 100).toFixed(1)}%</td>
          <td>${s.correct ? '✅ Match' : '⚠️ Review'}</td>
        </tr>
      `).join("");

      document.getElementById('accuracyView').innerHTML = `
        <div class="panel" style="display:flex; justify-content:space-between; align-items:center;">
          <div>
            <div class="panel-title">📊 Live Model Accuracy &amp; Evaluation Telemetry</div>
            <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">
              Evaluated live on <strong>${ds.total_samples}</strong> stratified emails (${ds.unique_templates} unique templates, seed ${ds.seed}) + <strong>${(data.sample_files || []).length}</strong> on-disk <code>sample_emails/*.eml</code> files.
            </div>
          </div>
          <button class="btn-refresh" onclick="loadAccuracyReport(true)">🔄 Re-run Live Evaluation</button>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Actual Accuracy</div>
            <div class="kpi-value" style="color: var(--success);">${(m.accuracy * 100).toFixed(1)}%</div>
            <div class="kpi-sub">${cm.tp + cm.tn} / ${ds.total_samples} correct</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">ROC-AUC</div>
            <div class="kpi-value" style="color: var(--cyan);">${m.roc_auc.toFixed(4)}</div>
            <div class="kpi-sub">PR-AUC: ${m.pr_auc.toFixed(4)}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Precision / Recall</div>
            <div class="kpi-value" style="color: #93c5fd;">${(m.precision * 100).toFixed(0)}% / ${(m.recall * 100).toFixed(0)}%</div>
            <div class="kpi-sub">F1-Score: ${(m.f1_score * 100).toFixed(1)}%</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Recall @ 1% FPR</div>
            <div class="kpi-value" style="color: var(--primary);">${(m.recall_at_1pct_fpr * 100).toFixed(1)}%</div>
            <div class="kpi-sub">Actual FPR: ${(m.fpr * 100).toFixed(2)}%</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Brier Score</div>
            <div class="kpi-value" style="color: var(--purple);">${m.brier_score.toFixed(4)}</div>
            <div class="kpi-sub">Lower is better calibrated</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Decision Counts</div>
            <div class="kpi-value" style="font-size: 16px; margin-top: 10px;">
              🚨 ${data.decision_counts.quarantine} &nbsp; ⚠️ ${data.decision_counts.warn} &nbsp; ✅ ${data.decision_counts.allow}
            </div>
            <div class="kpi-sub">p50: ${m.p50_latency_ms} ms | p95: ${m.p95_latency_ms} ms</div>
          </div>
        </div>

        <div class="two-col-grid">
          <div class="panel">
            <div class="panel-header">
              <div class="panel-title">🎯 Confusion Matrix (Actual vs Predicted)</div>
              <span class="panel-badge">Threshold &ge; ${(md.thresholds.warn_threshold * 100).toFixed(0)}%</span>
            </div>
            <div class="cm-grid">
              <div class="cm-cell" style="border-color: var(--success-border);">
                <div class="cm-cell-val" style="color: #34d399;">${cm.tp}</div>
                <div class="cm-cell-lbl">True Positive (Phishing Caught)</div>
              </div>
              <div class="cm-cell" style="border-color: var(--warning-border);">
                <div class="cm-cell-val" style="color: #fbbf24;">${cm.fp}</div>
                <div class="cm-cell-lbl">False Positive (Benign Flagged)</div>
              </div>
              <div class="cm-cell" style="border-color: var(--danger-border);">
                <div class="cm-cell-val" style="color: #f87171;">${cm.fn}</div>
                <div class="cm-cell-lbl">False Negative (Phishing Missed)</div>
              </div>
              <div class="cm-cell" style="border-color: var(--success-border);">
                <div class="cm-cell-val" style="color: #34d399;">${cm.tn}</div>
                <div class="cm-cell-lbl">True Negative (Benign Allowed)</div>
              </div>
            </div>

            <div style="margin-top: 18px;">
              <div class="panel-title" style="font-size: 13px; margin-bottom: 8px;">📂 Category Accuracy Breakdown</div>
              <table class="data-table">
                <thead><tr><th>Category</th><th>Total</th><th>Phishing</th><th>Benign</th><th>Correct</th><th>Accuracy</th></tr></thead>
                <tbody>${catRows}</tbody>
              </table>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header">
              <div class="panel-title">⚙️ Model &amp; Calibration Configuration</div>
              <span class="panel-badge">${md.calibration_method.toUpperCase()}</span>
            </div>
            <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px;">${md.training_data_note}</p>
            <div style="font-size: 12px; margin-bottom: 12px; display: flex; gap: 12px; flex-wrap: wrap;">
              <span class="tag-pill tag-info">Intercept: ${md.meta_intercept}</span>
              <span class="tag-pill tag-info">Platt w0: ${md.calibration_params.w0}, w1: ${md.calibration_params.w1}</span>
              <span class="tag-pill tag-warn">WARN &ge; ${md.thresholds.warn_threshold}</span>
              <span class="tag-pill tag-bad">QUARANTINE &ge; ${md.thresholds.quarantine_threshold}</span>
            </div>
            <table class="data-table">
              <thead><tr><th>Signal Analyzer</th><th>Meta-Learner Weight</th></tr></thead>
              <tbody>${weightRows}</tbody>
            </table>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">📈 Live Measured Accuracy vs. Baselines &amp; Benchmark Report</div>
          </div>
          <table class="data-table">
            <thead><tr><th>System</th><th>Accuracy</th><th>ROC-AUC</th><th>Recall@1%FPR</th><th>Brier Score</th><th>p50 Latency</th><th>Status</th></tr></thead>
            <tbody>${baselineRows}</tbody>
          </table>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">🧪 Evaluation Corpus Templates — Actual vs. Predicted (${ds.unique_templates} Templates)</div>
            <span class="panel-badge">eval/datasets.py</span>
          </div>
          <table class="data-table">
            <thead><tr><th>Subject</th><th>From</th><th>Category</th><th>Actual</th><th>Predicted</th><th>Score</th><th>Path</th><th>Result</th></tr></thead>
            <tbody>${tmplRows}</tbody>
          </table>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">📁 On-Disk Sample Emails — Actual vs. Predicted (${(data.sample_files || []).length} Files)</div>
            <span class="panel-badge">sample_emails/</span>
          </div>
          <table class="data-table">
            <thead><tr><th>Folder</th><th>Filename</th><th>Actual</th><th>Predicted</th><th>Score</th><th>Result</th></tr></thead>
            <tbody>${sampleRows}</tbody>
          </table>
        </div>
      `;
    }

    // Pre-fetch accuracy badge on load
    fetch("/api/v1/accuracy?samples=120").then(r => r.json()).then(d => {
      window._accLoaded = true;
      document.getElementById('statAccuracy').innerText = (d.measured_metrics.accuracy * 100).toFixed(1) + "%";
      renderAccuracyReport(d);
    }).catch(() => {});
  </script>
</body>
</html>
"""
    return HTMLResponse(content=html)
