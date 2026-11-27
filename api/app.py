"""FastAPI backend: POST /analyze {"raw_email": "<RFC-822 text>", "online": false} -> CaseFile JSON + markdown report.
Run: uvicorn api.app:app --reload     (env AV_LLM selects the LLM provider; default offline rules)"""
from __future__ import annotations
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from fastapi import FastAPI
from pydantic import BaseModel
from av.cli import build_ctx
from av.explain.trail import render_markdown
from av.investigate.debate import DebateInvestigator
from av.investigate.extract import parse_text
from av.llm import make_client
from av.pipeline import Pipeline

app = FastAPI(title="Active Verification Pipeline")


class Req(BaseModel):
    raw_email: str
    online: bool = False


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(req: Req):
    pipe = Pipeline(None, DebateInvestigator(make_client(), build_ctx(req.online, None)))
    case = pipe.analyze(parse_text(req.raw_email))
    return {"case": case.to_dict(), "report_markdown": render_markdown(case)}
