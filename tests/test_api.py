import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from api.app import app
from tests import fixtures as F


def test_health_and_analyze():
    c = TestClient(app)
    assert c.get("/health").json() == {"status": "ok"}
    r = c.post("/analyze", json={"raw_email": F.PHISH_FREEHOST}).json()
    assert r["case"]["final_verdict"] == "phishing" and "Final verdict" in r["report_markdown"]
