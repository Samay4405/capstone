# Active Verification: an agentic multi-domain framework for LLM-generated phishing
Detect -> Investigate -> Unmask -> Explain, built as independent modules behind one data contract (`src/av/schemas.py`).

```
raw email ──► investigate/extract ──► ParsedEmail
                                        │
   Detect (Hritvi)  ─ P(phishing) ──────┤
   Investigate (Mrinmayee): tools ► evidence ► prosecution/defense ► judge   ──► StageResult
   Unmask (Samay)   ─ sandboxed counter-agent (interface + safe stub)       ──► StageResult
   Explain (Samay)  ─ evidence trail: markdown / JSON (reference renderer)
   Red-team harness ─ measures robustness on supplied adversarial samples (no evasion generation)
```

## Quick start (no API key needed)
```
pip install -r requirements.txt
python -m pytest -q                                   # 52 tests
PYTHONPATH=src python -m av.cli analyze message.eml   # Markdown evidence report
PYTHONPATH=src python -m av.cli analyze-mbox data/phishing-2025.mbox --limit 10
uvicorn api.app:app --reload                          # POST /analyze  (needs PYTHONPATH=src)
```
Optional: `--online` (live DNS/WHOIS/VirusTotal/URLhaus), `--blocklist openphish.txt`, `--llm groq` (free key: console.groq.com,
env GROQ_API_KEY), `--detector model.joblib`. Without an LLM key the agents run as deterministic rule-based agents.

## Layout
| Path | Owner | What it does |
|---|---|---|
| `src/av/schemas.py` | all | the contract: ParsedEmail, Evidence, StageResult, CaseFile |
| `src/av/investigate/` | Mrinmayee | extract.py, tools/{header,lexical,online}_tools.py, evidence.py, agents.py, debate.py |
| `src/av/detect/` | Hritvi | Detector interface + TF-IDF baseline (swap in DeBERTa) |
| `src/av/unmask/`, `explain/` | Samay | Unmasker interface + stub; reference Explain renderer |
| `src/av/pipeline.py` | Mrinmayee (integration) | orchestration + routing |
| `scripts/eval_investigate.py` | | evidence prevalence / verdict rates / ablation on real corpora |
| `scripts/make_test_table.py` | | generates the report's test-plan table |

## Design rules that matter for the paper
1. **Grounding:** agents can cite only evidence ids that exist; invalid citations are dropped and logged; a judge with no valid citation is overridden by the rule verdict.
2. **Abstention is not evidence:** a tool that cannot run returns `available=False, weight=0` and is shown to agents as "not available".
3. **Reproducible offline:** rule-based agents give identical output with no network/LLM.
4. **Authentication is weak evidence:** 88% of the 2025 phishing corpus passes SPF or DKIM; PASS weights are tiny by design.
5. **Weights are untuned priors** (`knowledge.py`). Calibrate on modern legitimate mail with headers before quoting accuracy.

See `docs/INTERFACES.md` (team contracts), `docs/MODULES.md` (Part-B outline), `docs/TEST_TABLE.md`, `docs/EVAL_INVESTIGATE.txt`.
