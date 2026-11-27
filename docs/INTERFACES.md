# Team interface contracts
All stages exchange the dataclasses in `src/av/schemas.py`.

## Detect (Hritvi)
Implement `av.detect.base.Detector`: `name: str`, `predict_proba(texts) -> list[float]` (P(phishing)). Drop-in: `Pipeline(detector=YourModel())`.
Train/evaluate with the data pipeline's `emails_v1.parquet` and `splits.load_split`; report leave-one-generator-out, never only random splits.

## Investigate (Mrinmayee)
`DebateInvestigator.investigate(ParsedEmail, detect_score) -> StageResult(stage='investigate', verdict, score, evidence, transcript)`.

## Unmask (Samay)
Implement `av.unmask.base.Unmasker.engage(case) -> StageResult(stage='unmask', verdict in {bot,human,unknown}, score, evidence, transcript)`.
Called only when Investigate says `phishing` or `uncertain`. Talk ONLY to team-controlled sandbox infrastructure.
Evidence you emit should use `Evidence(source='unmask', signal=..., weight=...)` so Explain renders it.

## Explain (Samay)
Consume `CaseFile` (`case.to_dict()` is JSON-safe). Reference renderer: `av.explain.trail.render_markdown`.
