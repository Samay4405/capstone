"""Offline evaluation of the Investigate evidence tools on real corpora.
   python scripts/eval_investigate.py --phish data/raw/nazario/phishing-2025.mbox --ham data/raw/spamassassin/easy_ham

HONEST LIMITS (printed in the report): the available legitimate mail (SpamAssassin, 2002) has NO SPF/DKIM/DMARC headers, so
header tools abstain on it and specificity here is optimistic; calibrate weights on modern legitimate mail before claiming numbers."""
from __future__ import annotations
import argparse, collections, email, json, mailbox, pathlib, random, sys
from email import policy
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from av.investigate.debate import DebateInvestigator
from av.investigate.evidence import collect_evidence, risk_score, verdict_from_risk
from av.investigate.extract import parse_message
from av.llm import OfflineClient


def load_mbox(p):
    return [parse_message(m) for m in mailbox.mbox(p, factory=lambda f: email.message_from_binary_file(f, policy=policy.default))]


def load_dir(d, n, seed=0):
    files = sorted(pathlib.Path(d).glob("*")); random.Random(seed).shuffle(files)
    return [parse_message(email.message_from_binary_file(open(f, "rb"), policy=policy.default)) for f in files[:n]]


def stats(P, disabled=None):
    vs, sig = collections.Counter(), collections.Counter()
    for p in P:
        ev = collect_evidence(p, None, disabled)
        vs[verdict_from_risk(risk_score(ev))] += 1
        for s in {e.signal for e in ev if e.available and e.weight != 0}:
            sig[s] += 1
    return vs, sig


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phish", required=True); ap.add_argument("--ham", required=True); ap.add_argument("--ham-n", type=int, default=1500)
    a = ap.parse_args()
    ph = load_mbox(a.phish)
    hm = load_mbox(a.ham)[: a.ham_n] if pathlib.Path(a.ham).is_file() else load_dir(a.ham, a.ham_n)   # --ham may be a directory OR an .mbox (e.g. Google Takeout)
    print(f"phishing n={len(ph)}  legit n={len(hm)}\n")
    print("## Verdict rates (offline evidence only)")
    for name, dis in (("all tools", None), ("headers only", {"lexical"}), ("lexical only", {"headers"})):
        vp, _ = stats(ph, dis); vh, _ = stats(hm, dis)
        print(f"{name:13s} phishing: " + ", ".join(f"{k} {vp[k]/len(ph):.2f}" for k in ("phishing", "uncertain", "legitimate")) +
              " | legit: " + ", ".join(f"{k} {vh[k]/len(hm):.2f}" for k in ("phishing", "uncertain", "legitimate")))
    _, sp = stats(ph); _, sh = stats(hm)
    print("\n## Signal prevalence (share of messages where the signal fired)\n| signal | phishing 2025 | legit (2002) |\n|---|---|---|")
    for s, c in sorted(sp.items(), key=lambda kv: -kv[1]):
        print(f"| {s} | {c/len(ph):.2f} | {sh.get(s,0)/len(hm):.2f} |")
    inv = DebateInvestigator(OfflineClient())
    tr = collections.Counter(inv.investigate(p).transcript[-1]["source"] for p in ph[:50])
    print("\njudge sources on 50 phishing:", dict(tr))


if __name__ == "__main__":
    main()
