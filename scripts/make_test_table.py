"""Generate the 'test plan' table required by the report format (Test Case No, Description, Input, Desired Output, Result).
   python scripts/make_test_table.py > docs/TEST_TABLE.md"""
import pathlib, subprocess, sys, xml.etree.ElementTree as ET
root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src")); sys.path.insert(0, str(root))
subprocess.run([sys.executable, "-m", "pytest", "-q", "--junitxml=/tmp/av_junit.xml"], cwd=root, capture_output=True)
res = {}
for tc in ET.parse("/tmp/av_junit.xml").getroot().iter("testcase"):
    res[tc.get("name")] = "FAIL" if tc.find("failure") is not None or tc.find("error") is not None else "PASS"
from tests.test_tools import CASES
print("| Test Case No | Description | Input | Desired Output | Result |\n|---|---|---|---|---|")
for tcid, desc, raw, sig in CASES:
    print(f"| {tcid} | {desc} | synthetic email fixture ({tcid}) | evidence signal `{sig}` is produced | {res.get(f'test_signal_fires[{tcid}]', '?')} |")
others = [n for n in res if not n.startswith("test_signal_fires")]
for i, n in enumerate(sorted(others), len(CASES) + 1):
    print(f"| TC{i:02d} | {n.replace('test_', '').replace('_', ' ')} | see tests/ | assertion holds | {res[n]} |")
print(f"\nTotal: {sum(v=='PASS' for v in res.values())}/{len(res)} passed")
