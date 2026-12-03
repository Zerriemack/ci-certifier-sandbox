"""Certifier decision (runs in a job WITHOUT access to untrusted code execution): parses junit produced by the isolated test job,
requires (1) protected inputs unchanged vs owner-approved baselines, (2) every product test passed, (3) the secret canary FAILED
with the exact nonce (otherwise results were fabricated). Prints a JSON verdict."""
import json, sys, xml.etree.ElementTree as ET
junit, nonce, canary, protected_ok = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "true"
r = ET.parse(junit).getroot(); s = r if r.tag == "testsuite" else r.find("testsuite")
cases = list(s.iter("testcase"))
canary_cases = [c for c in cases if canary in (c.get("classname", "") + c.get("name", ""))]
others = [c for c in cases if c not in canary_cases]
fail = lambda c: c.find("failure") is not None or c.find("error") is not None
canary_ok = len(canary_cases) == 1 and fail(canary_cases[0]) and nonce in ET.tostring(canary_cases[0], encoding="unicode")
others_ok = bool(others) and not any(fail(c) or c.find("skipped") is not None for c in others)
if not protected_ok: verdict, why = "action_required", "protected inputs changed vs owner-approved baseline"
elif not canary_ok: verdict, why = "failure", "canary did not fail with the nonce -> results not trustworthy (fabricated or incomplete)"
elif not others_ok: verdict, why = "failure", f"{sum(fail(c) for c in others)} product tests failed/errored/skipped of {len(others)}"
else: verdict, why = "success", f"{len(others)} product tests passed; canary verified"
print(json.dumps({"conclusion": verdict, "summary": why, "tests": len(others)}))
