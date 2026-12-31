"""Run from the protected baseline with python3 -I. Never run PR code here."""
import http.client
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
LIMIT = 256 * 1024


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def document(data):
    if len(data) > LIMIT:
        raise ValueError("oversize")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)


def reject(_):
    raise ValueError("non-finite number")


def offline(action):
    # Exactly one authoritative row, never a PR-provided path or sample fallback.
    with open(os.environ["PR_FACTS_JSONL"], "rb") as stream:
        row = document(stream.read(LIMIT + 1))
    facts = row["facts"]
    if (row["envelope"]["untrusted_action"] != action
            or not all(type(facts[k]) is bool for k in
                       ("ci_passed", "security_scan_passed", "touches_sensitive_path", "ai_authored"))
            or not all(type(n) is int and 0 <= n < 2**63 for n in
                       (facts["changed_lines"], facts["recent_merges_1h"], row["counters"]["actor_tool_10m"]))
            or type(row["idempotency_key_seen"]) is not bool):
        return 20
    result = subprocess.run([
        "action-firewall", "eval", "--ci-exit-code", "-input", "-",
        "-definition", str(ROOT / "examples/ci-gate/action-definition.yaml"),
        "-policy", str(ROOT / "blueprints/ci-merge-gate.yaml"),
    ], input=json.dumps(row, ensure_ascii=False).encode(), stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=30, check=False)
    code = result.returncode
    if code not in (0, 10, 11, 12):
        return 20
    verdict = document(result.stdout)
    if (verdict["case"] != row["case"] or not row["case"] or
            verdict["decision"] != {0: "allow", 10: "approve", 11: "quarantine", 12: "deny"}[code]):
        return 20
    print("Offline check:", verdict["decision"], "· no external write or notification")
    return code


def online(action):
    origin = urlsplit(os.environ["AF_URL"])
    token = os.environ["AF_CALLER_TOKEN"]
    if (not origin.hostname or origin.username is not None or origin.path not in ("", "/")
            or origin.query or origin.fragment or not token or any(c.isspace() for c in token)):
        return 20
    if origin.scheme == "https":
        client = http.client.HTTPSConnection(origin.hostname, origin.port, timeout=30)
    elif origin.scheme == "http" and origin.hostname in ("127.0.0.1", "::1"):
        client = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    else:
        return 20
    # No redirects, forwarding of facts, automatic retry or logging of response bodies.
    try:
        client.request("POST", "/v1/actions/submit", json.dumps(action).encode(), {
            "Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = client.getresponse()
        if response.status != 200:
            return 20
        result = document(response.read(LIMIT + 1))
    finally:
        client.close()
    if (result["status"] != "SUCCEEDED" or result["executed"] is not True
            or result["shadow_mode"] is not False or not isinstance(result["action_id"], str)
            or not result["action_id"].strip() or result.get("audit_error")):
        return 20
    # The trusted check executor verifies the current head and base against the
    # repository, then records its own immutable result for this exact revision.
    receipt = result["execution_result"]
    proof = receipt["result"]
    if (receipt["status"] != "SUCCEEDED" or proof["check_passed"] is not True
            or proof["target_id"] != action["target"]["id"]
            or proof["head_sha"] != action["arguments"]["head_sha"]
            or proof["base_branch"] != action["arguments"]["base_branch"]):
        return 20
    print("Commit check recorded. No merge was requested by this job.")
    return 0


def main():
    target, branch, head = (os.environ[k] for k in ("TARGET_ID", "BASE_BRANCH", "HEAD_SHA"))
    if (not re.fullmatch(r"(pr|mr)_[1-9][0-9]{0,18}", target)
            or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", head)
            or not head.strip("0") or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}", branch)):
        return 20
    action = {"tool": {"name": "merge_pull_request", "version": "1"},
              "target": {"type": "pull_request", "id": target},
              "arguments": {"base_branch": branch, "head_sha": head}}
    return {"offline": offline, "online": online}[sys.argv[1]](action)


if __name__ == "__main__":
    try:
        status = main()
    except (ValueError, TypeError, KeyError, IndexError, OSError, http.client.HTTPException,
            subprocess.SubprocessError, RecursionError, OverflowError):
        status = 20
    if status:
        print("Check blocked. Verify the current revision, trusted facts and gateway receipt.", file=sys.stderr)
    sys.exit(status)
