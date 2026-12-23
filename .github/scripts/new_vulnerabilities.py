"""Fails if the second OSV-Scanner report has a vulnerability that the first one does not."""
import json
import sys


def findings(path):
    with open(path) as handle:
        report = json.load(handle)
    return {(p["package"]["name"], v["id"]): p["package"]["version"]
            for result in report["results"] for p in result["packages"] for v in p.get("vulnerabilities", [])}


base, head = findings(sys.argv[1]), findings(sys.argv[2])
new = sorted(set(head) - set(base))
print(f"Already on the target branch: {len(base)}. In this pull request: {len(head)}. New: {len(new)}.")
for name, vulnerability in new:
    print(f"  {name} {head[(name, vulnerability)]}: https://osv.dev/vulnerability/{vulnerability}")
sys.exit(1 if new else 0)
