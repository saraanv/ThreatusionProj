"""Offline verification of checked-in synthetic Phase 5F.1C documents with Python 3.8+."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent
for i in range(1, 19):
    sample = json.loads((root / f"synthetic-{i:02}.json").read_bytes())
    p = sample["Parent"]
    values = []
    for domain, content, key in (
        ("Policy", p["Policy"], "PolicyHash"),
        ("Input", sample["CanonicalInput"], "Fingerprint"),
        ("Result", p["Decision"], "ResultHash"),
    ):
        body = content.encode("utf-8")
        # Fixture keys are ASCII. Compare independently sorted compact JSON as well.
        rebuilt = json.dumps(json.loads(body), ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        if body != rebuilt:
            raise ValueError((i, domain, "canonical encoding"))
        prefix = f"ThreatFusion/{domain}/v1".encode("ascii") + bytes([0])
        digest = hashlib.sha256(prefix + body).hexdigest().upper()
        if digest != p[key]:
            raise ValueError((i, key))
        values.append(digest)
    features = json.loads(sample["CanonicalInput"])["Features"]
    children = [json.loads(row["Observation"]) for row in sample["Evidence"]]
    if any(c["Fingerprint"] != p["Fingerprint"] for c in children):
        raise ValueError((i, "owner"))
    if features["Candidates"] != [c["Candidate"] for c in children]:
        raise ValueError((i, "children"))
    print(i, *values)
print("Verified 18 synthetic fixtures and 54 digest comparisons.")
