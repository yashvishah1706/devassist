"""Measure the three tools on test data. Writes results/eval.json.

1. Privacy guard: 2,000 lines with planted member data in varied formats and
   1,000 lines without any (with look-alikes such as version numbers, prices
   and record counts).
2. PR reviewer: 300 code changes, 150 clean (including safe look-alikes) and
   150 with one planted standards problem (6 kinds x 25).
3. Generated tests vs a hand-written smoke test on 14 planted bugs in the
   claims code (each bug is put in a copy of the code, one at a time).
4. Audit log: 50 random edits to a 500-entry log.
"""
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from devassist.audit import AuditLog
from devassist.phi import leaks, scrub
from devassist.review import check

ROOT = Path(__file__).parent
rng = random.Random(42)
FIRST = ["Maria", "James", "Aisha", "Wei", "Carlos", "Priya", "John", "Elena"]
LAST = ["Lopez", "Smith", "Khan", "Chen", "Novak", "Patel", "Brown", "Rossi"]


def phi_eval():
    def ssn(): return f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"
    def mid(): return "".join(rng.choice("ABCDEFGHJKMNPRSTUVWXYZ") for _ in range(3)) + str(rng.randint(10**8, 10**9 - 1))
    def dob(): return rng.choice([f"{rng.randint(1,12):02d}/{rng.randint(1,28):02d}/{rng.randint(1940,2015)}", f"{rng.randint(1940,2015)}-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}"])
    def phone(): return rng.choice([f"({rng.randint(200,989)}) {rng.randint(200,999)}-{rng.randint(1000,9999)}", f"{rng.randint(200,989)}-{rng.randint(200,999)}-{rng.randint(1000,9999)}"])
    def email(): return f"{rng.choice(FIRST).lower()}.{rng.choice(LAST).lower()}@example.com"
    def icd(): return rng.choice(["E11.9", "J45.909", "F32.1", "I10.0", "C50.911"])
    def claim(): return f"CLM-2026-{rng.randint(10**6, 10**7 - 1)}"
    def name(): return f"{rng.choice(FIRST)} {rng.choice(LAST)}"
    makers = {"SSN": ssn, "MEMBER_ID": mid, "DOB": dob, "PHONE": phone, "EMAIL": email, "ICD10": icd, "CLAIM_ID": claim, "NAME": name}
    templates = {"NAME": ['patient: {v} called about a denial', 'member="{v}" in the stack trace', 'subscriber = {v}']}
    found = total = 0
    missed = {}
    for i in range(2000):
        kind = list(makers)[i % len(makers)]
        v = makers[kind]()
        t = rng.choice(templates.get(kind, ["error for {v} in adjudication", "lookup({v}) returned 404", "{v} appears in claim notes", "retry for value {v}"]))
        line = t.format(v=v)
        s = scrub(line)
        total += 1
        if v not in s.text:
            found += 1
        else:
            missed[kind] = missed.get(kind, 0) + 1
    clean = ["version 3.12.1 released", "processed 1,204,553 claims in 4 batches", "copay $25.00 applied", "timeout after 30000 ms",
             "plan code PPO-500 updated", "build 2026.12.28 passed", "port 5432 refused", "ratio 0.875 over 365 days",
             "added 14 tests to tests/claims", "rate limit 1200/min reached", "member count 98213 for group 7781", "HTTP 503 from eligibility service"]
    false_flags = sum(1 for i in range(1000) if scrub(clean[i % len(clean)] + f" run {i}").found)
    restored = scrub("member: Maria Lopez SSN 123-45-6789 DOB 04/02/1981")
    roundtrip = restored.restore(restored.text) == "member: Maria Lopez SSN 123-45-6789 DOB 04/02/1981"
    r = {"lines_with_phi": total, "redacted": found, "missed_by_kind": missed, "clean_lines": 1000, "false_flags": false_flags, "restore_roundtrip": roundtrip}
    print(f"privacy guard: {found}/{total} redacted, {false_flags}/1000 clean lines flagged, missed {missed}", file=sys.stderr)
    return r


def diff(file, lines):
    body = "\n".join("+" + l for l in lines)
    return f"--- a/{file}\n+++ b/{file}\n@@ -1,0 +1,{len(lines)} @@\n{body}\n"


def review_eval():
    clean_snips = [
        ['log.info("processed %d claims for group %s", count, group_id)'],
        ['password = os.environ["DB_PASSWORD"]'],
        ['cur.execute("SELECT * FROM claims WHERE member_key = %s", (member_key,))'],
        ['resp = requests.get(url, timeout=10)'],
        ['except ValueError as e:', '    log.warning("bad amount: %s", e)', '    raise'],
        ['token = get_token()'],
        ['logger.debug("eligibility check took %.1f ms", ms)'],
        ['print(f"loaded {len(rows)} rows")'],
        ['api_key = settings.api_key  # from the vault'],
        ['cur.execute(QUERY, params)'],
    ]
    bad_snips = {
        "PHI_IN_LOG": ['log.info("denied claim for member_id=%s", member_id)', 'print(f"dob {member.dob} mismatch")', 'logger.error("diagnosis %s not covered", diagnosis_code)'],
        "HARDCODED_SECRET": ['password = "Summer2026!"', 'API_KEY = "sk_live_9a8b7c6d5e"', 'db_token = "eyJhbGciOiJIUzI1"'],
        "SQL_CONCAT": ['cur.execute(f"SELECT * FROM members WHERE id = {mid}")', 'cur.execute("DELETE FROM claims WHERE id = " + cid)', 'db.execute("UPDATE plans SET rate = %s" % rate)'],
        "TLS_OFF": ['resp = requests.post(url, json=body, verify=False)', 'ctx = ssl._create_unverified_context()'],
        "SWALLOWED_ERROR": ['except Exception: pass', 'except: pass'],
        "PHI_LITERAL": ['TEST_MEMBER = "MMO482910337"', 'fallback_ssn = "512-44-9031"'],
    }
    caught, missed, false_flags, wrong_kind = 0, {}, 0, 0
    files = ["claims/pricing.py", "claims/eligibility.py", "services/members.py", "jobs/nightly.py"]
    for i in range(150):
        d = diff(rng.choice(files), ["x = 1"] + clean_snips[i % len(clean_snips)])
        d += diff("tests/test_pricing.py", ["assert price(0) == 0"])
        if [f for f in check(d) if f.blocking]:
            false_flags += 1
    kinds = list(bad_snips)
    for i in range(150):
        kind = kinds[i % len(kinds)]
        d = diff(rng.choice(files), ["x = 1", rng.choice(bad_snips[kind]), "y = 2"])
        d += diff("tests/test_pricing.py", ["assert price(0) == 0"])
        codes = {f.code for f in check(d) if f.blocking}
        if kind in codes:
            caught += 1
        else:
            missed[kind] = missed.get(kind, 0) + 1
        wrong_kind += len(codes - {kind})
    print(f"reviewer: {caught}/150 planted problems caught, {false_flags}/150 clean changes blocked, missed {missed}", file=sys.stderr)
    return {"planted": 150, "caught": caught, "missed": missed, "clean_changes": 150, "clean_blocked": false_flags, "extra_codes_on_bad": wrong_kind}


MUTANTS = [
    ("allowed rounds wrong", "allowed = billed * allowed_pct // 100", "allowed = (billed * allowed_pct + 99) // 100"),
    ("deductible not capped by allowed", "deductible_used = min(deductible_left, allowed)", "deductible_used = deductible_left"),
    ("copay ignores remaining", "copay_part = min(copay, remaining)", "copay_part = copay"),
    ("coinsurance on allowed not remainder", "coins = remaining * coinsurance_pct // 100", "coins = allowed * coinsurance_pct // 100"),
    ("out-of-pocket cap removed", "member = min(member, oop_left)", "member = member"),
    ("cap off by one", "member = min(member, oop_left)", "member = min(member, oop_left + 1)"),
    ("plan pays allowed", '"plan_pays": allowed - member', '"plan_pays": allowed'),
    ("deductible counted twice", "member = deductible_used + copay_part + coins", "member = 2 * deductible_used + copay_part + coins"),
    ("copay skipped", "remaining -= copay_part", "remaining -= 0"),
    ("member pays nothing", '"member_pays": member', '"member_pays": 0'),
    ("cobra covers vision", 'return claim_type != "vision"', "return True"),
    ("run-out 31 days", "return days_since_termination <= 30", "return days_since_termination <= 31"),
    ("terminated always covered", "return days_since_termination <= 30", "return True"),
    ("active not covered", 'if member_status == "active":\n        return True', 'if member_status == "active":\n        return False'),
]

HAND_TEST = '''
from claims.adjudicate import adjudicate, eligible
def test_smoke():
    out = adjudicate(10000, 80, 0, 2000, 20, 100000)
    assert out["allowed"] == 8000 and out["plan_pays"] + out["member_pays"] == 8000
    assert eligible("active", 0, "medical")
'''


def mutation_eval():
    res = {"generated": 0, "hand_written": 0, "mutants": len(MUTANTS), "survived_generated": []}
    for name, old, new in MUTANTS:
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(ROOT / "claims", Path(d) / "claims")
            shutil.copytree(ROOT / "tests" / "generated", Path(d) / "gen")
            (Path(d) / "hand").mkdir()
            (Path(d) / "hand" / "test_hand.py").write_text(HAND_TEST)
            src = (Path(d) / "claims" / "adjudicate.py").read_text()
            assert src.count(old) == 1, name
            (Path(d) / "claims" / "adjudicate.py").write_text(src.replace(old, new))
            for suite, key in (("gen", "generated"), ("hand", "hand_written")):
                r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", suite], cwd=d, capture_output=True)
                if r.returncode != 0:
                    res[key] += 1
                elif key == "generated":
                    res["survived_generated"].append(name)
    print(f"tests: generated caught {res['generated']}/{len(MUTANTS)} planted bugs, hand-written smoke test {res['hand_written']}/{len(MUTANTS)}", file=sys.stderr)
    return res


def audit_eval():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "a.jsonl"
        log = AuditLog(p)
        for i in range(500):
            log.record(purpose="pr_review", n=i)
        good = AuditLog.verify(p)[0]
        lines = p.read_text().splitlines()
        detected = 0
        for t in range(50):
            bad = list(lines)
            i = rng.randrange(len(bad))
            e = json.loads(bad[i])
            if t % 2:
                e["n"] = -1
                bad[i] = json.dumps(e, sort_keys=True)
            else:
                del bad[i]
            p.write_text("\n".join(bad) + "\n")
            detected += not AuditLog.verify(p)[0]
    print(f"audit: intact log verified={good}; {detected}/50 edits or deletions detected", file=sys.stderr)
    return {"intact_verified": good, "tampers": 50, "detected": detected}


if __name__ == "__main__":
    out = {"privacy_guard": phi_eval(), "pr_review": review_eval(), "generated_tests": mutation_eval(), "audit": audit_eval()}
    Path("results").mkdir(exist_ok=True)
    Path("results/eval.json").write_text(json.dumps(out, indent=1))
