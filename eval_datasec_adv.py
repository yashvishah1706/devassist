"""Evaluate the advanced DataTrace features. Writes results/datasec_advanced.json.

1. Code tracing: 400 generated Python service files. Each has one planted leak
   (log, print, HTTP response, third-party analytics; direct, via variables,
   f-strings, format(), or through a helper function) or one safe look-alike
   (hashed, masked, a count or a flag about the field, a non-sensitive field).
2. Runtime guard: 100,000 writes, a share carrying sensitive columns toward
   dashboards, logs and partner exports; blocked/allowed and time per check.
3. Auto-fix: rewrite every leaking job found in a 2,000-source estate, re-scan.
4. Scale: full trace of a 20,000-source estate on 1 vs 2 worker processes,
   then a re-trace after 1% of jobs change.
"""
import json
import random
import time
from pathlib import Path

from devassist.codetrace import scan_source
from devassist.datasec import Tracer, scan
from devassist.policy import Guard, PolicyViolation, fix_sql
from eval_datasec import estate

LEAKS = [
    ("log_direct", 'logger.info("signup %s", user.email)'),
    ("print_fstring", 'print(f"calling {customer.phone_number}")'),
    ("var_chain", 'contact = user.email\n    msg = "to: " + contact\n    log.warning(msg)'),
    ("format_call", 'line = "dob={}".format(row["dob"])\n    logging.debug(line)'),
    ("http_dict", 'return {"id": user.id, "email": user.email}'),
    ("http_jsonify", 'return jsonify(ssn=record["ssn"])'),
    ("third_party", 'analytics_client.track("login", ip=req.ip_address)'),
    ("helper", 'audit(user.email)'),
]
SAFE = [
    ("hashed", 'logger.info("signup %s", hash_value(user.email))'),
    ("masked", 'print(f"calling {mask(customer.phone_number)}")'),
    ("count", 'logger.info("emails sent %d", stats.email_count)'),
    ("flag", 'log.info("verified=%s", user.email_verified)'),
    ("plain", 'logger.info("plan %s", user.plan)'),
    ("overwritten", 'contact = user.email\n    contact = "redacted"\n    log.warning(contact)'),
    ("http_safe", 'return {"id": user.id, "plan": user.plan}'),
    ("helper_safe", 'audit(user.plan)'),
]
HELPER = '\n\ndef audit(value):\n    logger.info("audit %s", value)\n'


def code_eval():
    rng = random.Random(3)
    found = missed = false = 0
    by_kind = {}
    for i in range(400):
        leak = i % 2 == 0
        kind, body = rng.choice(LEAKS if leak else SAFE)
        src = f"import logging\nlogger = logging.getLogger(__name__)\n\ndef handler_{i}(user, customer, row, record, req, stats):\n    x = {i}\n    {body}\n" + HELPER
        hits = scan_source(src, f"svc_{i}.py")
        if leak:
            ok = bool(hits)
            found += ok
            missed += not ok
            by_kind.setdefault(kind, [0, 0])
            by_kind[kind][0] += ok
            by_kind[kind][1] += 1
        else:
            false += bool(hits)
            if hits:
                by_kind.setdefault("FALSE:" + kind, [0, 0])
                by_kind["FALSE:" + kind][0] += 1
    return {"files_with_leak": 200, "found": found, "missed": missed, "safe_files": 200, "false_reports": false, "by_kind": by_kind}


def guard_eval():
    rng = random.Random(4)
    sinks = {"wh": "warehouse", "dash": "public_dashboard", "app_log": "log", "partner": "partner_export"}
    labels = {"users.email": "EMAIL", "users.ssn": "SSN", "users.ip": "IPV4"}
    g = Guard(sinks, labels)
    planted = blocked_right = wrong = 0
    t = time.perf_counter()
    for i in range(100_000):
        table = rng.choice(list(sinks))
        cols = {"id": i, "plan": "pro"}
        lin = {}
        if rng.random() < 0.2:
            c = rng.choice(["email", "ssn", "ip"])
            cols["out"] = "value"
            lin["out"] = f"users.{c}"
        should_block = bool(lin) and sinks[table] != "warehouse"
        planted += should_block
        try:
            g.check(table, cols, lin)
            wrong += should_block
        except PolicyViolation:
            blocked_right += should_block
            wrong += not should_block
    us = (time.perf_counter() - t) / 100_000 * 1e6
    return {"writes": 100_000, "should_block": planted, "blocked_correctly": blocked_right, "wrong_decisions": wrong, "microseconds_per_check": round(us, 2)}


def autofix_eval():
    tables, jobs, truth, safe = estate(1, 2000)
    before = scan(tables, jobs)
    leaks_by_job = {}
    for e in before.exposures:
        leaks_by_job.setdefault(e.jobs[-1], set()).add(e.column.split(".", 1)[1])
    fixed = dict(jobs)
    for j, outs in leaks_by_job.items():
        fixed[j] = fix_sql(jobs[j], outs)
    after = scan(tables, fixed)
    return {"exposures_before": len(before.exposures), "jobs_rewritten": len(leaks_by_job), "exposures_after": len(after.exposures),
            "score_before": round(before.score, 3), "score_after": round(after.score, 3), "unparsed_after": len(after.unparsed_jobs),
            "example_fix": fixed[sorted(leaks_by_job)[0]][:300]}


def scale_eval():
    tables, jobs, truth, _ = estate(2, 20000)
    res = {"jobs": len(jobs)}
    for w in (1, 2):
        tr = Tracer()
        t = time.time()
        tr.update(jobs, workers=w)
        rep = tr.report(tables)
        res[f"full_trace_seconds_{w}_worker"] = round(time.time() - t, 1)
        res[f"found_{w}_worker"] = len([e for e in rep.exposures if e.column in truth])
    rng = random.Random(5)
    changed = rng.sample(sorted(jobs), len(jobs) // 100)
    for j in changed:
        jobs[j] = jobs[j].replace(" AS p", " AS p ", 1)  # a real edit would change logic; any text change forces a re-parse
    t = time.time()
    n = tr.update(jobs, workers=2)
    tr.report(tables)
    res.update({"changed_jobs": len(changed), "reparsed": n, "incremental_seconds": round(time.time() - t, 1)})
    return res


if __name__ == "__main__":
    out = {"code_tracing": code_eval(), "runtime_guard": guard_eval(), "auto_fix": autofix_eval(), "scale": scale_eval()}
    Path("results").mkdir(exist_ok=True)
    Path("results/datasec_advanced.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
