"""Evaluate data tracing and exposure detection on a generated data estate.

Each estate has raw source tables (some with personal data), warehouse
tables built by 1-3 hops of SQL jobs, and risky sinks (public dashboards,
log tables, partner exports). Planted flows:
  - raw copies of sensitive columns into a risky sink   -> must be reported, with the right path
  - hashed/masked copies into a risky sink               -> must NOT be reported (protected)
  - COUNT(...) of a sensitive column into a risky sink   -> must NOT be reported
  - non-sensitive columns into risky sinks               -> must NOT be reported
Writes results/datasec_eval.json.
"""
import json
import random
import sys
import time
from pathlib import Path

from devassist.datasec import classify_column, scan

FIRST = ["maria", "james", "aisha", "wei", "carlos", "priya", "john", "elena"]


def values(kind, rng, n=20):
    gen = {
        "email": lambda: f"{rng.choice(FIRST)}{rng.randint(1, 999)}@example.com",
        "phone": lambda: f"({rng.randint(200, 989)}) {rng.randint(200, 999)}-{rng.randint(1000, 9999)}",
        "ssn": lambda: f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}",
        "dob": lambda: f"{rng.randint(1950, 2008)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
        "ip": lambda: f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
        "count": lambda: str(rng.randint(0, 5000)),
        "country": lambda: rng.choice(["US", "IN", "BR", "DE"]),
        "status": lambda: rng.choice(["active", "paused", "closed"]),
        "amount": lambda: f"{rng.randint(1, 900)}.{rng.randint(0, 99):02d}",
        "version": lambda: f"{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 99)}",
    }
    return [gen[kind]() for _ in range(n)]


SENSITIVE = ["email", "phone", "ssn", "dob", "ip"]
PLAIN = ["count", "country", "status", "amount", "version"]


def estate(seed, n_sources):
    rng = random.Random(seed)
    tables, jobs, truth_exposed, truth_safe = {}, {}, {}, set()
    for s in range(n_sources):
        cols = {"id": [str(i) for i in range(20)]}
        kinds = {}
        for k in rng.sample(SENSITIVE, 2) + rng.sample(PLAIN, 2):
            name = f"{k}_{rng.randint(1, 9)}" if rng.random() < 0.5 else f"c{rng.randint(100, 999)}"  # half the columns have unhelpful names
            cols[name] = values(k, rng)
            kinds[name] = k
        src = f"raw_{s}"
        tables[src] = {"sink": "source", "columns": cols}
        # chain of 1-3 warehouse hops, then a risky sink
        chain_len = rng.randint(1, 3)
        prev, prev_cols = src, dict(kinds)
        hop_path = {c: [f"{src}.{c}"] for c in kinds}
        for h in range(chain_len):
            t = f"wh_{s}_{h}"
            sel, new_cols, new_path = [], {}, {}
            for c, k in prev_cols.items():
                sel.append(f"p.{c} AS {c}")
                new_cols[c] = k
                new_path[c] = hop_path[c] + [f"{t}.{c}"]
            jobs[f"job_{s}_{h}"] = f"INSERT INTO {t} SELECT p.id AS id, {', '.join(sel)} FROM {prev} AS p JOIN dim_country AS d ON p.id = d.id"
            tables[t] = {"sink": "warehouse", "columns": {c: [] for c in new_cols}}
            prev, prev_cols, hop_path = t, new_cols, new_path
        sink = f"sink_{s}"
        sink_kind = rng.choice(["public_dashboard", "log", "partner_export"])
        sel = []
        for c, k in prev_cols.items():
            treat = rng.choice(["raw", "hash", "count"]) if k in SENSITIVE else "raw"
            if treat == "raw":
                sel.append(f"p.{c} AS out_{c}")
                if k in SENSITIVE:
                    truth_exposed[f"{sink}.out_{c}"] = hop_path[c] + [f"{sink}.out_{c}"]
            elif treat == "hash":
                sel.append(f"sha2(p.{c}, 256) AS out_{c}")
                truth_safe.add(f"{sink}.out_{c}")
            else:
                sel.append(f"COUNT(p.{c}) AS out_{c}")
                truth_safe.add(f"{sink}.out_{c}")
        jobs[f"job_{s}_sink"] = f"INSERT INTO {sink} SELECT p.id AS id, {', '.join(sel)} FROM {prev} AS p GROUP BY p.id"
        tables[sink] = {"sink": sink_kind, "columns": {}}
    tables["dim_country"] = {"sink": "warehouse", "columns": {"id": [], "name": values("country", rng)}}
    return tables, jobs, truth_exposed, truth_safe


def run(seed, n):
    tables, jobs, truth, safe = estate(seed, n)
    t = time.time()
    rep = scan(tables, jobs)
    secs = time.time() - t
    found = {e.column: e for e in rep.exposures}
    tp = sum(1 for c in truth if c in found)
    fp = sum(1 for c in found if c not in truth)
    right_path = sum(1 for c, p in truth.items() if c in found and found[c].path == p)
    safe_flagged = sum(1 for c in safe if c in found)
    return {"source_tables": n, "tables": len(tables), "jobs": len(jobs), "lineage_edges": rep.edges,
            "planted_exposures": len(truth), "found": tp, "false_reports": fp, "exact_path": right_path,
            "protected_or_aggregated_flows": len(safe), "protected_wrongly_reported": safe_flagged,
            "unparsed_jobs": len(rep.unparsed_jobs), "score": round(rep.score, 3), "seconds": round(secs, 2)}


def classifier_check():
    rng = random.Random(9)
    right = wrong_plain = 0
    for k in SENSITIVE:
        for _ in range(100):
            right += classify_column(f"c{rng.randint(100, 999)}", values(k, rng)) is not None
    for k in PLAIN:
        for _ in range(100):
            wrong_plain += classify_column(f"c{rng.randint(100, 999)}", values(k, rng)) is not None
    return {"sensitive_columns": 500, "found_from_values_alone": right, "plain_columns": 500, "plain_flagged": wrong_plain}


if __name__ == "__main__":
    out = {"classifier": classifier_check(), "estate_2k": run(1, 2000), "estate_20k": run(2, 20000)}
    Path("results").mkdir(exist_ok=True)
    Path("results/datasec_eval.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
