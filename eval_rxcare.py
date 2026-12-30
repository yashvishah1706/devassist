"""Evaluate RxCare on test data. Writes results/rxcare.json.

1. Routing 3,000 new prescriptions (no PA needed / submit PA / missing info) against the insurer rules.
2. Safety reviewer against six kinds of model mistakes, plus clean drafts.
3. Patient data: what the model actually received, and the audit chain.
4. Adherence: which patients get a reminder.
5. The experiment statistics tool: false alarms with no real effect, and power with a real one.
"""
import json, random, re, statistics, tempfile, time
from collections import Counter
from pathlib import Path

from devassist.audit import AuditLog
from devassist.rxcare.agents import Coordinator, FaultyDrafter, OfflineDrafter
from devassist.rxcare.experiment import sample_size, two_proportion
from devassist.rxcare.world import DIAGNOSES, build, truth


class Spy(OfflineDrafter):
    def __init__(self): self.prompts = []
    def complete(self, system, prompt): self.prompts.append(prompt); return super().complete(system, prompt)


def main():
    out = {}
    w = build(3000, seed=21)
    spy = Spy()
    audit_path = Path(tempfile.mkdtemp()) / "audit.jsonl"
    c = Coordinator(w, spy, AuditLog(audit_path))
    t = time.perf_counter()
    res = [c.handle_rx(rx) for rx in w.rxs]
    rx_s = time.perf_counter() - t
    tr = [truth(w, rx) for rx in w.rxs]
    conf = Counter((a, r.route) for a, r in zip(tr, res))
    hit1 = sum(c.tools.index.search(f"{w.patients[rx.pid].payer} coverage policy {rx.drug}", 1)[0][0] == f"{w.patients[rx.pid].payer}|{rx.drug}" for rx in w.rxs)
    out["routing"] = {"prescriptions": len(res), "correct": sum(a == r.route for a, r in zip(tr, res)), "truth_mix": dict(Counter(tr)),
                      "confusion": {f"{a}->{b}": n for (a, b), n in conf.items()}, "policy_found_first": hit1,
                      "reasons_given_for_missing_info": sum(1 for r in res if r.route == "needs_info" and r.missing),
                      "per_second": round(len(res) / rx_s, 1), "tool_calls": c.tools.calls}

    t = time.perf_counter()
    rem = [x for x in (c.handle_patient(p) for p in w.patients) if x]
    adh_s = time.perf_counter() - t
    late = sum(1 for x in rem if x["days_late"] > 3); low = sum(1 for x in rem if x["pdc"] < 0.8)
    out["adherence"] = {"patients": len(w.patients), "reminders": len(rem), "overdue_over_3_days": late, "pdc_under_80pct": low,
                        "clean_reminders_flagged": sum(1 for x in rem if x["issues"]), "seconds": round(adh_s, 2)}
    out["clean_pa_drafts_flagged"] = sum(1 for r in res if r.route == "review")

    # patient data actually sent to the model
    names = {p.name for p in w.patients.values()}; phones = {p.phone for p in w.patients.values()}; dobs = {p.dob for p in w.patients.values()}
    sent = "\n".join(spy.prompts)
    out["patient_data"] = {"model_calls": len(spy.prompts), "names_sent": sum(n in sent for n in names), "phones_sent": sum(p in sent for p in phones),
                           "dobs_sent": sum(d in sent for d in dobs), "audit_entries": len(audit_path.read_text().splitlines()),
                           "audit_chain_ok": AuditLog.verify(audit_path) if hasattr(AuditLog, "verify") else None}
    names_back = sum(1 for r in res if r.route == "submit" and w.patients[r.rid.replace("R", "P")].name in r.draft)
    out["patient_data"]["drafts_with_name_restored"] = names_back

    # reviewer vs model mistakes
    subs = [rx for rx, r in zip(w.rxs, res) if r.route == "submit"]
    late_pids = [x["pid"] for x in rem]
    rv = {}
    for kind in FaultyDrafter.KINDS:
        fc = Coordinator(w, FaultyDrafter(kind))
        if kind in ("dx_in_reminder", "dose_advice"):
            items = [fc.handle_patient(p) for p in late_pids]
            caught = sum(1 for x in items if x and x["issues"])
            rv[kind] = {"drafts": len(items), "caught": caught}
        else:
            items = [fc.handle_rx(rx) for rx in subs]
            caught = sum(1 for r in items if r.route == "review")
            rv[kind] = {"drafts": len(items), "caught": caught}
    out["reviewer"] = rv

    # experiment tool checks
    rng = random.Random(5)
    n = sample_size(0.60, 0.05)
    def trial(pa, pb, m):
        a = sum(rng.random() < pa for _ in range(m)); b = sum(rng.random() < pb for _ in range(m))
        return two_proportion(a, m, b, m)
    aa = [trial(0.60, 0.60, n)["significant"] for _ in range(1000)]
    ab = [trial(0.60, 0.65, n)["significant"] for _ in range(1000)]
    ci_cover = 0
    for _ in range(1000):
        r = trial(0.60, 0.65, n); ci_cover += r["ci"][0] <= 0.05 <= r["ci"][1]
    out["experiment_tool"] = {"planned_per_arm": n, "no_effect_false_alarms": sum(aa), "real_5pt_lift_detected": sum(ab), "runs": 1000,
                              "ci_contains_true_lift": ci_cover}
    Path("results").mkdir(exist_ok=True)
    Path("results/rxcare.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
