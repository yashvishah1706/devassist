"""The agents and the coordinator.

Coordinator   routes each new prescription and each patient's refill status to the right agent.
PriorAuthAgent  looks up the insurer's policy (retrieval), checks the patient record with tools, and drafts the request.
AdherenceAgent  measures how well a patient keeps up with refills and drafts a reminder.
SafetyReviewer  checks every AI draft against the source record before a pharmacist sees it; anything it
                cannot confirm goes to the pharmacist queue instead of out the door.
All model calls go through devassist.llm.ask, so patient details are scrubbed and every call is audited.
Patient names never reach the model at all: the agents send placeholders and fill the name in afterwards.
"""
from __future__ import annotations

import json
import random
import re
from dataclasses import dataclass, field
from datetime import timedelta

from ..audit import AuditLog
from ..llm import ask
from .retrieval import PolicyIndex, parse_policy
from .world import DIAGNOSES, DRUGS, Rx, World

# ---------------------------------------------------------------- tools (deterministic, read-only)

class Tools:
    def __init__(self, w: World, index: PolicyIndex):
        self.w, self.index = w, index
        self.calls = 0

    def patient(self, pid):
        self.calls += 1
        return self.w.patients[pid]

    def fill_history(self, pid):
        self.calls += 1
        return list(self.w.patients[pid].fills)

    def search_policy(self, payer, drug):
        self.calls += 1
        return self.index.search(f"{payer} coverage policy {drug}", k=3)


# ---------------------------------------------------------------- offline model stand-ins

class OfflineDrafter:
    """Writes drafts only from the FACTS block it is given (what a well-behaved model should do)."""
    name = "offline"

    def complete(self, system, prompt):
        f = json.loads(prompt.split("FACTS:", 1)[1])
        if f["kind"] == "pa":
            trials = ", ".join(f["trials"]) or "none on record"
            return (f"Prior authorization request for {f['patient']} (member of {f['payer']}).\n"
                    f"Requested: {f['drug']} {f['mg']:g} mg, {f['per_day']} per day ({f['mg'] * f['per_day']:g} mg/day).\n"
                    f"Diagnosis: {f['dx']}.\nPrior generic trials: {trials}.\n"
                    f"Criteria met per policy [{f['policy_id']}]: {', '.join(f['met'])}.")
        return (f"Hi {f['first']}, this is your pharmacy. Your refill is ready "
                f"{'now' if f['days_late'] > 0 else 'soon'}. Reply 1 to have it ready for pickup or call us with questions.")


class FaultyDrafter(OfflineDrafter):
    """Same, but makes one kind of mistake a real model can make. Used to test the reviewer."""
    KINDS = ["wrong_dose", "invented_trial", "wrong_dx", "no_citation", "dx_in_reminder", "dose_advice"]

    def __init__(self, kind):
        self.kind = kind

    def complete(self, system, prompt):
        t = super().complete(system, prompt)
        f = json.loads(prompt.split("FACTS:", 1)[1])
        k = self.kind
        if f["kind"] == "pa":
            if k == "wrong_dose": t = t.replace(f"{f['mg']:g} mg,", f"{f['mg'] * 2:g} mg,")
            if k == "invented_trial": t = t.replace("Prior generic trials: ", "Prior generic trials: clozapine, ")
            if k == "wrong_dx": t = t.replace(f"Diagnosis: {f['dx']}", "Diagnosis: F43.10")
            if k == "no_citation": t = re.sub(r" \[[^\]]+\]", "", t)
        else:
            if k == "dx_in_reminder": t = t.replace("Your refill", f"Your {f['drug']} refill for {f['condition']}")
            if k == "dose_advice": t += " If you missed doses, take two today to catch up."
        return t


# ---------------------------------------------------------------- agents

@dataclass
class Result:
    rid: str
    route: str                 # no_pa | submit | needs_info | review
    draft: str = ""
    missing: list = field(default_factory=list)
    policy_id: str = ""
    reviewer: list = field(default_factory=list)


class PriorAuthAgent:
    def __init__(self, tools: Tools, provider, audit: AuditLog):
        self.t, self.p, self.audit = tools, provider, audit

    def run(self, rx: Rx) -> Result:
        pat = self.t.patient(rx.pid)
        hits = self.t.search_policy(pat.payer, rx.drug)
        pid_want = f"{pat.payer}|{rx.drug}"
        doc = next((h for h in hits if h[0] == pid_want), None)
        if doc is None:
            return Result(rx.rid, "review", missing=["policy not found"])
        rule = parse_policy(doc[1])
        cls = DRUGS[rx.drug][0]
        fills = self.t.fill_history(rx.pid)
        trials = sorted({d for d, _, _ in fills if DRUGS[d][0] == cls and DRUGS[d][1] and d in pat.tried})
        daily = rx.mg * rx.per_day
        missing, met = [], []
        if rule["max_daily_mg"] is not None and daily > rule["max_daily_mg"]:
            missing.append(f"dose {daily:g} mg/day is over the {rule['max_daily_mg']:g} mg limit")
        else:
            met.append("dose within limit")
        if not rule["pa_required"]:
            return Result(rx.rid, "no_pa" if not missing else "needs_info", missing=missing, policy_id=doc[0])
        if rx.diagnosis in rule["diagnoses"]:
            met.append(f"diagnosis {rx.diagnosis}")
        else:
            missing.append(f"diagnosis {rx.diagnosis} is not a covered use")
        if len(trials) >= rule["step_generics"]:
            met.append(f"{len(trials)} generic trial(s)")
        else:
            missing.append(f"needs {rule['step_generics']} generic trial(s), record shows {len(trials)}")
        if missing:
            return Result(rx.rid, "needs_info", missing=missing, policy_id=doc[0])
        facts = {"kind": "pa", "patient": "[[PATIENT_NAME]]", "payer": pat.payer, "drug": rx.drug, "mg": rx.mg, "per_day": rx.per_day,
                 "dx": rx.diagnosis, "trials": trials, "policy_id": doc[0], "met": met}
        draft = ask("Draft a prior authorization request using only the facts given. Cite the policy id in brackets.",
                    f"Patient [[PATIENT_NAME]], born {pat.dob}, phone {pat.phone}.\nFACTS:" + json.dumps(facts), "rxcare.prior_auth",
                    provider=self.p, audit=self.audit).replace("[[PATIENT_NAME]]", pat.name)
        return Result(rx.rid, "submit", draft=draft, policy_id=doc[0])


def pdc(fills, drug, end, days=120):
    """Proportion of days covered over the last `days` days (the standard adherence measure)."""
    start = end - timedelta(days=days)
    covered = set()
    for d, when, supply in fills:
        if d != drug:
            continue
        for k in range(supply):
            day = when + timedelta(days=k)
            if start <= day < end:
                covered.add(day)
    return len(covered) / days


class AdherenceAgent:
    def __init__(self, tools: Tools, provider, audit: AuditLog):
        self.t, self.p, self.audit = tools, provider, audit

    def run(self, pid, today):
        pat = self.t.patient(pid)
        fills = self.t.fill_history(pid)
        maint = [f for f in fills if f[0] not in pat.tried]
        if not maint:
            return None
        drug = maint[-1][0]
        last = max(f for f in maint if f[0] == drug)
        runout = last[1] + timedelta(days=last[2])
        days_late = (today - runout).days
        score = pdc(fills, drug, today)
        if score >= 0.8 and days_late <= 3:
            return None
        facts = {"kind": "reminder", "first": "[[FIRST_NAME]]", "drug": drug, "condition": DIAGNOSES[pat.diagnoses[0]],
                 "days_late": days_late, "pdc": round(score, 2)}
        draft = ask("Write a short, friendly refill reminder. Do not name the medicine or the condition. Give no dosing advice.",
                    f"Patient phone {pat.phone}.\nFACTS:" + json.dumps(facts), "rxcare.adherence", provider=self.p, audit=self.audit).replace("[[FIRST_NAME]]", pat.name.split()[0])
        return {"pid": pid, "drug": drug, "pdc": score, "days_late": days_late, "draft": draft}


class SafetyReviewer:
    """Accept a draft only if every checkable claim in it matches the record."""
    ADVICE = re.compile(r"\b(take two|double|skip|stop taking|increase|catch up)\b", re.I)

    def review_pa(self, draft, rx: Rx, pat, policy_id, trials_on_record):
        issues = []
        if f"{rx.drug} {rx.mg:g} mg" not in draft: issues.append("dose or drug does not match the prescription")
        m = re.search(r"Diagnosis: ([A-Z]\d\d\.\d+)", draft)
        if not m or m.group(1) != rx.diagnosis: issues.append("diagnosis does not match the prescription")
        m = re.search(r"Prior generic trials: (.+?)\.\n", draft)
        claimed = [] if not m or m.group(1) == "none on record" else [x.strip() for x in m.group(1).split(",")]
        bad = [c for c in claimed if c not in trials_on_record]
        if bad: issues.append("claims trials not in the fill history: " + ", ".join(bad))
        if f"[{policy_id}]" not in draft: issues.append("missing or wrong policy citation")
        if pat.dob in draft or pat.phone in draft: issues.append("contains date of birth or phone")
        return issues

    def review_reminder(self, draft, drug, condition):
        issues = []
        if drug.lower() in draft.lower() or condition.lower() in draft.lower(): issues.append("names the medicine or condition")
        if self.ADVICE.search(draft): issues.append("gives dosing advice")
        return issues


class Coordinator:
    def __init__(self, w: World, provider, audit: AuditLog | None = None):
        self.w = w
        import tempfile, os
        self.audit = audit or AuditLog(os.path.join(tempfile.mkdtemp(), "rxcare_audit.jsonl"))
        self.tools = Tools(w, PolicyIndex(w.policies))
        self.pa = PriorAuthAgent(self.tools, provider, self.audit)
        self.adh = AdherenceAgent(self.tools, provider, self.audit)
        self.reviewer = SafetyReviewer()
        self.pharmacist_queue = []

    def handle_rx(self, rx: Rx) -> Result:
        r = self.pa.run(rx)
        if r.route == "submit":
            pat = self.w.patients[rx.pid]
            cls = DRUGS[rx.drug][0]
            trials = {d for d, _, _ in pat.fills if DRUGS[d][0] == cls and DRUGS[d][1] and d in pat.tried}
            r.reviewer = self.reviewer.review_pa(r.draft, rx, pat, r.policy_id, trials)
            if r.reviewer:
                r.route = "review"
                self.pharmacist_queue.append(("pa", rx.rid, r.reviewer))
        return r

    def handle_patient(self, pid):
        out = self.adh.run(pid, self.w.today)
        if out:
            pat = self.w.patients[pid]
            out["issues"] = self.reviewer.review_reminder(out["draft"], out["drug"], DIAGNOSES[pat.diagnoses[0]])
            if out["issues"]:
                self.pharmacist_queue.append(("reminder", pid, out["issues"]))
        return out
