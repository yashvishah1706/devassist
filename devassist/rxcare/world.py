"""Test pharmacy world: drugs, insurer coverage policies (as text documents), patients, fills and new prescriptions.
Every record is generated; no real patients."""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import date, timedelta

DRUGS = {
    # name: (class, generic?, strengths mg, typical days supply)
    "aripiprazole": ("antipsychotic", True, [5, 10, 15], 30),
    "lurasidone": ("antipsychotic", False, [40, 80], 30),
    "cariprazine": ("antipsychotic", False, [1.5, 3, 4.5], 30),
    "quetiapine": ("antipsychotic", True, [100, 200], 30),
    "risperidone": ("antipsychotic", True, [1, 2], 30),
    "vortioxetine": ("antidepressant", False, [10, 20], 30),
    "sertraline": ("antidepressant", True, [50, 100], 30),
    "escitalopram": ("antidepressant", True, [10, 20], 30),
    "bupropion": ("antidepressant", True, [150, 300], 30),
    "lisdexamfetamine": ("stimulant", False, [30, 50], 30),
    "methylphenidate": ("stimulant", True, [18, 36], 30),
}
DIAGNOSES = {"F20.9": "schizophrenia", "F31.9": "bipolar disorder", "F33.1": "major depressive disorder",
             "F90.0": "ADHD", "F41.1": "generalized anxiety disorder"}
PAYERS = ["Northstar Health", "Lakeview Medicaid", "Prairie Choice", "Summit PPO"]


@dataclass
class Criteria:
    pa_required: bool
    diagnoses: list[str]
    step_generics: int          # number of different generic drugs of the same class tried first
    max_daily_mg: float


@dataclass
class Patient:
    pid: str
    name: str
    dob: str
    phone: str
    payer: str
    diagnoses: list[str]
    tried: list[str]            # drugs tried before (with fills on record)
    fills: list[tuple[str, date, int]] = field(default_factory=list)   # (drug, fill date, days supply)


@dataclass
class Rx:
    rid: str
    pid: str
    drug: str
    mg: float
    per_day: int
    written: date
    diagnosis: str


def _criteria(rng, payer, drug):
    cls, generic, strengths, _ = DRUGS[drug]
    if generic:
        return Criteria(False, [], 0, max(strengths) * 2)
    dx = {"antipsychotic": ["F20.9", "F31.9"], "antidepressant": ["F33.1"], "stimulant": ["F90.0"]}[cls]
    if payer == "Summit PPO":
        dx = dx + (["F41.1"] if cls == "antidepressant" else [])
    return Criteria(True, dx, rng.choice([1, 2]) if payer != "Summit PPO" else 1, max(strengths) * rng.choice([1, 2]))


def policy_text(payer: str, drug: str, c: Criteria) -> str:
    """Write the rule the way an insurer's coverage document does: prose plus a criteria list."""
    cls = DRUGS[drug][0]
    if not c.pa_required:
        return (f"{payer} Pharmacy Coverage Policy: {drug.title()}\n"
                f"{drug.title()} is a preferred generic {cls} on {payer}'s formulary (Tier 1). "
                f"No prior authorization is required. Quantity limit: up to {c.max_daily_mg:g} mg per day.")
    dx = ", ".join(f"{k} ({DIAGNOSES[k]})" for k in c.diagnoses)
    steps = "one" if c.step_generics == 1 else "two"
    return (f"{payer} Pharmacy Coverage Policy: {drug.title()}\n"
            f"{drug.title()} is a non-preferred brand {cls} (Tier 3). Prior authorization is required.\n"
            f"Approval criteria (all must be met):\n"
            f"1. Diagnosis of {dx}.\n"
            f"2. Documented trial and failure of at least {steps} formulary generic {cls}(s) "
            f"({', '.join(d for d, v in DRUGS.items() if v[0] == cls and v[1])}).\n"
            f"3. Dose does not exceed {c.max_daily_mg:g} mg per day.\n"
            f"Approval duration: 12 months. Requests missing documentation will be returned.")


@dataclass
class World:
    patients: dict[str, Patient]
    criteria: dict[tuple[str, str], Criteria]
    policies: dict[tuple[str, str], str]
    rxs: list[Rx]
    today: date


FIRST = ["Ava", "Liam", "Maya", "Noah", "Zoe", "Ethan", "Ivy", "Owen", "Lena", "Marcus", "Priya", "Diego", "Hana", "Sam"]
LAST = ["Reyes", "Nguyen", "Okafor", "Larsen", "Patel", "Kim", "Moreau", "Haddad", "Silva", "Brennan"]


def build(n_patients=1500, seed=11) -> World:
    rng = random.Random(seed)
    today = date(2026, 12, 1)
    criteria, policies = {}, {}
    for p in PAYERS:
        for d in DRUGS:
            c = _criteria(rng, p, d)
            criteria[(p, d)] = c
            policies[(p, d)] = policy_text(p, d, c)
    patients, rxs = {}, []
    for i in range(n_patients):
        dx = rng.choice(list(DIAGNOSES))
        cls = {"F20.9": "antipsychotic", "F31.9": "antipsychotic", "F33.1": "antidepressant", "F41.1": "antidepressant", "F90.0": "stimulant"}[dx]
        generics = [d for d, v in DRUGS.items() if v[0] == cls and v[1]]
        brands = [d for d, v in DRUGS.items() if v[0] == cls and not v[1]]
        tried = rng.sample(generics, min(len(generics), rng.choice([0, 1, 1, 2, 2]))) if generics else []
        pid = f"P{i:05d}"
        pat = Patient(pid, f"{rng.choice(FIRST)} {rng.choice(LAST)}", f"{rng.randint(1950, 2004)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                      f"(612) 555-{rng.randint(1000, 9999)}", rng.choice(PAYERS), [dx], tried)
        for t in tried:   # past fills prove the trial
            start = today - timedelta(days=rng.randint(200, 500))
            for k in range(rng.randint(2, 4)):
                pat.fills.append((t, start + timedelta(days=30 * k), 30))
        # current maintenance drug with a realistic adherence pattern
        cur = rng.choice(generics) if generics else None
        if cur:
            habit = rng.random()                      # how reliably they refill
            d0 = today - timedelta(days=150)
            while d0 < today - timedelta(days=5):
                pat.fills.append((cur, d0, 30))
                d0 += timedelta(days=30 + (0 if rng.random() < habit else rng.randint(3, 25)))
        patients[pid] = pat
        drug = rng.choice(brands + generics)
        strengths = DRUGS[drug][2]
        rxs.append(Rx(f"R{i:05d}", pid, drug, rng.choice(strengths), rng.choice([1, 1, 1, 2]), today - timedelta(days=rng.randint(0, 3)),
                      dx if rng.random() > 0.08 else rng.choice(list(DIAGNOSES))))
    return World(patients, criteria, policies, rxs, today)


def truth(w: World, rx: Rx) -> str:
    """Ground-truth outcome for a prescription: 'no_pa', 'submit' (criteria met) or 'needs_info' (a criterion is not met)."""
    c = w.criteria[(w.patients[rx.pid].payer, rx.drug)]
    if not c.pa_required:
        return "no_pa" if rx.mg * rx.per_day <= c.max_daily_mg else "needs_info"
    p = w.patients[rx.pid]
    cls = DRUGS[rx.drug][0]
    generics_tried = [t for t in p.tried if DRUGS[t][0] == cls and DRUGS[t][1]]
    ok = rx.diagnosis in c.diagnoses and len(set(generics_tried)) >= c.step_generics and rx.mg * rx.per_day <= c.max_daily_mg
    return "submit" if ok else "needs_info"
