from devassist.rxcare.agents import Coordinator, FaultyDrafter, OfflineDrafter, pdc
from devassist.rxcare.experiment import sample_size, two_proportion
from devassist.rxcare.retrieval import parse_policy
from devassist.rxcare.world import build, truth, DIAGNOSES

W = build(400, seed=3)


def test_routes_match_insurer_rules():
    c = Coordinator(W, OfflineDrafter())
    assert all(c.handle_rx(rx).route == truth(W, rx) for rx in W.rxs)


def test_missing_info_says_why():
    c = Coordinator(W, OfflineDrafter())
    for rx in W.rxs:
        r = c.handle_rx(rx)
        if r.route == "needs_info":
            assert r.missing


def test_policy_parser_reads_criteria():
    text = W.policies[("Northstar Health", "lurasidone")]
    rule = parse_policy(text)
    crit = W.criteria[("Northstar Health", "lurasidone")]
    assert rule["pa_required"] and rule["diagnoses"] == crit.diagnoses and rule["step_generics"] == crit.step_generics


def test_reviewer_catches_every_mistake_kind():
    subs = [rx for rx in W.rxs if truth(W, rx) == "submit"][:20]
    for kind in ["wrong_dose", "invented_trial", "wrong_dx", "no_citation"]:
        c = Coordinator(W, FaultyDrafter(kind))
        assert all(c.handle_rx(rx).route == "review" for rx in subs), kind
    c = Coordinator(W, OfflineDrafter())
    pids = [p for p in W.patients if c.handle_patient(p)][:20]
    for kind in ["dx_in_reminder", "dose_advice"]:
        fc = Coordinator(W, FaultyDrafter(kind))
        assert all(fc.handle_patient(p)["issues"] for p in pids), kind


def test_no_names_phones_or_birthdays_reach_the_model():
    sent = []
    class Spy(OfflineDrafter):
        def complete(self, s, p): sent.append(p); return super().complete(s, p)
    c = Coordinator(W, Spy())
    for rx in W.rxs: c.handle_rx(rx)
    for p in W.patients: c.handle_patient(p)
    blob = "\n".join(sent)
    assert sent and not any(p.name in blob or p.phone in blob or p.dob in blob for p in W.patients.values())


def test_pdc():
    from datetime import date
    fills = [("x", date(2026, 1, 1), 30), ("x", date(2026, 2, 15), 30)]
    assert abs(pdc(fills, "x", date(2026, 3, 17), days=75) - 60 / 75) < 1e-9


def test_stats():
    r = two_proportion(600, 1000, 650, 1000)
    assert r["significant"] and r["ci"][0] < 0.05 < r["ci"][1]
    assert not two_proportion(600, 1000, 605, 1000)["significant"]
    assert 1400 < sample_size(0.60, 0.05) < 1550
