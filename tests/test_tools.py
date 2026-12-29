from devassist import llm
from devassist.audit import AuditLog
from devassist.phi import leaks, scrub
from devassist.review import check, review


def test_scrub_and_restore():
    s = scrub("member: Maria Lopez id MMO482910337 dob 04/02/1981 ssn 512-44-9031 dx E11.9")
    assert not leaks(s.text) and "Maria" not in s.text
    assert s.restore(s.text) == "member: Maria Lopez id MMO482910337 dob 04/02/1981 ssn 512-44-9031 dx E11.9"


class Spy:
    name = "spy"
    def __init__(self): self.seen = []
    def complete(self, system, prompt):
        self.seen.append(prompt)
        return '{"summary": "ok", "questions": []}'


def test_model_never_sees_phi(tmp_path):
    spy = Spy()
    d = '--- a/x.py\n+++ b/x.py\n@@ -1,0 +1,1 @@\n+log.info("member_id MMO482910337 ssn 512-44-9031")\n'
    r = review(d, provider=spy, audit=AuditLog(tmp_path / "a.jsonl"))
    assert "512-44-9031" not in spy.seen[0] and "MMO482910337" not in spy.seen[0]
    assert {f["code"] for f in r["findings"]} >= {"PHI_IN_LOG", "PHI_LITERAL"}
    assert AuditLog.verify(tmp_path / "a.jsonl") == (True, 1)


def test_blocks_when_scrub_misses(monkeypatch):
    import devassist.llm as m
    monkeypatch.setattr(m, "scrub", lambda t: type("S", (), {"text": t, "found": {}, "restore": lambda self, a: a})())
    try:
        llm.ask("s", "ssn 512-44-9031", "x", provider=Spy())
        assert False, "should refuse"
    except llm.PHIBlocked:
        pass


def test_safe_lookalikes_pass():
    d = ('--- a/x.py\n+++ b/x.py\n@@ -1,0 +1,3 @@\n+password = os.environ["P"]\n'
         '+cur.execute("SELECT 1 WHERE id = %s", (i,))\n+log.info("%d claims", n)\n'
         '--- a/tests/t.py\n+++ b/tests/t.py\n@@ -1,0 +1,1 @@\n+assert 1\n')
    assert [f for f in check(d) if f.blocking] == []
