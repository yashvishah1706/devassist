from devassist.datasec import classify_column, lineage, scan


def test_lineage_and_protection():
    e = lineage("j", "INSERT INTO dash SELECT u.id AS id, sha2(u.email, 256) AS h, u.country AS c, COUNT(u.phone) AS n FROM users AS u GROUP BY u.id")
    got = {(x.src, x.dst, x.protected) for x in e}
    assert ("users.email", "dash.h", True) in got and ("users.country", "dash.c", False) in got
    assert not any(x.src == "users.phone" for x in e)  # counted away


def test_exposure_path():
    tables = {"users": {"sink": "source", "columns": {"contact": ["a1@example.com", "b2@example.com"], "plan": ["pro", "free"]}},
              "stage": {"sink": "warehouse", "columns": {}}, "dash": {"sink": "public_dashboard", "columns": {}}}
    jobs = {"j1": "INSERT INTO stage SELECT u.contact AS contact, u.plan AS plan FROM users AS u",
            "j2": "INSERT INTO dash SELECT s.contact AS who, s.plan AS plan FROM stage AS s"}
    r = scan(tables, jobs)
    assert [(x.column, x.path, x.jobs) for x in r.exposures] == [("dash.who", ["users.contact", "stage.contact", "dash.who"], ["j1", "j2"])]
    assert r.score == 0.0


def test_classifier_ignores_versions_and_counts():
    assert classify_column("c1", ["1.2.3", "4.5.6"]) is None
    assert classify_column("c2", ["10", "2000"]) is None
    assert classify_column("c3", ["123-45-6789", "512-44-9031"]) == "SSN"
