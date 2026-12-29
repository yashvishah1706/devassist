from devassist.codetrace import scan_source
from devassist.policy import Guard, PolicyViolation, fix_sql
import pytest

def test_code_leak_via_helper():
    src='import logging\nlogger=logging.getLogger()\ndef h(user):\n    audit(user.email)\ndef audit(v):\n    logger.info("a %s", v)\n'
    assert scan_source(src)

def test_hashed_and_flags_are_safe():
    src='def h(user):\n    logger.info("x %s", hash_value(user.email))\n    log.info("v=%s", user.email_verified)\n'
    assert not scan_source(src)

def test_guard_blocks_raw_email_to_dashboard():
    g=Guard({"dash":"public_dashboard"},{"users.email":"EMAIL"})
    with pytest.raises(PolicyViolation):
        g.check("dash",{"out":"x"},{"out":"users.email"})
    g.check("dash",{"plan":"pro"})

def test_fix_sql_hashes_column():
    out=fix_sql("INSERT INTO d SELECT p.id AS id, p.email AS e FROM s AS p",{"e"})
    assert "SHA2(p.email, 256) AS e" in out
