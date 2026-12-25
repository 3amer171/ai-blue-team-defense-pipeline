"""Checks the running services together. Skipped when there is no database."""
import os
import socket
import time
import uuid
from datetime import datetime, timezone

import httpx
import pytest

if "DATABASE_URL" not in os.environ:
    pytest.skip("needs the running platform", allow_module_level=True)

from services.common.config import COLLECTOR, GRC_URL, HEADERS
from services.common.db import one, query, verify_audit


def send(logs, source="linux", headers=HEADERS):
    return httpx.post(f"{COLLECTOR}/api/v1/ingest/{source}", json={"logs": logs}, headers=headers, timeout=20)


def test_token_is_required():
    assert send(["x"], headers={}).status_code == 401


def test_unreadable_log_gives_422():
    assert send(["this is not a log"]).status_code == 422


def test_duplicates_are_stored_once_and_tag_is_separate():
    name = "t" + uuid.uuid4().hex[:8]
    log = f"Mar  1 12:00:00 testhost sshd[99]: Accepted password for {name} from 192.0.2.55 port 4422 ssh2"
    head = {**HEADERS, "X-Exercise-Run-ID": "EX-TEST"}
    assert send([log], headers=head).json()["stored"] == 1
    assert send([log], headers=head).json()["duplicate"] == 1
    row = one('SELECT * FROM events WHERE "user"=%s', (name,))
    assert row["exercise_run_id"] == "EX-TEST" and "EX-TEST" not in row["raw_log"]


def test_detector_cannot_see_exercise_tags():
    """DEP-02: the no-cheating rule is enforced by the database, not by a promise."""
    columns = {r["column_name"] for r in query("SELECT column_name FROM information_schema.columns WHERE table_name='ml_events'")}
    assert columns and not columns & {"exercise_run_id", "attack_stage"}
    assert not one("SELECT has_table_privilege('detector','events','SELECT') x")["x"]


def test_audit_log_cannot_be_changed():
    with pytest.raises(Exception, match="append-only"):
        query("DELETE FROM audit")
    assert verify_audit()["valid"]


def test_unverified_finding_is_refused():
    assert httpx.post(COLLECTOR + "/api/v1/findings", json={"finding_id": "x"}, headers=HEADERS).status_code == 422


def test_syslog_from_fortigate_and_cisco():
    mark = uuid.uuid4().hex[:8]
    now = datetime.now(timezone.utc)
    lines = [f'date={now:%Y-%m-%d} time={now:%H:%M:%S} devname="{mark}" type="traffic" subtype="forward" srcip=192.0.2.5 dstip=192.0.2.6 dstport=443 action="accept"',
             f"<189>45: {'S' + mark}: {now:%b %d %H:%M:%S}.000: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: {mark}] [Source: 192.0.2.9] [localport: 22]"]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for line in lines:
        s.sendto(line.encode(), ("collector", 5514))
    time.sleep(2)
    assert {r["source"] for r in query("SELECT source FROM events WHERE raw_log LIKE %s", (f"%{mark}%",))} == {"fortigate", "cisco"}


def test_asset_api_is_fast():
    start = time.time()
    httpx.get(GRC_URL + "/api/v1/assets/profile", headers=HEADERS)
    assert time.time() - start < 0.5


def test_grc_assets_have_tiers():
    r = httpx.get(GRC_URL + "/api/v1/assets/profile", headers=HEADERS).json()
    assert {a["criticality_tier"] for a in r} == {1, 2, 3, 4}
