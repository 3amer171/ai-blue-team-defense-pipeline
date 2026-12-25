"""Checks each part alone. Runs inside a container: docker compose exec collector pytest -q -p no:cacheprovider tests"""
from datetime import datetime, timedelta, timezone

import json
import os
import pytest

from services.common.findings import read_findings
from services.common.parsers import event_id, parse, split_tag
from services.detector.engine import Engine
from services.soar.policy import choose_actions, decide

NOW = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)
FORTI = 'date=2026-03-01 time=12:00:00 devname="FG-1" type="traffic" subtype="forward" srcip=10.0.0.5 dstip=8.8.8.8 dstport=443 action="deny"'
CISCO = "<189>45: SW1: *Mar  1 12:00:00.123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: bob] [Source: 10.0.0.9] [localport: 22] at 12:00:00 UTC"
SSH = "Mar  1 12:00:00 web1 sshd[99]: Failed password for invalid user bob from 203.0.113.7 port 4422 ssh2"
WINDOWS = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4771</EventID><TimeCreated SystemTime='2026-03-01T12:00:00Z'/>"
           "<EventRecordID>5</EventRecordID><Computer>dc.lab.local</Computer></System><EventData><Data Name='TargetUserName'>bob</Data>"
           "<Data Name='IpAddress'>::ffff:10.0.0.5</Data></EventData></Event>")


# ---- M05: four vendors, one format
@pytest.mark.parametrize("source,raw,kind,ip", [("fortigate", FORTI, "network_deny", "10.0.0.5"), ("cisco", CISCO, "auth_failure", "10.0.0.9"),
                                                ("linux", SSH, "auth_failure", "203.0.113.7"), ("windows", WINDOWS, "auth_failure", "10.0.0.5")])
def test_parsers(source, raw, kind, ip):
    e = parse(source, raw)
    assert (e["event_type"], e["src_ip"], e["timestamp_utc"].tzinfo) == (kind, ip, timezone.utc)
    assert e["raw_log"] == raw


@pytest.mark.parametrize("source", ["fortigate", "cisco", "linux", "windows"])
def test_garbage_is_refused(source):
    with pytest.raises(ValueError):
        parse(source, "hello <not> a log")


def test_dangerous_xml_is_refused():
    with pytest.raises(ValueError):
        parse("windows", '<!DOCTYPE x [<!ENTITY a "b">]>' + WINDOWS)


def test_same_log_same_id():
    assert event_id(parse("linux", SSH)) == event_id(parse("linux", SSH))


def test_exercise_tag_is_cut_off():
    line, run, stage = split_tag(FORTI + ' xrun="EX-1" xstage="recon"')
    assert (line, run, stage) == (FORTI, "EX-1", "recon")


# ---- M01-04: findings
GOOD = dict(finding_id="F-1", exercise_run_id="EX-1", target_asset="AST-1", cwe_id="CWE-89", stride_category="Tampering", mitre_technique_id="T1190",
            cvss_vector="CVSS:3.1/AV:N", exploit_status="verified", verified_poc={"path": "/a", "params": {"q": "1"}})


def test_findings_json_and_sarif():
    assert read_findings(GOOD)[0]["finding_id"] == "F-1"
    assert read_findings({"version": "2.1.0", "runs": [{"results": [{"message": {"text": "x"}, "properties": GOOD}]}]})[0]["cwe_id"] == "CWE-89"


@pytest.mark.parametrize("bad", [{**GOOD, "exploit_status": "theoretical"}, {**GOOD, "cwe_id": None}, {"version": "2.0", "runs": []}])
def test_bad_findings_are_refused(bad):
    with pytest.raises(ValueError):
        read_findings(bad)


# ---- M06: detection
@pytest.fixture(scope="module")
def loaded():
    return Engine()


@pytest.fixture
def engine(loaded):
    loaded.forget()
    return loaded


def login(user, ip, seconds=0, ok=False, host="web1"):
    e = parse("linux", SSH)
    e.update(user=user, src_ip=ip, host_id=host, event_type="auth_success" if ok else "auth_failure", timestamp_utc=NOW + timedelta(seconds=seconds))
    return {**e, "event_id": f"{user}{ip}{seconds}"}


def feed(engine, events):
    return [d for e in events for d in engine.process(e)]


def test_one_typo_is_not_an_attack(engine):
    assert feed(engine, [login("ann", "10.0.0.8"), login("ann", "10.0.0.8", 5, ok=True)]) == []


def test_brute_force_with_explanation(engine):
    found = feed(engine, [login("root", "203.0.113.7", i) for i in range(12)])
    best = found[-1]
    assert best["technique"] == "T1110.001" and best["strength"] == "strong"
    x = best["explanation"]
    assert x["evidence"] and x["would_change"] and best["evidence_ids"]
    # Shapley rule: baseline + all contributions = the model's score
    assert x["baseline"] + sum(c["shap"] for c in x["contributions"]) == pytest.approx(best["confidence"], abs=0.02)


def test_late_and_mixed_up_logs_are_still_understood(engine):
    """Networks deliver logs late. The same ten failures in the wrong order must still be found, and nothing may crash."""
    order = [9, 2, 7, 0, 5, 1, 8, 3, 6, 4]
    found = feed(engine, [login("root", "203.0.113.90", s) for s in order])
    assert "T1110.001" in {d["technique"] for d in found}


def test_spraying(engine):
    found = feed(engine, [login(f"user{i}", "203.0.113.8", i) for i in range(12)])
    assert "T1110.003" in {d["technique"] for d in found}


def test_guess_then_success(engine):
    found = feed(engine, [login("bob", "203.0.113.9", i) for i in range(12)] + [login("bob", "203.0.113.9", 15, ok=True)])
    assert "T1078" in {d["technique"] for d in found}


DAI = ("<187>7: SW1: Mar  1 12:00:0%d.000: %%SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Req) on Gi0/3, vlan 10."
       "([aabb.cc00.0300/10.0.0.1/0000.0000.0000/10.0.0.5/12:00:00 UTC Sun Mar 1 2026])")


def test_arp_spoofing(engine):
    events = [{**parse("cisco", DAI % i), "event_id": str(i)} for i in range(4)]
    assert [d["technique"] for d in feed(engine, events)] == ["T1557.002"]


def ticket(service, encryption, i):
    raw = (WINDOWS.replace("4771", "4769").replace("<Data Name='IpAddress'>", f"<Data Name='ServiceName'>{service}</Data><Data Name='TicketEncryptionType'>{encryption}</Data><Data Name='IpAddress'>"))
    return {**parse("windows", raw), "event_id": f"k{i}"}


def test_kerberoasting_and_normal_tickets(engine):
    assert feed(engine, [ticket(f"srv{i}", "0x12", i) for i in range(6)]) == []              # modern encryption: normal
    assert [d["technique"] for d in feed(engine, [ticket(f"srv{i}", "0x17", i) for i in range(4)])] == ["T1558.003"]


def windows_event(number, **data):
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return parse("windows", WINDOWS.split("<EventData>")[0].replace("4771", str(number)) + f"<EventData>{fields}</EventData></Event>")


def test_other_windows_events():
    assert windows_event(4688, SubjectUserName="bob", NewProcessName="cmd.exe")["event_type"] == "process_start"
    assert windows_event(7045, ServiceName="updater")["event_type"] == "persistence"
    assert windows_event(4624, TargetUserName="bob", LogonType="3")["event_type"] == "auth_success"
    assert windows_event(4625, TargetUserName="bob", LogonType="3")["event_type"] == "auth_failure"


@pytest.mark.parametrize("line,technique", [
    ("Mar  1 12:00:00 web1 crontab[9]: (bob) REPLACE (bob)", "T1053.003"),
    ("Mar  1 12:00:00 web1 su[9]: Successful su for bob by www-data", "T1078.003"),
    ("Mar  1 12:00:00 web1 sudo: bob : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash", "T1548.003"),
    ("Mar  1 12:00:00 web1 netmon: outbound user=bob dst=203.0.113.5:4444", "T1571")])
def test_linux_host_rules(engine, line, technique):
    assert [d["technique"] for d in feed(engine, [{**parse("linux", line), "event_id": "h"}])] == [technique]


@pytest.mark.parametrize("path,source,technique", [
    ("network/cisco_arp_theft.log", "cisco", "T1557.002"), ("network/cisco_asa_logging_off.log", "cisco", "T1685"), ("otrf/windows_wmi_persistence.json", "windows", "T1546.003"),
    ("otrf/windows_registry_persistence.json", "windows", "T1547.001"), ("otrf/linux_log4shell_auditd.log", "linux", "T1059.004"), ("otrf/windows_ad_attack.json", "windows", "T1021")])
def test_recorded_logs(engine, path, source, technique):
    """Logs recorded by other people, not written by us."""
    if not os.path.exists("ML/data/raw/" + path):
        pytest.skip("the raw dataset is not in this copy")
    events = []
    for n, line in enumerate(open("ML/data/raw/" + path, encoding="utf-8")):
        e = parse(source, line.strip())
        if e:
            events.append({**e, "event_id": str(n)})
    assert technique in {d["technique"] for d in feed(engine, sorted(events, key=lambda e: e["timestamp_utc"]))}


def test_recorded_fortigate_logs_are_readable():
    if not os.path.exists("ML/data/raw/network/fortigate_samples.log"):
        pytest.skip("the raw dataset is not in this copy")
    kinds, bad = set(), 0
    for line in open("ML/data/raw/network/fortigate_samples.log", encoding="utf-8"):
        try:
            e = parse("fortigate", line.strip()) if line.strip() else None
            kinds |= {e["event_type"]} if e else set()
        except ValueError:
            bad += 1
    assert {"auth_failure", "auth_success", "dns_query", "network_allow", "network_deny"} <= kinds and bad <= 2


def test_every_technique_has_fixed_next_steps():
    from services.triage.playbook import GENERAL, next_steps
    for row in json.load(open("ML/results/metrics.json", encoding="utf-8"))["coverage"]:
        for t in row["expected"]:
            assert next_steps([t]) != GENERAL, t
    assert next_steps(["T9999"]) == GENERAL


# ---- M07: policy
def test_protected_systems_are_always_refused():
    for action, target in (("isolate_host", "dc01"), ("disable_user", "Administrator"), ("block_ip", "203.0.113.7,10.10.0.1")):
        assert decide(action, target, 4, "strong", [])[0] == "refused"


def test_when_a_human_must_decide():
    assert decide("block_ip", "203.0.113.7", 3, "strong", [])[0] == "auto"
    assert decide("block_ip", "203.0.113.7", 1, "strong", [])[0] == "human"                 # critical asset
    assert decide("block_ip", "203.0.113.7", 4, "uncertain", [])[0] == "human"              # weak evidence
    assert decide("block_ip", "203.0.113.7", 4, "strong", list("abcd"))[0] == "human"       # shared address: big blast radius
    assert decide("block_ip", "172.18.39.5", 3, "strong", [], ["WORKSTATION5"])[0] == "human"   # our own machine
    assert decide("isolate_host", "web1", 4, "strong", [])[0] == "human"                    # high impact


def test_actions_fit_the_attack():
    inc = {"techniques": ["T1558.003"], "src_ips": ["10.0.0.5"], "users": ["bob"], "hosts": ["DC"]}
    assert choose_actions(inc) == [("block_ip", "10.0.0.5"), ("disable_user", "bob")]
