"""M05: turn raw vendor logs into ONE common event format (ECS-style field meanings).

Every parser returns a dict with the same keys, whatever device the log came from.
parse() returns None when the log is valid but not security relevant, and raises
ValueError when it cannot be read at all.
"""
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

FIELDS = ["timestamp_utc", "source", "event_type", "src_ip", "dst_ip", "host_id",
          "user", "process", "mitre_hint", "raw_log", "extra"]
# Exercise tags travel at the end of a syslog line. They are cut off BEFORE storage in raw_log.
TAG = re.compile(r'\s*xrun="([^"]*)"\s+xstage="([^"]*)"\s*$')


def split_tag(line):
    m = TAG.search(line)
    return (line[:m.start()], m[1], m[2]) if m else (line, None, None)


def utc(value):
    """Any ISO text or epoch number -> aware UTC datetime."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.strip().replace("Z", "+00:00"))
    d = datetime.fromisoformat(value)
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def year_less(text):
    """Cisco and old syslog dates have no year: use this year, or last year if that is in the future."""
    now = datetime.now(timezone.utc)
    text = re.sub(r"\s+", " ", text)
    fmt = "%Y %b %d %H:%M:%S.%f" if "." in text else "%Y %b %d %H:%M:%S"
    d = datetime.strptime(f"{now.year} {text}", fmt).replace(tzinfo=timezone.utc)
    return d.replace(year=now.year - 1) if (d - now).days >= 1 else d


def mac(text):
    """aabb.ccdd.eeff and aa:bb:cc:dd:ee:ff -> the same text."""
    return re.sub(r"[^0-9a-f]", "", (text or "").lower()) or None


def event(ts, source, kind, raw, **kw):
    e = dict.fromkeys(FIELDS)
    e.update(timestamp_utc=ts, source=source, event_type=kind, raw_log=raw, extra=kw.pop("extra", {}), **kw)
    return e


def event_id(e):
    """Same log twice -> same ID, so the database can drop duplicates."""
    return hashlib.sha256(f"{e['source']}|{e['timestamp_utc'].isoformat()}|{e['raw_log']}".encode()).hexdigest()[:32]


# ---------------------------------------------------------------- FortiGate: key=value pairs
def parse_fortigate(line):
    kv = {k: q or v for k, q, v in re.findall(r'(\w+)=(?:"([^"]*)"|(\S+))', line)}
    if "type" not in kv or not ("devname" in kv or "logid" in kv):
        raise ValueError("not a FortiGate log")
    ts = utc(int(kv["eventtime"]) / 1e9) if kv.get("eventtime", "").isdigit() else utc(f"{kv['date']}T{kv['time']}")
    src = kv.get("srcip") or kv.get("remip")
    base = dict(src_ip=None if src == "0.0.0.0" else src, dst_ip=kv.get("dstip"), host_id=kv.get("devname") or kv.get("devid") or "fortigate", user=kv.get("user"))
    if kv.get("subtype") == "system" and kv.get("action") == "login":            # administrators signing in to the firewall itself
        bad = kv.get("status") == "failed"
        return event(ts, "fortigate", "auth_failure" if bad else "auth_success", line, **base, mitre_hint="T1110" if bad else None)
    if kv.get("subtype") == "dns" and kv.get("qname"):
        return event(ts, "fortigate", "dns_query", line, **base, extra={"qname": kv["qname"], "qtype": kv.get("qtype", "A"), "mac": mac(kv.get("srcmac")), "client": kv.get("srcname")})
    if kv["type"] == "traffic":
        kind = "network_deny" if kv.get("action") in ("deny", "blocked") else "network_allow"
        return event(ts, "fortigate", kind, line, **base, extra={"dst_port": kv.get("dstport")})
    if kv.get("subtype") in ("vpn", "user"):
        bad = "fail" in (kv.get("action", "") + kv.get("status", "")).lower()
        return event(ts, "fortigate", "auth_failure" if bad else "auth_success", line, **base,
                     mitre_hint="T1110" if bad else None)
    return None


# ---------------------------------------------------------------- Cisco IOS / ASA syslog
CISCO_ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
CISCO_TIME = re.compile(r"([A-Z][a-z]{2}) +(\d+) (?:(\d{4}) )?(\d\d:\d\d:\d\d(?:\.\d+)?)")
CISCO_CODE = re.compile(r"%[A-Z][A-Z0-9_]*-(?:[a-z]+-)?\d-\w+")
CISCO_COMMAND = re.compile(r"%PARSER-5-CFGLOG_LOGGEDCMD: User:(?P<user>\S+)\s+logged command:(?P<cmd>.*)|%ASA-5-111010: User '(?P<user2>[^']*)', running '[^']*' from IP (?P<ip>[\d.]+), executed '(?P<cmd2>.*)'")
ASA_LOGIN = re.compile(r"%ASA-\d-(?:113015: .*?user = (?P<u1>\S+) : user IP = (?P<i1>[\d.]+)|605004: Login denied from (?P<i2>[\d.]+)/\S+ .*?for user \"(?P<u2>[^\"]*)\")")
THEFT = re.compile(r"%SISF-4-(?:IP|MAC|MAC_AND_IP)_THEFT: .*?A=(?P<ip>\S+) V=(?P<vlan>\d+) I=(?P<port>\S+) M=(?P<mac>\S+)")
DAI = re.compile(r"%SW_DAI-4-\w+: .* on (?P<port>\S+), vlan (?P<vlan>\d+)\.\(\[(?P<smac>[^/]+)/(?P<sip>[^/]+)/(?P<tmac>[^/]+)/(?P<tip>[^/]+)/")
ACL = re.compile(r"%SEC-6-IPACCESSLOGP: list (?P<acl>\S+) (?P<act>denied|permitted) \S+ (?P<src>[\d.]+)\(\d+\) .*?-> (?P<dst>[\d.]+)\((?P<port>\d+)\)")
ASA = re.compile(r"%ASA-4-106023: Deny \S+ src \S+?:(?P<src>[\d.]+)/\d+ dst \S+?:(?P<dst>[\d.]+)/(?P<port>\d+)")
CISCO_LOGIN = re.compile(r"%SEC_LOGIN-\d-LOGIN_(?P<r>FAILED|SUCCESS): .*?\[user: (?P<user>[^\]]*)\] \[Source: (?P<src>[\d.]+)\]")


def parse_cisco(line):
    code = CISCO_CODE.search(line)
    if not code:
        raise ValueError("not a Cisco log")
    head = line[:code.start()]                              # everything before the message code: times and the device name
    times = list(CISCO_TIME.finditer(head))
    if iso := CISCO_ISO.search(head):
        ts = utc(iso[0])
    elif times:
        month, day, year, clock = times[-1].groups()        # the last time is the one written by the device itself
        ts = utc(datetime.strptime(f"{year} {month} {day} {clock[:8]}", "%Y %b %d %H:%M:%S").isoformat()) if year else year_less(f"{month} {day} {clock}")
    else:
        raise ValueError("Cisco log has no timestamp")
    h = (re.match(r"(?:<\d+>)?[A-Z][a-z]{2} +\d+ (?:\d{4} )?\d\d:\d\d:\d\d ([\w.-]+)", head) or
         re.search(r"(?:<\d+>)?\d*:? ?([A-Za-z][\w-]+): \*?\w{3}\s+\d", line))
    host = h[1] if h else "cisco"
    if m := CISCO_COMMAND.search(line):
        ip = None if m["ip"] in (None, "0.0.0.0") else m["ip"]
        return event(ts, "cisco", "device_command", line, src_ip=ip, host_id=host, user=m["user"] or m["user2"], extra={"command": (m["cmd"] or m["cmd2"] or "").strip()})
    if m := THEFT.search(line):
        return event(ts, "cisco", "arp_conflict", line, host_id=host, mitre_hint="T1557.002",
                     extra={"mac": mac(m["mac"]), "claimed_ip": m["ip"], "port": m["port"], "vlan": m["vlan"]})
    if m := ASA_LOGIN.search(line):
        return event(ts, "cisco", "auth_failure", line, src_ip=m["i1"] or m["i2"], host_id=host, user=m["u1"] or m["u2"], mitre_hint="T1110")
    if m := DAI.search(line):
        # src_ip is the address being CLAIMED (spoofed). The real sender is found by its MAC.
        return event(ts, "cisco", "arp_conflict", line, src_ip=None, dst_ip=m["tip"], host_id=host, mitre_hint="T1557.002",
                     extra={"mac": mac(m["smac"]), "claimed_ip": m["sip"], "port": m["port"], "vlan": m["vlan"]})
    if m := ACL.search(line):
        return event(ts, "cisco", "network_deny" if m["act"] == "denied" else "network_allow", line, src_ip=m["src"],
                     dst_ip=m["dst"], host_id=host, extra={"dst_port": m["port"]})
    if m := ASA.search(line):
        return event(ts, "cisco", "network_deny", line, src_ip=m["src"], dst_ip=m["dst"], host_id=host, extra={"dst_port": m["port"]})
    if m := CISCO_LOGIN.search(line):
        return event(ts, "cisco", "auth_failure" if m["r"] == "FAILED" else "auth_success", line, src_ip=m["src"], host_id=host, user=m["user"])
    return None


# ---------------------------------------------------------------- Windows: Event XML or Winlogbeat JSON
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def parse_windows(raw):
    if isinstance(raw, dict) or raw.lstrip().startswith("{"):
        d = raw if isinstance(raw, dict) else json.loads(raw)
        if "winlog" in d:                                   # Winlogbeat
            w = d["winlog"]
            eid, data, host, ts, rec = int(w["event_id"]), w.get("event_data", {}), w["computer_name"], utc(d["@timestamp"]), w.get("record_id")
        else:                                               # NXLog: every field on one level
            eid, data, host, ts, rec = int(d["EventID"]), d, d.get("Hostname") or d["host"], utc(d["@timestamp"]), d.get("RecordNumber")
        raw = json.dumps(d, sort_keys=True)
    elif re.search(r"^EventCode=\d+", raw, re.M):          # classic text export: "EventCode=4769 ... Service Name: srv_sql"
        head = dict(re.findall(r"^(\w+)=(.*?)\s*$", raw, re.M))
        eid, host, rec = int(head["EventCode"]), head["ComputerName"], head.get("RecordNumber")
        first = raw.strip().split("\n")[0].strip()
        ts = datetime.strptime(first, "%m/%d/%Y %I:%M:%S %p").replace(tzinfo=timezone.utc)
        pairs = re.findall(r"^\s+([A-Z][\w ]+):[ \t]+(\S.*?)\s*$", raw, re.M)
        text = dict(pairs)                                  # the last "Account Name" is the target account
        data = {"TargetUserName": text.get("Account Name"), "IpAddress": text.get("Client Address") or text.get("Source Network Address"),
                "ServiceName": text.get("Service Name"), "TicketEncryptionType": text.get("Ticket Encryption Type"), "LogonType": text.get("Logon Type"),
                "Status": text.get("Failure Code") or text.get("Status"), "NewProcessName": text.get("New Process Name"), "CommandLine": text.get("Process Command Line")}
    else:
        if "<!DOCTYPE" in raw or "<!ENTITY" in raw:
            raise ValueError("XML with entities is refused")
        root = ET.fromstring(raw)
        s = root.find(NS + "System")
        eid, host, rec = int(s.find(NS + "EventID").text), s.find(NS + "Computer").text, s.find(NS + "EventRecordID").text
        ts = utc(s.find(NS + "TimeCreated").get("SystemTime"))
        data = {n.get("Name"): n.text for n in root.iter(NS + "Data")}
    text_of = lambda key: str(data[key]) if data.get(key) is not None else None
    ip = (data.get("IpAddress") or "").replace("::ffff:", "")
    ip = None if ip in ("", "-", "::1", "127.0.0.1") else ip
    host = host.split(".")[0].upper()
    user = data.get("TargetUserName")
    base = dict(src_ip=ip, host_id=host, extra={"event_id": eid, "record_id": rec})
    if eid in (4625, 4771) or (eid in (4768, 4776) and data.get("Status", "0x0") not in ("0x0", None)):
        if data.get("Workstation"):                         # 4776 is written by the domain controller, about another machine
            base["extra"]["from_host"] = data["Workstation"].strip("\\").upper()
        base["extra"]["reason"] = data.get("SubStatus") or data.get("Status")
        return event(ts, "windows", "auth_failure", raw, **base, user=user, process=data.get("ProcessName"), mitre_hint="T1110")
    if eid == 4624:
        if text_of("LogonType") in ("5", "0") or (user or "").endswith("$") or user in ("SYSTEM", "ANONYMOUS LOGON"):
            return None                                     # service and machine noise
        base["extra"]["logon_type"] = text_of("LogonType")
        return event(ts, "windows", "auth_success", raw, **base, user=user)
    if eid == 4769:
        base["extra"].update(service=data.get("ServiceName"), encryption=data.get("TicketEncryptionType"))
        rc4 = data.get("TicketEncryptionType") == "0x17"
        return event(ts, "windows", "kerberos_ticket", raw, **base, user=(user or "").split("@")[0], mitre_hint="T1558.003" if rc4 else None)
    if eid in (4688, 1):
        base["extra"]["command"] = data.get("CommandLine")
        return event(ts, "windows", "process_start", raw, **base, user=data.get("SubjectUserName") or data.get("User"),
                     process=data.get("NewProcessName") or data.get("Image"))
    if eid in (4698, 7045, 13, 19, 20, 21):                 # task, service, registry (Sysmon 13), WMI (Sysmon 19-21)
        hint = {4698: "T1053.005", 7045: "T1543.003", 13: "T1547.001"}.get(eid, "T1546.003")
        what = data.get("TaskName") or data.get("ServiceName") or data.get("TargetObject") or data.get("Name") or data.get("Consumer")
        what = (what or "").strip().strip('"')
        base["extra"]["what"] = what
        if eid == 13 and not re.search(r"\\currentversion\\run(once)?\\", what, re.I):
            return None
        return event(ts, "windows", "persistence", raw, **base, user=(data.get("SubjectUserName") or data.get("User") or "").split("\\")[-1] or None, process=what, mitre_hint=hint)
    return None


# ---------------------------------------------------------------- Linux: auth.log, sudo, cron, auditd, network monitor
SYSLOG = re.compile(r"^(?:<\d+>)?(?P<ts>\d{4}-\d\d-\d\dT\S+|\w{3} +\d+ \d\d:\d\d:\d\d) (?P<host>\S+) (?P<prog>[\w./-]+)(?:\[\d+\])?: (?P<msg>.*)$")
SSH = re.compile(r"(?:message repeated (?P<n>\d+) times: \[ )?(?P<r>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>[\da-fA-F.:]+) port")
AUDIT = re.compile(r"^type=(?:AUOMS_)?(?P<type>\w+) (?:msg=)?audit\((?P<ts>[\d.]+):\d+\): (?P<rest>.*)$")


DNSMASQ = re.compile(r"^(\w{3} +\d+ \d\d:\d\d:\d\d|\d{4}-\S+) (?:(\S+) )?dnsmasq\[\d+\]: query\[(\w+)\] (\S+) from ([\d.]+)")


def parse_linux(line):
    if d := DNSMASQ.match(line):
        return event(utc(d[1]) if d[1][0].isdigit() else year_less(d[1]), "linux", "dns_query", line, src_ip=d[5], host_id=d[2] or "dns-server",
                     process="dnsmasq", extra={"qname": d[4], "qtype": d[3]})
    if re.match(r"^\w{3} +\d+ \S+ dnsmasq\[", line):
        return None                                         # replies and forwards repeat the same question
    if a := AUDIT.match(line):
        kv = {k: v.strip('"') for k, v in re.findall(r"(\w+)=(\"[^\"]*\"|\S+)", a["rest"])}
        kind = {"EXECVE": "process_start", "SYSCALL": "process_start", "USER_CMD": "sudo"}.get(a["type"])
        if not kind:
            return None
        if a["type"] == "SYSCALL" and kv.get("syscall") == "42":
            kind = "outbound_socket"
        return event(utc(float(a["ts"])), "linux", kind, line, host_id=kv.get("node", "linux"), user=kv.get("user") or kv.get("auid"), process=kv.get("exe"),
                     extra={"command": kv.get("cmdline") or kv.get("cmd") or kv.get("comm")})
    m = SYSLOG.match(line)
    if not m:
        raise ValueError("not a Linux log")
    ts = utc(m["ts"]) if m["ts"][0].isdigit() else year_less(m["ts"])
    prog, msg, host = m["prog"].split("/")[-1].lower(), m["msg"], m["host"]
    if prog.startswith("sshd"):
        s = SSH.search(msg)
        if not s:
            return None
        ok = s["r"] == "Accepted"
        return event(ts, "linux", "auth_success" if ok else "auth_failure", line, src_ip=s["ip"], host_id=host, user=s["user"],
                     process="sshd", mitre_hint=None if ok else "T1110", extra={"count": int(s["n"] or 1)})
    if prog == "sudo" and "COMMAND=" in msg:
        cmd = msg.split("COMMAND=", 1)[1]
        return event(ts, "linux", "sudo", line, host_id=host, user=msg.split(" :")[0].strip(), process="sudo", mitre_hint="T1548.003",
                     extra={"command": cmd, "denied": "NOT in sudoers" in msg or "incorrect password" in msg})
    if prog == "su" and (s := re.match(r"Successful su for (\S+) by (\S+)", msg)):
        return event(ts, "linux", "sudo", line, host_id=host, user=s[1], process="su", mitre_hint="T1078.003", extra={"switch_from": s[2]})
    if prog == "crontab" and re.search(r"\) (REPLACE|END EDIT) \(", msg):
        return event(ts, "linux", "persistence", line, host_id=host, user=msg.split(")")[0].strip("( "), process="crontab",
                     mitre_hint="T1053.003", extra={"what": "crontab changed"})
    if prog == "netmon" and (n := re.search(r"outbound user=(\S+) dst=([\d.]+):(\d+)", msg)):
        return event(ts, "linux", "outbound_socket", line, host_id=host, user=n[1], dst_ip=n[2], process="netmon",
                     mitre_hint="T1571", extra={"dst_port": int(n[3])})
    return None


PARSERS = {"fortigate": parse_fortigate, "cisco": parse_cisco, "windows": parse_windows, "linux": parse_linux}


def parse(source, raw):
    if source not in PARSERS:
        raise ValueError(f"unknown source {source}")
    try:
        return PARSERS[source](raw)
    except ValueError:
        raise
    except Exception as err:                                # wrong types, missing keys, broken XML
        raise ValueError(f"malformed {source} log: {type(err).__name__}") from err


def guess_source(line):
    return "fortigate" if "devname=" in line else "cisco" if CISCO_CODE.search(line) else "linux"
