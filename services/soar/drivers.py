"""M07-01: one intent, many vendors. The rest of the platform only says block_ip / disable_user / isolate_host."""
import os

import httpx

from services.common.config import API_TOKEN, LAB

# Safety boundary: drivers can only ever talk to these lab addresses.
ALLOWED = {LAB}
AUTH = {"Authorization": f"Bearer {API_TOKEN}"}


def call(method, base, path, **kw):
    if base not in ALLOWED:
        raise PermissionError(f"{base} is outside the lab")
    r = httpx.request(method, base + path, headers=AUTH, timeout=8, **kw)
    r.raise_for_status()
    return r.json()


class FortiGate:
    """FortiOS REST API: create an address object, then add it to the group used by a deny policy."""
    name = "FortiGate"

    def block_ip(self, ip):
        call("POST", LAB, "/api/v2/cmdb/firewall/address", json={"name": f"SOAR-{ip}", "subnet": f"{ip} 255.255.255.255"})
        return call("POST", LAB, "/api/v2/cmdb/firewall/addrgrp/SOAR-BLOCK/member", json={"name": f"SOAR-{ip}"})

    def undo_block_ip(self, ip):
        return call("DELETE", LAB, f"/api/v2/cmdb/firewall/addrgrp/SOAR-BLOCK/member/SOAR-{ip}")


class Cisco:
    """Cisco IOS XE RESTCONF: add a deny line to an access list."""
    name = "Cisco"
    path = "/restconf/data/Cisco-IOS-XE-native:native/ip/access-list/extended=SOAR-BLOCK"

    def block_ip(self, ip):
        return call("PATCH", LAB, self.path, json={"access-list-seq-rule": [{"ace-rule": {"action": "deny", "protocol": "ip", "ipv4-address": ip, "mask": "0.0.0.0", "dst-any": [None]}}]})

    def undo_block_ip(self, ip):
        return call("DELETE", LAB, f"{self.path}/host={ip}")


class LinuxHost:
    """Linux endpoint agent. On a real server this runs: iptables -I INPUT -s <ip> -j DROP"""
    name = "Linux iptables"
    base = LAB

    def block_ip(self, ip):
        return call("POST", self.base, "/linux/block", json={"ip": ip})

    def undo_block_ip(self, ip):
        return call("POST", self.base, "/linux/unblock", json={"ip": ip})

    def isolate_host(self, host):
        return call("POST", self.base, f"/hosts/{host}/isolate")

    def undo_isolate_host(self, host):
        return call("POST", self.base, f"/hosts/{host}/release")


class ActiveDirectory:
    """Directory connector. On a real domain this is Disable-ADAccount, or LDAP userAccountControl."""
    name = "Active Directory"

    def disable_user(self, user):
        return call("POST", LAB, f"/ad/users/{user}/disable")

    def undo_disable_user(self, user):
        return call("POST", LAB, f"/ad/users/{user}/enable")


class WindowsHost:
    """Windows endpoint agent. On a real host this is New-NetFirewallRule with a block-all profile."""
    name = "Windows Firewall"

    def isolate_host(self, host):
        return call("POST", LAB, f"/hosts/{host}/isolate")

    def undo_isolate_host(self, host):
        return call("POST", LAB, f"/hosts/{host}/release")


class Waf:
    """Web application firewall: virtual patch for a verified web finding."""
    name = "WAF"

    def virtual_patch(self, finding_id, rule):
        return call("POST", LAB, "/waf/rules", json={"id": finding_id, **rule})

    def undo_virtual_patch(self, finding_id):
        return call("DELETE", LAB, f"/waf/rules/{finding_id}")


def drivers_for(action, target):
    if action == "block_ip":
        return [FortiGate(), Cisco(), LinuxHost()]
    if action == "disable_user":
        return [ActiveDirectory()]
    if action == "isolate_host":
        return [WindowsHost()] if target.upper().startswith(("WIN", "WS-", "DC", "FS")) else [LinuxHost()]
    return [Waf()]


def run(action, target, undo=False, **kw):
    """Run on every matching vendor. One vendor failing does not stop the others."""
    results = []
    for d in drivers_for(action, target):
        for item in target.split(",") if action == "block_ip" else [target]:
            try:
                getattr(d, ("undo_" if undo else "") + action)(item, **kw)
                results.append({"vendor": d.name, "target": item, "ok": True})
            except Exception as err:
                results.append({"vendor": d.name, "target": item, "ok": False, "error": f"{type(err).__name__}: {err}"[:160]})
    return results
