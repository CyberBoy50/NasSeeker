#!/usr/bin/env python3
"""NasSeeker — offline NAS ransomware audit / fix CLI.

Audits a NAS *configuration export* (JSON) against the indicators of the
October 2026 C3RB3R / ``.L0CK3D`` ransomware campaign targeting
internet-exposed Synology DSM NAS boxes. It never connects to a live NAS,
never touches a live device, and needs no network access.

Commands:
    audit   Audit a config export (NS-001..NS-032) and print a report.
    fix     Generate a remediation plan and, where safe, a fixed config.
    check   Checklist mode for manual verification of a real NAS.
    version Print the version.

Authorized use only — audit only NAS devices you own or have written
permission to audit.

Inspired by (not copied from) the concept of
https://github.com/akari-sora/synology-nas-cli (MIT, by akari-sora),
a zero-dependency Python CLI + MCP server for Synology DSM 7 that audits
and fixes a *live* NAS against the same campaign. NasSeeker is original
code written from that concept for the offline case: auditing config
exports and checklists when no live NAS is available.

License: MIT. See LICENSE.
Python 3.8+ standard library only.
"""

import argparse
import copy
import json
import os
import re
import sys

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

SEVERITIES = ("critical", "high", "medium", "low")

# Score deductions per FAIL / WARN, by severity.
FAIL_POINTS = {"critical": 10, "high": 7, "medium": 4, "low": 2}
WARN_POINTS = {"critical": 5, "high": 3, "medium": 2, "low": 1}

# Synology security advisories relevant to the C3RB3R / .L0CK3D campaign.
REQUIRED_PATCHES = ["SA-26:13", "SA-26:18", "SA-26:19"]

# DSM branches that have a fix for the campaign advisories. 7.1 and older
# have no fix and must be upgraded.
PATCHED_MIN_VERSION = (7, 2, 0)

RANSOM_EXTENSIONS = (".l0ck3d", ".lock3d")
RANSOM_NOTE_NAMES = ("read-me3.txt", "readme3.txt", "read_me3.txt")
EXPLOIT_IOC_MARKERS = ("PLUGIN_VALUE_END", "LD_PRELOAD=", "LD_DEBUG_OUTPUT")
SUSPICIOUS_ACCOUNT_NAMES = ("backdoor", "support", "test", "temp", "xdy5")

# DSM / file-service ports whose internet exposure the campaign exploited.
DSM_PORTS = (5000, 5001)
SMB_PORTS = (139, 445)
NFS_PORTS = (2049, 111)
SSH_TELNET_PORTS = (22, 23)


class NasSeekerError(Exception):
    """User-facing error (bad file, bad config, bad arguments)."""


def dig(cfg, *keys, default=None):
    """Safely walk nested dicts: dig(cfg, "smb", "min_protocol", default=0)."""
    cur = cfg
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def parse_version(text):
    """Parse '7.2.2' / 'DSM 7.2.1-69057' into a (major, minor, patch) tuple.

    Returns None when nothing parseable is found.
    """
    if text is None:
        return None
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text))
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) else 0
    return (major, minor, patch)


def normalise_ports(value):
    """Normalise an exposed-ports value (ints, strings, '5000/tcp') to ints."""
    ports = set()
    if value is None:
        return ports
    if isinstance(value, (int, str)):
        value = [value]
    for item in value:
        if isinstance(item, int):
            ports.add(item)
        elif isinstance(item, str):
            match = re.match(r"\s*(\d+)", item)
            if match:
                ports.add(int(match.group(1)))
        elif isinstance(item, dict):
            port = item.get("port") or item.get("external_port")
            if isinstance(port, int):
                ports.add(port)
    return ports


class Result:
    """One check outcome."""

    def __init__(self, check_id, title, category, severity, status, detail,
                 remediation):
        self.check_id = check_id
        self.title = title
        self.category = category
        self.severity = severity
        self.status = status  # PASS | WARN | FAIL | SKIP
        self.detail = detail
        self.remediation = remediation

    def to_dict(self):
        return {
            "id": self.check_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "detail": self.detail,
            "remediation": self.remediation,
        }


# ---------------------------------------------------------------------------
# Check definitions: id, title, category, severity, remediation.
# The check functions below are named check_<id lowercased>.
# ---------------------------------------------------------------------------

CHECKS = [
    ("NS-001", "DSM version supported", "DSM / patching", "critical",
     "Upgrade to DSM 7.2 or newer. DSM 7.1 and older have no fix for the "
     "C3RB3R campaign advisories."),
    ("NS-002", "DSM patched (SA-26:13 / SA-26:18 / SA-26:19)", "DSM / patching",
     "critical",
     "Install the DSM updates covering SA-26:13, SA-26:18 and SA-26:19, "
     "then re-export the config and re-audit."),
    ("NS-003", "DSM automatic updates enabled", "DSM / patching", "medium",
     "Set Control Panel > Update & Restore > Update Settings to install "
     "important updates automatically."),
    ("NS-004", "Built-in admin account disabled", "Accounts", "critical",
     "Disable the built-in 'admin' account after confirming another "
     "enabled administrator exists."),
    ("NS-005", "Two-factor authentication on admin accounts", "Accounts",
     "high",
     "Enable 2-step verification for every administrator account."),
    ("NS-006", "No default or weak passwords", "Accounts", "critical",
     "Rotate every default or weak password immediately; use a unique "
     "long passphrase per account."),
    ("NS-007", "Strong password policy", "Accounts", "medium",
     "Require passwords of at least 12 characters with mixed character "
     "classes and a history/expiry policy."),
    ("NS-008", "No unknown privileged accounts", "Accounts", "high",
     "Investigate and remove any unknown or suspicious administrator / "
     "uid-0 account; it may be attacker persistence."),
    ("NS-009", "AutoBlock brute-force protection enabled", "Accounts", "high",
     "Enable AutoBlock: block after 10 failed attempts within 5 minutes."),
    ("NS-010", "No brute-force / external sign-in activity", "Accounts", "high",
     "Investigate external successful sign-ins and brute-force bursts; "
     "block the source IPs and rotate affected credentials."),
    ("NS-011", "Firewall enabled", "Network / firewall", "high",
     "Enable the DSM firewall on every interface."),
    ("NS-012", "Firewall default policy is deny", "Network / firewall", "high",
     "Set the firewall default policy for unmatched traffic to deny/drop."),
    ("NS-013", "No allow-any-source firewall rules", "Network / firewall",
     "critical",
     "Remove every firewall rule that allows any source (0.0.0.0/0); "
     "allow only your LAN/VPN CIDRs."),
    ("NS-014", "DSM web ports not exposed to the internet", "Network / firewall",
     "critical",
     "Close ports 5000/5001 on the router/firewall; reach DSM only over "
     "LAN or VPN."),
    ("NS-015", "SMB ports not exposed to the internet", "Network / firewall",
     "critical",
     "Close ports 139/445 on the router/firewall. SMB must never face "
     "the internet."),
    ("NS-016", "NFS ports not exposed to the internet", "Network / firewall",
     "critical",
     "Close ports 111/2049 on the router/firewall. NFS must never face "
     "the internet."),
    ("NS-017", "SSH / Telnet not exposed to the internet", "Network / firewall",
     "high",
     "Close ports 22/23 on the router/firewall; use a VPN for remote "
     "shell access."),
    ("NS-018", "QuickConnect disabled", "Exposure", "high",
     "Disable QuickConnect (and its automatic router port forwarding)."),
    ("NS-019", "DDNS not advertising the NAS", "Exposure", "medium",
     "Disable DDNS for the NAS, or confirm the hostname does not resolve "
     "to an exposed DSM port."),
    ("NS-020", "UPnP / router port forwarding disabled", "Exposure", "high",
     "Disable UPnP/NAT-PMP port forwarding in DSM and on the router; "
     "remove DSM-managed forwarding rules."),
    ("NS-021", "SMB1 disabled (minimum SMB2)", "Services", "high",
     "Set the minimum SMB protocol to SMB2 (disable SMB1)."),
    ("NS-022", "SMB encryption enabled", "Services", "medium",
     "Enable SMB encryption / signing for all shares."),
    ("NS-023", "NFS access restricted", "Services", "high",
     "Restrict NFS exports to specific LAN hosts/CIDRs with root "
     "squashing; never export to '*'."),
    ("NS-024", "Insecure services off (FTP / Telnet)", "Services", "medium",
     "Disable FTP and Telnet; use SFTP/FTPS or the DSM web UI instead."),
    ("NS-025", "SSH hardened or disabled", "Services", "medium",
     "Disable SSH if unused; otherwise key-only auth, no root login, "
     "non-default port."),
    ("NS-026", "Snapshot schedule on every share", "Backup / snapshots", "high",
     "Create a daily snapshot schedule on every shared folder."),
    ("NS-027", "Snapshot retention of at least 14 days", "Backup / snapshots",
     "medium",
     "Set snapshot retention to at least 14 days on every share."),
    ("NS-028", "Immutable (WORM) snapshots where supported", "Backup / snapshots",
     "medium",
     "Enable immutable/WORM snapshots on supported models; skip only "
     "where the model does not support them."),
    ("NS-029", "Off-site backup configured", "Backup / snapshots", "high",
     "Configure Hyper Backup (or equivalent) to an off-site / separate "
     "destination and verify a restore."),
    ("NS-030", "Backup isolated from the NAS", "Backup / snapshots", "medium",
     "Keep at least one backup copy off the NAS (separate device, "
     "immutable or offline) — a same-volume copy is not a backup."),
    ("NS-031", "No ransomware files / ransom notes", "Incident indicators",
     "critical",
     "STOP: if *.L0CK3D files or read-me3.txt exist, do not pay, do not "
     "delete evidence — isolate the NAS and follow incident response."),
    ("NS-032", "No CVE-2024-10441 exploit indicators", "Incident indicators",
     "critical",
     "Investigate any PLUGIN_VALUE_END / LD_PRELOAD / LD_DEBUG_OUTPUT "
     "markers or known IOC IPs in logs; treat as a suspected breach."),
]

CHECK_META = {c[0]: c for c in CHECKS}
CHECK_IDS = [c[0] for c in CHECKS]


def _result(check_id, status, detail):
    meta = CHECK_META[check_id]
    return Result(meta[0], meta[1], meta[2], meta[3], status, detail, meta[4])


def _missing(cfg, *path):
    """True when a whole config section is absent (check must SKIP)."""
    cur = cfg
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return True
        cur = cur[key]
    return False


# ---------------------------------------------------------------------------
# Individual checks. Each returns a Result. All are pure functions of cfg.
# ---------------------------------------------------------------------------

def check_ns_001(cfg):
    if _missing(cfg, "dsm", "version"):
        return _result("NS-001", "SKIP", "DSM version not present in export.")
    version = parse_version(dig(cfg, "dsm", "version"))
    if version is None:
        return _result("NS-001", "SKIP",
                       "DSM version %r is not parseable." % dig(cfg, "dsm", "version"))
    if version < PATCHED_MIN_VERSION:
        return _result("NS-001", "FAIL",
                       "DSM %s is below 7.2; no fix exists for the campaign "
                       "advisories on this branch." % dig(cfg, "dsm", "version"))
    return _result("NS-001", "PASS", "DSM %s is a supported branch."
                   % dig(cfg, "dsm", "version"))


def check_ns_002(cfg):
    if _missing(cfg, "dsm", "patched_advisories"):
        return _result("NS-002", "SKIP",
                       "Patched-advisory list not present in export.")
    patched = [str(a).upper() for a in dig(cfg, "dsm", "patched_advisories") or []]
    missing = [a for a in REQUIRED_PATCHES if a not in patched]
    if missing:
        return _result("NS-002", "FAIL",
                       "Unpatched advisories: %s." % ", ".join(missing))
    return _result("NS-002", "PASS",
                   "Patched for SA-26:13, SA-26:18 and SA-26:19.")


def check_ns_003(cfg):
    if _missing(cfg, "dsm", "auto_update"):
        return _result("NS-003", "SKIP", "Auto-update setting not in export.")
    mode = str(dig(cfg, "dsm", "auto_update")).lower()
    if mode in ("install", "auto", "automatic"):
        return _result("NS-003", "PASS", "DSM installs important updates automatically.")
    if mode in ("notify", "notification"):
        return _result("NS-003", "WARN",
                       "DSM only notifies about updates; it does not install them.")
    return _result("NS-003", "FAIL", "DSM automatic updates are off.")


def _accounts(cfg):
    accounts = dig(cfg, "accounts")
    if isinstance(accounts, list):
        return [a for a in accounts if isinstance(a, dict)]
    return []


def _admin_accounts(cfg):
    return [a for a in _accounts(cfg)
            if a.get("admin") is True or a.get("is_admin") is True
            or str(a.get("role", "")).lower() == "admin"]


def check_ns_004(cfg):
    if _missing(cfg, "accounts"):
        return _result("NS-004", "SKIP", "Account list not present in export.")
    for account in _accounts(cfg):
        if str(account.get("name", "")).lower() == "admin":
            if account.get("enabled", True):
                return _result("NS-004", "FAIL",
                               "Built-in 'admin' account is enabled.")
            return _result("NS-004", "PASS",
                           "Built-in 'admin' account is disabled.")
    return _result("NS-004", "SKIP",
                   "No built-in 'admin' account found in export.")


def check_ns_005(cfg):
    if _missing(cfg, "accounts"):
        return _result("NS-005", "SKIP", "Account list not present in export.")
    admins = [a for a in _admin_accounts(cfg) if a.get("enabled", True)]
    if not admins:
        return _result("NS-005", "SKIP",
                       "No enabled administrator accounts in export.")
    without = [a.get("name", "?") for a in admins
               if not a.get("two_factor") and not a.get("2fa")]
    if without:
        return _result("NS-005", "FAIL",
                       "Admins without 2-step verification: %s."
                       % ", ".join(without))
    return _result("NS-005", "PASS",
                   "All %d admin account(s) use 2-step verification." % len(admins))


def check_ns_006(cfg):
    if _missing(cfg, "accounts"):
        return _result("NS-006", "SKIP", "Account list not present in export.")
    bad = [a.get("name", "?") for a in _accounts(cfg)
           if a.get("default_password") or a.get("weak_password")]
    if bad:
        return _result("NS-006", "FAIL",
                       "Default/weak password on: %s." % ", ".join(bad))
    return _result("NS-006", "PASS",
                   "No account is flagged with a default or weak password.")


def check_ns_007(cfg):
    if _missing(cfg, "password_policy"):
        return _result("NS-007", "SKIP", "Password policy not present in export.")
    policy = dig(cfg, "password_policy") or {}
    min_len = policy.get("min_length", 0)
    try:
        min_len = int(min_len)
    except (TypeError, ValueError):
        min_len = 0
    if min_len >= 12 and policy.get("require_mixed_case") and policy.get("require_numbers"):
        return _result("NS-007", "PASS",
                       "Password policy requires %d+ chars, mixed case and numbers."
                       % min_len)
    if min_len >= 8:
        return _result("NS-007", "WARN",
                       "Password policy is weak (min length %d, mixed-case=%s, "
                       "numbers=%s)." % (min_len, bool(policy.get("require_mixed_case")),
                                          bool(policy.get("require_numbers"))))
    return _result("NS-007", "FAIL",
                   "Password policy is missing or very weak (min length %s)."
                   % min_len)


def check_ns_008(cfg):
    if _missing(cfg, "accounts"):
        return _result("NS-008", "SKIP", "Account list not present in export.")
    suspicious = []
    for account in _accounts(cfg):
        name = str(account.get("name", "")).lower()
        if account.get("suspicious") or account.get("uid") == 0 and name != "root":
            suspicious.append(account.get("name", "?"))
        elif any(bad in name for bad in SUSPICIOUS_ACCOUNT_NAMES):
            suspicious.append(account.get("name", "?"))
    if suspicious:
        return _result("NS-008", "FAIL",
                       "Suspicious privileged account(s): %s." % ", ".join(suspicious))
    admins = _admin_accounts(cfg)
    if len(admins) > 3:
        return _result("NS-008", "WARN",
                       "%d administrator accounts exist; review whether all are needed."
                       % len(admins))
    return _result("NS-008", "PASS", "No unknown privileged accounts found.")


def check_ns_009(cfg):
    if _missing(cfg, "autoblock"):
        return _result("NS-009", "SKIP", "AutoBlock setting not present in export.")
    autoblock = dig(cfg, "autoblock") or {}
    if not autoblock.get("enabled"):
        return _result("NS-009", "FAIL", "AutoBlock is disabled.")
    attempts = autoblock.get("attempts", 10)
    try:
        attempts = int(attempts)
    except (TypeError, ValueError):
        attempts = 10
    if attempts > 10:
        return _result("NS-009", "WARN",
                       "AutoBlock allows %d attempts before blocking; use 10 or fewer."
                       % attempts)
    return _result("NS-009", "PASS",
                   "AutoBlock enabled (%d attempts within %s minutes)."
                   % (attempts, autoblock.get("within_minutes", 5)))


def check_ns_010(cfg):
    if _missing(cfg, "signins"):
        return _result("NS-010", "SKIP", "Sign-in log summary not in export.")
    signins = dig(cfg, "signins") or {}
    external = signins.get("external_successful", []) or []
    if external:
        return _result("NS-010", "FAIL",
                       "Successful sign-ins from outside the LAN: %s."
                       % ", ".join(str(x) for x in external[:5]))
    failed = signins.get("failed_24h", 0)
    try:
        failed = int(failed)
    except (TypeError, ValueError):
        failed = 0
    if failed > 100:
        return _result("NS-010", "FAIL",
                       "%d failed sign-ins in 24h — active brute force." % failed)
    if failed > 20:
        return _result("NS-010", "WARN",
                       "%d failed sign-ins in 24h — possible brute force." % failed)
    return _result("NS-010", "PASS",
                   "%d failed sign-ins in 24h, none successful from outside." % failed)


def check_ns_011(cfg):
    if _missing(cfg, "firewall", "enabled"):
        return _result("NS-011", "SKIP", "Firewall setting not present in export.")
    if dig(cfg, "firewall", "enabled"):
        return _result("NS-011", "PASS", "Firewall is enabled.")
    return _result("NS-011", "FAIL", "Firewall is disabled.")


def check_ns_012(cfg):
    if _missing(cfg, "firewall", "default_policy"):
        return _result("NS-012", "SKIP", "Firewall default policy not in export.")
    policy = str(dig(cfg, "firewall", "default_policy")).lower()
    if policy in ("deny", "drop", "block"):
        return _result("NS-012", "PASS", "Firewall default policy is %s." % policy)
    return _result("NS-012", "FAIL",
                   "Firewall default policy is '%s' (allows unmatched traffic)."
                   % policy)


def check_ns_013(cfg):
    if _missing(cfg, "firewall", "rules"):
        return _result("NS-013", "SKIP", "Firewall rules not present in export.")
    bad = []
    for rule in dig(cfg, "firewall", "rules") or []:
        if not isinstance(rule, dict):
            continue
        source = str(rule.get("source", "")).lower()
        action = str(rule.get("action", "")).lower()
        if action in ("allow", "accept") and source in ("all", "any", "0.0.0.0/0", "*"):
            bad.append(rule.get("name", "unnamed rule"))
    if bad:
        return _result("NS-013", "FAIL",
                       "Allow-any-source rule(s): %s." % ", ".join(bad))
    return _result("NS-013", "PASS", "No allow-any-source firewall rules.")


def _exposed(cfg):
    return normalise_ports(dig(cfg, "network", "exposed_ports"))


def check_ns_014(cfg):
    if _missing(cfg, "network", "exposed_ports"):
        return _result("NS-014", "SKIP", "Exposed-port list not present in export.")
    hit = sorted(set(_exposed(cfg)) & set(DSM_PORTS))
    if hit:
        return _result("NS-014", "FAIL",
                       "DSM web port(s) exposed to the internet: %s."
                       % ", ".join(map(str, hit)))
    return _result("NS-014", "PASS", "DSM web ports 5000/5001 are not exposed.")


def check_ns_015(cfg):
    if _missing(cfg, "network", "exposed_ports"):
        return _result("NS-015", "SKIP", "Exposed-port list not present in export.")
    hit = sorted(set(_exposed(cfg)) & set(SMB_PORTS))
    if hit:
        return _result("NS-015", "FAIL",
                       "SMB port(s) exposed to the internet: %s."
                       % ", ".join(map(str, hit)))
    return _result("NS-015", "PASS", "SMB ports 139/445 are not exposed.")


def check_ns_016(cfg):
    if _missing(cfg, "network", "exposed_ports"):
        return _result("NS-016", "SKIP", "Exposed-port list not present in export.")
    hit = sorted(set(_exposed(cfg)) & set(NFS_PORTS))
    if hit:
        return _result("NS-016", "FAIL",
                       "NFS port(s) exposed to the internet: %s."
                       % ", ".join(map(str, hit)))
    return _result("NS-016", "PASS", "NFS ports 111/2049 are not exposed.")


def check_ns_017(cfg):
    if _missing(cfg, "network", "exposed_ports"):
        return _result("NS-017", "SKIP", "Exposed-port list not present in export.")
    hit = sorted(set(_exposed(cfg)) & set(SSH_TELNET_PORTS))
    if hit:
        return _result("NS-017", "FAIL",
                       "SSH/Telnet port(s) exposed to the internet: %s."
                       % ", ".join(map(str, hit)))
    return _result("NS-017", "PASS", "SSH/Telnet ports 22/23 are not exposed.")


def check_ns_018(cfg):
    if _missing(cfg, "quickconnect", "enabled"):
        return _result("NS-018", "SKIP", "QuickConnect setting not in export.")
    if dig(cfg, "quickconnect", "enabled"):
        return _result("NS-018", "FAIL", "QuickConnect is enabled.")
    return _result("NS-018", "PASS", "QuickConnect is disabled.")


def check_ns_019(cfg):
    if _missing(cfg, "ddns", "enabled"):
        return _result("NS-019", "SKIP", "DDNS setting not present in export.")
    if dig(cfg, "ddns", "enabled"):
        host = dig(cfg, "ddns", "hostname") or "unknown hostname"
        return _result("NS-019", "WARN",
                       "DDNS is enabled (%s); the NAS is reachable by name." % host)
    return _result("NS-019", "PASS", "DDNS is disabled.")


def check_ns_020(cfg):
    if _missing(cfg, "upnp"):
        return _result("NS-020", "SKIP", "UPnP setting not present in export.")
    upnp = dig(cfg, "upnp") or {}
    rules = upnp.get("rules", []) or []
    if upnp.get("enabled") or rules:
        return _result("NS-020", "FAIL",
                       "UPnP/router port forwarding is enabled (%d rule(s))."
                       % len(rules))
    return _result("NS-020", "PASS", "UPnP/router port forwarding is disabled.")


def check_ns_021(cfg):
    if _missing(cfg, "services", "smb"):
        return _result("NS-021", "SKIP", "SMB settings not present in export.")
    smb = dig(cfg, "services", "smb") or {}
    if not smb.get("enabled", True):
        return _result("NS-021", "PASS", "SMB is disabled.")
    minimum = str(smb.get("min_protocol", "")).upper().replace(" ", "")
    if minimum in ("SMB2", "SMB2.0", "SMB2.1", "SMB3", "SMB3.0", "SMB3.1.1", "2", "3"):
        return _result("NS-021", "PASS", "Minimum SMB protocol is %s." % minimum)
    return _result("NS-021", "FAIL",
                   "SMB allows SMB1 (min protocol %s)." % (minimum or "unknown"))


def check_ns_022(cfg):
    if _missing(cfg, "services", "smb"):
        return _result("NS-022", "SKIP", "SMB settings not present in export.")
    smb = dig(cfg, "services", "smb") or {}
    if not smb.get("enabled", True):
        return _result("NS-022", "PASS", "SMB is disabled.")
    if smb.get("encryption"):
        return _result("NS-022", "PASS", "SMB encryption is enabled.")
    return _result("NS-022", "WARN", "SMB encryption is disabled.")


def check_ns_023(cfg):
    if _missing(cfg, "services", "nfs"):
        return _result("NS-023", "SKIP", "NFS settings not present in export.")
    nfs = dig(cfg, "services", "nfs") or {}
    if not nfs.get("enabled"):
        return _result("NS-023", "PASS", "NFS is disabled.")
    hosts = nfs.get("allowed_hosts", []) or []
    if any(str(h) in ("*", "0.0.0.0/0", "all") for h in hosts):
        return _result("NS-023", "FAIL", "NFS is exported to '*' (any host).")
    if not hosts:
        return _result("NS-023", "WARN", "NFS is enabled with no host restriction listed.")
    if not nfs.get("root_squash", True):
        return _result("NS-023", "WARN", "NFS is enabled without root squashing.")
    return _result("NS-023", "PASS",
                   "NFS restricted to: %s." % ", ".join(str(h) for h in hosts))


def check_ns_024(cfg):
    services = dig(cfg, "services") or {}
    if not services:
        return _result("NS-024", "SKIP", "Service settings not present in export.")
    on = []
    if dig(cfg, "services", "ftp", "enabled"):
        on.append("FTP")
    if dig(cfg, "services", "telnet", "enabled"):
        on.append("Telnet")
    if "Telnet" in on:
        return _result("NS-024", "FAIL", "Telnet is enabled: %s." % ", ".join(on))
    if on:
        return _result("NS-024", "WARN", "Insecure service(s) enabled: %s." % ", ".join(on))
    return _result("NS-024", "PASS", "FTP and Telnet are disabled.")


def check_ns_025(cfg):
    if _missing(cfg, "services", "ssh"):
        return _result("NS-025", "SKIP", "SSH settings not present in export.")
    ssh = dig(cfg, "services", "ssh") or {}
    if not ssh.get("enabled"):
        return _result("NS-025", "PASS", "SSH is disabled.")
    if ssh.get("permit_root_login"):
        return _result("NS-025", "FAIL", "SSH permits root login.")
    if ssh.get("password_auth", True):
        return _result("NS-025", "WARN",
                       "SSH allows password authentication; use key-only auth.")
    return _result("NS-025", "PASS", "SSH is key-only, no root login.")


def _shares(cfg):
    shares = dig(cfg, "backup", "shares")
    if isinstance(shares, list):
        return [s for s in shares if isinstance(s, dict)]
    return []


def check_ns_026(cfg):
    if _missing(cfg, "backup", "shares"):
        return _result("NS-026", "SKIP", "Share/snapshot data not present in export.")
    shares = _shares(cfg)
    if not shares:
        return _result("NS-026", "SKIP", "No shared folders listed in export.")
    missing = [s.get("name", "?") for s in shares
               if not dig(s, "snapshot", "enabled")]
    if missing:
        return _result("NS-026", "FAIL",
                       "No snapshot schedule on: %s." % ", ".join(missing))
    return _result("NS-026", "PASS",
                   "All %d share(s) have a snapshot schedule." % len(shares))


def check_ns_027(cfg):
    if _missing(cfg, "backup", "shares"):
        return _result("NS-027", "SKIP", "Share/snapshot data not present in export.")
    shares = _shares(cfg)
    if not shares:
        return _result("NS-027", "SKIP", "No shared folders listed in export.")
    short = []
    for share in shares:
        retention = dig(share, "snapshot", "retention_days")
        try:
            retention = int(retention) if retention is not None else 0
        except (TypeError, ValueError):
            retention = 0
        if retention < 14:
            short.append("%s (%s days)" % (share.get("name", "?"), retention))
    if short:
        return _result("NS-027", "FAIL",
                       "Snapshot retention under 14 days on: %s." % ", ".join(short))
    return _result("NS-027", "PASS", "Snapshot retention is 14+ days on all shares.")


def check_ns_028(cfg):
    if _missing(cfg, "backup", "shares"):
        return _result("NS-028", "SKIP", "Share/snapshot data not present in export.")
    shares = _shares(cfg)
    if not shares:
        return _result("NS-028", "SKIP", "No shared folders listed in export.")
    if dig(cfg, "backup", "worm_supported") is False:
        return _result("NS-028", "SKIP",
                       "Model does not support immutable (WORM) snapshots.")
    off = [s.get("name", "?") for s in shares
           if not dig(s, "snapshot", "immutable")]
    if off:
        return _result("NS-028", "WARN",
                       "Immutable snapshots off on: %s." % ", ".join(off))
    return _result("NS-028", "PASS", "Immutable snapshots enabled on all shares.")


def check_ns_029(cfg):
    if _missing(cfg, "backup", "hyper_backup"):
        return _result("NS-029", "SKIP", "Backup configuration not in export.")
    backup = dig(cfg, "backup", "hyper_backup") or {}
    if backup.get("enabled") and backup.get("destination"):
        return _result("NS-029", "PASS",
                       "Off-site backup configured to %s." % backup["destination"])
    if backup.get("enabled"):
        return _result("NS-029", "WARN", "Backup enabled but no destination recorded.")
    return _result("NS-029", "FAIL", "No off-site backup is configured.")


def check_ns_030(cfg):
    if _missing(cfg, "backup"):
        return _result("NS-030", "SKIP", "Backup configuration not in export.")
    backup = dig(cfg, "backup") or {}
    if backup.get("backup_isolated") or backup.get("offline_copy"):
        return _result("NS-030", "PASS",
                       "A backup copy is isolated/offline from the NAS.")
    if dig(cfg, "backup", "hyper_backup", "enabled"):
        return _result("NS-030", "WARN",
                       "Backup exists but isolation (offline/immutable copy) "
                       "is not confirmed.")
    return _result("NS-030", "FAIL",
                   "No isolated backup copy — ransomware could encrypt the "
                   "only backup too.")


def check_ns_031(cfg):
    if _missing(cfg, "incident", "ransom_files"):
        return _result("NS-031", "SKIP", "Ransom-file scan results not in export.")
    files = dig(cfg, "incident", "ransom_files") or []
    hits = []
    for path in files:
        name = str(path).lower()
        base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if any(name.endswith(ext) for ext in RANSOM_EXTENSIONS) \
                or base in RANSOM_NOTE_NAMES:
            hits.append(path)
    if hits:
        return _result("NS-031", "FAIL",
                       "Ransomware artifact(s) found: %s." % ", ".join(hits[:5]))
    return _result("NS-031", "PASS",
                   "No *.L0CK3D files or ransom notes in the scan results.")


def check_ns_032(cfg):
    if _missing(cfg, "incident"):
        return _result("NS-032", "SKIP", "Incident/log data not present in export.")
    incident = dig(cfg, "incident") or {}
    markers = incident.get("log_ioc_markers", []) or []
    hits = [m for m in markers
            if any(marker in str(m) for marker in EXPLOIT_IOC_MARKERS)]
    ioc_ips = incident.get("ioc_ips", []) or []
    if hits or ioc_ips:
        return _result("NS-032", "FAIL",
                       "Exploit indicators: markers=%s, IOC IPs=%s."
                       % (", ".join(hits[:3]) or "none",
                          ", ".join(str(x) for x in ioc_ips[:3]) or "none"))
    return _result("NS-032", "PASS", "No CVE-2024-10441 indicators in the logs.")


CHECK_FUNCS = {cid: globals()["check_" + cid.lower().replace("-", "_")]
               for cid in CHECK_IDS}


def run_checks(cfg, only=None):
    """Run all (or selected) checks against a config dict."""
    if not isinstance(cfg, dict):
        raise NasSeekerError("Config must be a JSON object.")
    ids = only or CHECK_IDS
    unknown = [i for i in ids if i not in CHECK_META]
    if unknown:
        raise NasSeekerError("Unknown check id(s): %s" % ", ".join(unknown))
    return [CHECK_FUNCS[cid](cfg) for cid in ids]


def score_results(results):
    """Return (score 0-100, grade letter) for a list of Results."""
    score = 100
    for result in results:
        if result.status == "FAIL":
            score -= FAIL_POINTS[result.severity]
        elif result.status == "WARN":
            score -= WARN_POINTS[result.severity]
    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def summarise(results):
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    for result in results:
        counts[result.status] += 1
    score, grade = score_results(results)
    return {"total": len(results), "counts": counts,
            "score": score, "grade": grade}


# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

def load_config(path):
    """Load a JSON config export. Raises NasSeekerError on any problem."""
    if not os.path.exists(path):
        raise NasSeekerError("Config file not found: %s" % path)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        raise NasSeekerError("Invalid JSON in %s: %s" % (path, exc))
    except OSError as exc:
        raise NasSeekerError("Cannot read %s: %s" % (path, exc))
    if not isinstance(data, dict):
        raise NasSeekerError("Config must be a JSON object, not %s."
                             % type(data).__name__)
    return data


# ---------------------------------------------------------------------------
# Fix — remediation plan + fixed config (never touches a live device)
# ---------------------------------------------------------------------------

# check id -> "auto" (safe to apply to a config file) or "manual" (a human
# must do it on the NAS: upgrades, password rotations, investigations).
FIX_KIND = {
    "NS-001": "manual", "NS-002": "manual", "NS-003": "auto",
    "NS-004": "auto", "NS-005": "manual", "NS-006": "manual",
    "NS-007": "auto", "NS-008": "manual", "NS-009": "auto",
    "NS-010": "manual", "NS-011": "auto", "NS-012": "auto",
    "NS-013": "auto", "NS-014": "auto", "NS-015": "auto",
    "NS-016": "auto", "NS-017": "auto", "NS-018": "auto",
    "NS-019": "auto", "NS-020": "auto", "NS-021": "auto",
    "NS-022": "auto", "NS-023": "auto", "NS-024": "auto",
    "NS-025": "auto", "NS-026": "auto", "NS-027": "auto",
    "NS-028": "auto", "NS-029": "manual", "NS-030": "manual",
    "NS-031": "manual", "NS-032": "manual",
}

DANGEROUS_PORTS = set(DSM_PORTS) | set(SMB_PORTS) | set(NFS_PORTS) \
    | set(SSH_TELNET_PORTS)


def _ensure(cfg, *keys):
    cur = cfg
    for key in keys:
        cur = cur.setdefault(key, {})
    return cur


def apply_fix(cfg, check_id):
    """Apply the safe automatic fix for one check to a config copy.

    Returns True when a change was made, False when nothing applied
    (already fixed, manual-only, or section missing).
    """
    if FIX_KIND.get(check_id) != "auto":
        return False
    if check_id == "NS-003":
        _ensure(cfg, "dsm")["auto_update"] = "install"
    elif check_id == "NS-004":
        for account in _accounts(cfg):
            if str(account.get("name", "")).lower() == "admin":
                account["enabled"] = False
                return True
        return False
    elif check_id == "NS-007":
        policy = _ensure(cfg, "password_policy")
        policy["min_length"] = max(int(policy.get("min_length") or 0), 12)
        policy["require_mixed_case"] = True
        policy["require_numbers"] = True
    elif check_id == "NS-009":
        autoblock = _ensure(cfg, "autoblock")
        autoblock["enabled"] = True
        autoblock["attempts"] = 10
        autoblock["within_minutes"] = 5
    elif check_id == "NS-011":
        _ensure(cfg, "firewall")["enabled"] = True
    elif check_id == "NS-012":
        _ensure(cfg, "firewall")["default_policy"] = "deny"
    elif check_id == "NS-013":
        rules = dig(cfg, "firewall", "rules")
        if not isinstance(rules, list):
            return False
        kept = [r for r in rules if not (
            isinstance(r, dict)
            and str(r.get("action", "")).lower() in ("allow", "accept")
            and str(r.get("source", "")).lower() in ("all", "any", "0.0.0.0/0", "*"))]
        if len(kept) == len(rules):
            return False
        cfg["firewall"]["rules"] = kept
    elif check_id in ("NS-014", "NS-015", "NS-016", "NS-017"):
        ports = dig(cfg, "network", "exposed_ports")
        if not isinstance(ports, list):
            return False
        kept = [p for p in ports if not (normalise_ports([p]) & DANGEROUS_PORTS)]
        if len(kept) == len(ports):
            return False
        cfg["network"]["exposed_ports"] = kept
    elif check_id == "NS-018":
        _ensure(cfg, "quickconnect")["enabled"] = False
    elif check_id == "NS-019":
        _ensure(cfg, "ddns")["enabled"] = False
    elif check_id == "NS-020":
        upnp = _ensure(cfg, "upnp")
        upnp["enabled"] = False
        upnp["rules"] = []
    elif check_id == "NS-021":
        smb = _ensure(cfg, "services", "smb")
        if smb.get("enabled", True):
            smb["min_protocol"] = "SMB2"
    elif check_id == "NS-022":
        _ensure(cfg, "services", "smb")["encryption"] = True
    elif check_id == "NS-023":
        nfs = _ensure(cfg, "services", "nfs")
        if nfs.get("enabled"):
            nfs["allowed_hosts"] = ["192.168.0.0/16", "10.0.0.0/8"]
            nfs["root_squash"] = True
    elif check_id == "NS-024":
        services = _ensure(cfg, "services")
        services["ftp"] = {"enabled": False}
        services["telnet"] = {"enabled": False}
    elif check_id == "NS-025":
        ssh = _ensure(cfg, "services", "ssh")
        if ssh.get("enabled"):
            ssh["password_auth"] = False
            ssh["permit_root_login"] = False
    elif check_id == "NS-026":
        shares = dig(cfg, "backup", "shares")
        if not isinstance(shares, list):
            return False
        changed = False
        for share in shares:
            snapshot = share.setdefault("snapshot", {})
            if not snapshot.get("enabled"):
                snapshot["enabled"] = True
                snapshot["schedule"] = "daily 03:30"
                changed = True
        return changed
    elif check_id == "NS-027":
        shares = dig(cfg, "backup", "shares")
        if not isinstance(shares, list):
            return False
        changed = False
        for share in shares:
            snapshot = share.setdefault("snapshot", {})
            try:
                retention = int(snapshot.get("retention_days") or 0)
            except (TypeError, ValueError):
                retention = 0
            if retention < 14:
                snapshot["retention_days"] = 14
                changed = True
        return changed
    elif check_id == "NS-028":
        if dig(cfg, "backup", "worm_supported") is False:
            return False
        shares = dig(cfg, "backup", "shares")
        if not isinstance(shares, list):
            return False
        changed = False
        for share in shares:
            snapshot = share.setdefault("snapshot", {})
            if not snapshot.get("immutable"):
                snapshot["immutable"] = True
                changed = True
        return changed
    else:
        return False
    return True


def build_fix_plan(cfg, results, only=None):
    """Build a remediation plan for failing/warning checks.

    Returns (plan_steps, fixed_config). plan_steps is a list of dicts with
    id/title/kind/action. fixed_config is a deep copy with auto fixes applied.
    """
    fixed = copy.deepcopy(cfg)
    steps = []
    for result in results:
        if result.status not in ("FAIL", "WARN"):
            continue
        if only and result.check_id not in only:
            continue
        kind = FIX_KIND.get(result.check_id, "manual")
        applied = False
        if kind == "auto":
            applied = apply_fix(fixed, result.check_id)
        steps.append({
            "id": result.check_id,
            "title": result.title,
            "severity": result.severity,
            "status": result.status,
            "kind": kind,
            "applied": applied,
            "action": result.remediation,
        })
    return steps, fixed


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

STATUS_ICON = {"PASS": "[PASS]", "WARN": "[WARN]", "FAIL": "[FAIL]", "SKIP": "[SKIP]"}


def render_text_report(results, source="config"):
    summary = summarise(results)
    lines = []
    lines.append("NasSeeker audit — %s" % source)
    lines.append("Score: %d/100 (grade %s)  |  %d checks: %d PASS, %d WARN, "
                 "%d FAIL, %d SKIP"
                 % (summary["score"], summary["grade"], summary["total"],
                    summary["counts"]["PASS"], summary["counts"]["WARN"],
                    summary["counts"]["FAIL"], summary["counts"]["SKIP"]))
    lines.append("")
    current_category = None
    for result in results:
        if result.category != current_category:
            current_category = result.category
            lines.append("== %s ==" % current_category)
        lines.append("%s %s %-28s %s"
                    % (STATUS_ICON[result.status], result.check_id,
                       result.title, result.detail))
        if result.status in ("FAIL", "WARN"):
            lines.append("      -> %s" % result.remediation)
    lines.append("")
    if summary["counts"]["FAIL"]:
        lines.append("Result: FAIL — %d check(s) need attention before this "
                     "NAS is safe to expose." % summary["counts"]["FAIL"])
    elif summary["counts"]["WARN"]:
        lines.append("Result: PASS with warnings — no failures, %d warning(s) "
                     "to review." % summary["counts"]["WARN"])
    else:
        lines.append("Result: PASS — no failures or warnings.")
    lines.append("Note: this audits a config export / checklist only. It does "
                 "not connect to a live NAS.")
    return "\n".join(lines)


def render_json_report(results, source="config"):
    summary = summarise(results)
    return {
        "tool": "nasseeker",
        "version": __version__,
        "source": source,
        "summary": summary,
        "results": [r.to_dict() for r in results],
    }


def render_fix_report(steps, before, after, fixed_path=None):
    lines = []
    lines.append("NasSeeker remediation plan")
    lines.append("Before: %d FAIL / %d WARN (score %d)  ->  After: %d FAIL / "
                 "%d WARN (score %d)"
                 % (before["counts"]["FAIL"], before["counts"]["WARN"],
                    before["score"], after["counts"]["FAIL"],
                    after["counts"]["WARN"], after["score"]))
    lines.append("")
    auto = [s for s in steps if s["kind"] == "auto"]
    manual = [s for s in steps if s["kind"] == "manual"]
    if auto:
        lines.append("== Automatic fixes (applied to the fixed config) ==")
        for step in auto:
            mark = "applied" if step["applied"] else "no change needed / skipped"
            lines.append("- [%s] %s — %s (%s)"
                         % (step["id"], step["title"], mark, step["status"]))
        lines.append("")
    if manual:
        lines.append("== Manual steps (do these on the NAS yourself) ==")
        for step in manual:
            lines.append("- [%s] %s (%s, %s)"
                         % (step["id"], step["title"], step["severity"],
                            step["status"]))
            lines.append("  %s" % step["action"])
        lines.append("")
    if fixed_path:
        lines.append("Fixed config written to: %s" % fixed_path)
        lines.append("Review it, then apply the settings in DSM and re-audit.")
    else:
        lines.append("Dry run — no fixed config written. Re-run without "
                     "--dry-run to write one.")
    lines.append("NasSeeker never touches a live device.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Checklist mode
# ---------------------------------------------------------------------------

def checklist_items():
    """All checks as checklist entries: (id, category, title, how to verify)."""
    verify = {
        "NS-001": "Control Panel > Update & Restore: note the DSM version.",
        "NS-002": "Update & Restore: confirm the SA-26:13/18/19 updates are installed.",
        "NS-003": "Update & Restore > Update Settings: automatic install on?",
        "NS-004": "Control Panel > User & Group: is built-in 'admin' disabled?",
        "NS-005": "User & Group > each admin: is 2-step verification on?",
        "NS-006": "Confirm no account still uses a default or weak password.",
        "NS-007": "User & Group > Advanced: password policy min length 12+?",
        "NS-008": "User & Group: any admin account you do not recognise?",
        "NS-009": "Control Panel > Security > Protection: AutoBlock on?",
        "NS-010": "Log Center: failed sign-ins in 24h, any external successes?",
        "NS-011": "Control Panel > Security > Firewall: firewall enabled?",
        "NS-012": "Firewall profile: default rule for unmatched traffic = deny?",
        "NS-013": "Firewall rules: any rule allowing source 'all'?",
        "NS-014": "Router port forwards: are 5000/5001 forwarded to the NAS?",
        "NS-015": "Router port forwards: are 139/445 forwarded to the NAS?",
        "NS-016": "Router port forwards: are 111/2049 forwarded to the NAS?",
        "NS-017": "Router port forwards: are 22/23 forwarded to the NAS?",
        "NS-018": "Control Panel > QuickConnect: is QuickConnect off?",
        "NS-019": "Control Panel > External Access > DDNS: is DDNS off?",
        "NS-020": "External Access > Router Configuration: UPnP rules present?",
        "NS-021": "Control Panel > File Services > SMB: min protocol SMB2+?",
        "NS-022": "File Services > SMB > Advanced: encryption enabled?",
        "NS-023": "File Services > NFS: exports restricted to LAN hosts?",
        "NS-024": "File Services: FTP and Telnet disabled?",
        "NS-025": "Control Panel > Terminal: SSH off, or key-only + no root?",
        "NS-026": "Snapshot Replication: schedule on every shared folder?",
        "NS-027": "Snapshot Replication: retention 14 days or more?",
        "NS-028": "Snapshot Replication: immutable snapshots on (if supported)?",
        "NS-029": "Hyper Backup: off-site backup task exists and ran?",
        "NS-030": "Is at least one backup copy offline / on another device?",
        "NS-031": "File Station search: any *.L0CK3D files or read-me3.txt?",
        "NS-032": "Log Center: any PLUGIN_VALUE_END / LD_PRELOAD markers?",
    }
    items = []
    for check_id, title, category, severity, _remediation in CHECKS:
        items.append({
            "id": check_id,
            "title": title,
            "category": category,
            "severity": severity,
            "verify": verify.get(check_id, ""),
        })
    return items


def run_checklist_interactive(input_fn=input, print_fn=print):
    """Ask yes/no/skip for each check; return a list of answer dicts."""
    answers = []
    print_fn("NasSeeker manual checklist — answer y (yes/safe), n (no/unsafe), "
             "or s (skip).")
    print_fn("Authorized use only — audit only NAS devices you own or have "
             "permission to audit.")
    print_fn("")
    for item in checklist_items():
        while True:
            answer = input_fn("[%s] %s — %s (y/n/s): "
                              % (item["id"], item["title"], item["verify"]))
            answer = (answer or "").strip().lower()
            if answer in ("y", "yes"):
                status, note = "PASS", "Confirmed safe by operator."
                break
            if answer in ("n", "no"):
                status, note = "FAIL", "Operator confirmed this is unsafe."
                break
            if answer in ("s", "skip", ""):
                status, note = "SKIP", "Skipped by operator."
                break
            print_fn("Please answer y, n or s.")
        answers.append({"id": item["id"], "title": item["title"],
                        "category": item["category"],
                        "severity": item["severity"], "status": status,
                        "detail": note,
                        "remediation": CHECK_META[item["id"]][4]})
    return answers


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="nasseeker",
        description="NasSeeker %s — offline NAS ransomware audit/fix CLI "
                    "(C3RB3R / .L0CK3D). Audits config exports; never "
                    "connects to a live NAS." % __version__)
    parser.add_argument("--version", action="version",
                        version="nasseeker %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit", help="Audit a NAS config export (JSON).")
    audit.add_argument("config", help="Path to the NAS config JSON export.")
    audit.add_argument("--json", action="store_true",
                       help="Print the report as JSON.")
    audit.add_argument("--output", help="Write the report to this file.")
    audit.add_argument("--only", help="Comma-separated check ids to run "
                       "(e.g. NS-001,NS-014).")

    fix = sub.add_parser("fix", help="Generate a remediation plan and a "
                         "fixed config (never touches a live device).")
    fix.add_argument("config", help="Path to the NAS config JSON export.")
    fix.add_argument("--output", default="fixed-nas-config.json",
                     help="Where to write the fixed config "
                          "(default: fixed-nas-config.json).")
    fix.add_argument("--dry-run", action="store_true",
                     help="Show the plan without writing a fixed config.")
    fix.add_argument("--json", action="store_true",
                     help="Print the plan as JSON.")
    fix.add_argument("--only", help="Comma-separated check ids to fix.")

    check = sub.add_parser("check", help="Manual checklist mode.")
    check.add_argument("--list", action="store_true",
                       help="List all checklist items and exit.")
    check.add_argument("--interactive", action="store_true",
                       help="Answer each item interactively (y/n/s).")
    check.add_argument("--output", help="Write the checklist report "
                       "(JSON) to this file.")

    return parser


def _parse_only(value):
    if not value:
        return None
    ids = [part.strip().upper() for part in value.split(",") if part.strip()]
    return ids or None


def cmd_audit(args):
    cfg = load_config(args.config)
    only = _parse_only(args.only)
    results = run_checks(cfg, only=only)
    summary = summarise(results)
    if args.json:
        text = json.dumps(render_json_report(results, source=args.config),
                          indent=2)
    else:
        text = render_text_report(results, source=args.config)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print("Report written to %s" % args.output)
    print(text)
    return 1 if summary["counts"]["FAIL"] else 0


def cmd_fix(args):
    cfg = load_config(args.config)
    only = _parse_only(args.only)
    results = run_checks(cfg, only=only)
    before = summarise(results)
    steps, fixed = build_fix_plan(cfg, results, only=only)
    after_results = run_checks(fixed, only=only)
    after = summarise(after_results)
    fixed_path = None
    if not args.dry_run:
        fixed_path = args.output
        with open(fixed_path, "w", encoding="utf-8") as handle:
            json.dump(fixed, handle, indent=2)
            handle.write("\n")
    if args.json:
        payload = {
            "tool": "nasseeker",
            "version": __version__,
            "before": before,
            "after": after,
            "steps": steps,
            "fixed_config": None if args.dry_run else fixed_path,
        }
        text = json.dumps(payload, indent=2)
    else:
        text = render_fix_report(steps, before, after, fixed_path)
    if args.dry_run and not args.json:
        pass
    print(text)
    return 1 if after["counts"]["FAIL"] else 0


def cmd_check(args):
    items = checklist_items()
    if args.list or not args.interactive:
        lines = ["NasSeeker manual checklist — %d items" % len(items),
                 "Verify each item on the NAS itself (DSM web UI / Log Center).",
                 ""]
        current = None
        for item in items:
            if item["category"] != current:
                current = item["category"]
                lines.append("== %s ==" % current)
            lines.append("[ ] %s %s — %s"
                         % (item["id"], item["title"], item["verify"]))
        text = "\n".join(lines)
        print(text)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                json.dump({"tool": "nasseeker", "version": __version__,
                           "checklist": items}, handle, indent=2)
            print("Checklist written to %s" % args.output)
        return 0
    answers = run_checklist_interactive()
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    for answer in answers:
        counts[answer["status"]] += 1
    payload = {"tool": "nasseeker", "version": __version__,
               "counts": counts, "answers": answers}
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        print("Checklist report written to %s" % args.output)
    print("\nChecklist done: %d PASS, %d FAIL, %d SKIP."
          % (counts["PASS"], counts["FAIL"], counts["SKIP"]))
    return 1 if counts["FAIL"] else 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    try:
        if args.command == "audit":
            return cmd_audit(args)
        if args.command == "fix":
            return cmd_fix(args)
        if args.command == "check":
            return cmd_check(args)
    except NasSeekerError as exc:
        print("nasseeker: error: %s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("nasseeker: error: %s" % exc, file=sys.stderr)
        return 2
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
