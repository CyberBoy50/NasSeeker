# NasSeeker

**Offline NAS ransomware audit / fix CLI — audit a NAS config export against the October 2026 C3RB3R / `.L0CK3D` ransomware campaign, without a live NAS.**

`nasseeker audit` checks a NAS configuration export (JSON) against 32 numbered checks (NS-001–NS-032): DSM version and patches, admin accounts, 2FA, firewall, exposed ports/services, SMB/NFS exposure, snapshot and backup settings, QuickConnect/DDNS exposure, default passwords, and C3RB3R incident indicators. `nasseeker fix` generates a remediation plan and a fixed config. `nasseeker check` is a manual checklist for verifying a real NAS by hand.

> **Honest scope:** NasSeeker audits **config exports and checklists only**. It does **not** connect to a live NAS, does not scan a network, and never touches a live device. If you need live DSM auditing, see the original tool below.

> **Authorized use only — audit only NAS devices you own or have written permission to audit.**

## Credit — original tool

Inspired by (not copied from) the concept of **[akari-sora/synology-nas-cli](https://github.com/akari-sora/synology-nas-cli)** (MIT license, by akari-sora) — a zero-dependency Python CLI + MCP server for Synology DSM 7 that audits and fixes a **live** NAS against the same C3RB3R / `.L0CK3D` campaign (DSM version vs SA-26:13/18/19, firewall, QuickConnect, UPnP, SMB1, built-in admin, snapshots, AutoBlock, CVE-2024-10441 IOCs, ransom files). NasSeeker is original code written from that concept for the offline case: auditing config exports and checklists when no live NAS is available. No code was copied from the original. "Synology", "DSM" and "QuickConnect" are trademarks of Synology Inc.; NasSeeker is not affiliated with Synology Inc.

## Install

Python 3.8+ — standard library only, no dependencies, no install step.

```bash
git clone https://github.com/CyberBoy50/NasSeeker.git
cd NasSeeker
python3 nasseeker.py --help
# optional: put it on PATH
ln -s "$PWD/bin/nasseeker" ~/bin/nasseeker
```

## Usage

### `audit` — audit a config export

```bash
python3 nasseeker.py audit examples/vulnerable-nas.json
python3 nasseeker.py audit examples/hardened-nas.json
python3 nasseeker.py audit my-nas.json --json --output report.json
python3 nasseeker.py audit my-nas.json --only NS-001,NS-014,NS-021
```

Exit code: `0` = no failures, `1` = one or more FAILs, `2` = error (missing/invalid file, unknown check id).

Example output (vulnerable fixture):

```
NasSeeker audit — examples/vulnerable-nas.json
Score: 0/100 (grade F)  |  32 checks: 0 PASS, 3 WARN, 29 FAIL, 0 SKIP
[FAIL] NS-001 DSM version supported        DSM 7.1.1-42962 is below 7.2; ...
[FAIL] NS-014 DSM web ports not exposed to the internet  DSM web port(s) exposed: 5000, 5001.
[FAIL] NS-031 No ransomware files / ransom notes  Ransomware artifact(s) found: /home/read-me3.txt, /photos/file.docx.L0CK3D.
```

### `fix` — remediation plan + fixed config

```bash
python3 nasseeker.py fix examples/vulnerable-nas.json --dry-run
python3 nasseeker.py fix examples/vulnerable-nas.json --output fixed-nas-config.json
python3 nasseeker.py fix my-nas.json --json
```

`fix` applies **safe automatic fixes** to a copy of the config (disable built-in admin, enable firewall + deny-by-default, remove allow-any rules, close exposed ports, disable QuickConnect/UPnP/DDNS, raise SMB minimum to SMB2, enable SMB encryption, restrict NFS, disable FTP/Telnet, create snapshot schedules with 14-day retention, enable immutable snapshots, strengthen the password policy, enable AutoBlock). Things a tool must **never** do blindly are left as **manual steps**: upgrading DSM, installing patches, enabling 2FA, rotating passwords, removing suspicious accounts, investigating external sign-ins / IOCs / ransom files, and setting up off-site backup. The plan shows a before/after score — on the vulnerable fixture, auto-fixes take it from 29 FAIL (score 0) to 10 FAIL (score 18); the remaining 10 are the manual steps.

**NasSeeker never touches a live device.** The fixed config is a file you review, then apply yourself in DSM — then re-export and re-audit.

### `check` — manual checklist

```bash
python3 nasseeker.py check --list
python3 nasseeker.py check --interactive --output checklist-report.json
```

`--list` prints all 32 items with where to verify each one in DSM (Control Panel, Log Center, Snapshot Replication…). `--interactive` asks y/n/s per item and writes a JSON report. Exit code `1` if any item was answered "no".

## Config format

A JSON object describing the NAS. Any section may be omitted — checks for missing sections report `SKIP` instead of guessing. See the fixtures for the full shape:

| Section | Contents |
|---|---|
| `dsm` | `version`, `auto_update` (`install`/`notify`/`off`), `patched_advisories` (e.g. `SA-26:13`) |
| `accounts` | list of `{name, admin, enabled, two_factor, default_password, weak_password, suspicious}` |
| `password_policy` | `min_length`, `require_mixed_case`, `require_numbers` |
| `autoblock` | `enabled`, `attempts`, `within_minutes` |
| `signins` | `failed_24h`, `external_successful` (IP list) |
| `firewall` | `enabled`, `default_policy` (`deny`/`allow`), `rules` (`{name, action, source}`) |
| `network` | `exposed_ports` (e.g. `[5000, 5001, 445]`) |
| `quickconnect`, `ddns`, `upnp` | `enabled` (+ `hostname` / `rules`) |
| `services` | `smb` (`enabled`, `min_protocol`, `encryption`), `nfs` (`enabled`, `allowed_hosts`, `root_squash`), `ftp`, `telnet`, `ssh` (`enabled`, `password_auth`, `permit_root_login`) |
| `backup` | `shares` (`{name, snapshot: {enabled, schedule, retention_days, immutable}}`), `worm_supported`, `hyper_backup` (`enabled`, `destination`), `backup_isolated` |
| `incident` | `ransom_files`, `log_ioc_markers`, `ioc_ips` |

Example (minimal, hardened):

```json
{
  "dsm": {"version": "7.2.2-72806", "auto_update": "install",
          "patched_advisories": ["SA-26:13", "SA-26:18", "SA-26:19"]},
  "accounts": [{"name": "admin", "admin": true, "enabled": false},
               {"name": "jahanzaib", "admin": true, "enabled": true, "two_factor": true}],
  "firewall": {"enabled": true, "default_policy": "deny", "rules": []},
  "network": {"exposed_ports": []},
  "quickconnect": {"enabled": false},
  "services": {"smb": {"enabled": true, "min_protocol": "SMB2", "encryption": true}}
}
```

## Checks (NS-001–NS-032)

| ID | Check | Severity |
|---|---|---|
| NS-001 | DSM version supported (7.2+) | critical |
| NS-002 | DSM patched (SA-26:13 / SA-26:18 / SA-26:19) | critical |
| NS-003 | DSM automatic updates enabled | medium |
| NS-004 | Built-in admin account disabled | critical |
| NS-005 | Two-factor auth on admin accounts | high |
| NS-006 | No default or weak passwords | critical |
| NS-007 | Strong password policy (12+ chars) | medium |
| NS-008 | No unknown privileged accounts | high |
| NS-009 | AutoBlock brute-force protection enabled | high |
| NS-010 | No brute-force / external sign-in activity | high |
| NS-011 | Firewall enabled | high |
| NS-012 | Firewall default policy is deny | high |
| NS-013 | No allow-any-source firewall rules | critical |
| NS-014 | DSM web ports (5000/5001) not exposed | critical |
| NS-015 | SMB ports (139/445) not exposed | critical |
| NS-016 | NFS ports (111/2049) not exposed | critical |
| NS-017 | SSH / Telnet (22/23) not exposed | high |
| NS-018 | QuickConnect disabled | high |
| NS-019 | DDNS not advertising the NAS | medium |
| NS-020 | UPnP / router port forwarding disabled | high |
| NS-021 | SMB1 disabled (minimum SMB2) | high |
| NS-022 | SMB encryption enabled | medium |
| NS-023 | NFS access restricted | high |
| NS-024 | Insecure services off (FTP / Telnet) | medium |
| NS-025 | SSH hardened or disabled | medium |
| NS-026 | Snapshot schedule on every share | high |
| NS-027 | Snapshot retention of at least 14 days | medium |
| NS-028 | Immutable (WORM) snapshots where supported | medium |
| NS-029 | Off-site backup configured | high |
| NS-030 | Backup isolated from the NAS | medium |
| NS-031 | No ransomware files / ransom notes (`*.L0CK3D`, `read-me3.txt`) | critical |
| NS-032 | No CVE-2024-10441 exploit indicators (`PLUGIN_VALUE_END`, `LD_PRELOAD`) | critical |

Scoring: 100 points minus deductions per FAIL/WARN by severity (critical 10/5, high 7/3, medium 4/2, low 2/1). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.

## If you find ransom files or exploit indicators (NS-031 / NS-032 FAIL)

Stop. Do not pay, do not delete evidence, do not run `fix` and hope. Isolate the NAS from the network, preserve logs, and follow your incident-response process. NasSeeker flags the indicators; it does not clean an infection.

## Examples

`examples/vulnerable-nas.json` — deliberately vulnerable export: scores **0/100, 29 FAIL, 3 WARN** (DSM 7.1 unpatched, admin enabled with default password, firewall off, DSM/SMB/NFS/SSH ports exposed, QuickConnect + UPnP on, SMB1, no snapshots or off-site backup, ransom files and CVE-2024-10441 markers present).

`examples/hardened-nas.json` — hardened export: scores **100/100, 32 PASS**.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

78 tests, all passing. They cover every check (pass/fail/warn/skip), version parsing, scoring and grades, both fixtures, the fix plan (auto vs manual, before/after scores), config-loading errors, the interactive checklist, and the CLI end to end (exit codes, `--json`, `--only`, `--dry-run`).

## Project layout

```
NasSeeker/
├── nasseeker.py          # the whole CLI (stdlib only): checks, fix, checklist
├── bin/nasseeker         # launcher (put on PATH)
├── examples/
│   ├── vulnerable-nas.json
│   └── hardened-nas.json
├── tests/
│   └── test_nasseeker.py # 78 tests
├── README.md
├── LICENSE               # MIT
└── .gitignore
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Jahanzaib Yousaf (CyberBoy50).
