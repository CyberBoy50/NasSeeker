#!/usr/bin/env python3
"""Tests for NasSeeker. Run: python3 -m unittest discover -s tests -v
(or: python3 -m unittest discover -v from the project root).
Standard library only.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import nasseeker
from nasseeker import (
    CHECK_IDS, Result, apply_fix, build_fix_plan, checklist_items,
    load_config, parse_version, normalise_ports, run_checks, run_checklist_interactive,
    score_results, summarise, dig, main,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "examples", "vulnerable-nas.json")
HARD = os.path.join(ROOT, "examples", "hardened-nas.json")


def cfg(**overrides):
    """Minimal valid config; overrides merged shallowly per top-level key."""
    base = {
        "dsm": {"version": "7.2.2-72806", "auto_update": "install",
                "patched_advisories": ["SA-26:13", "SA-26:18", "SA-26:19"]},
        "accounts": [{"name": "admin", "admin": True, "enabled": False},
                     {"name": "jahanzaib", "admin": True, "enabled": True,
                      "two_factor": True}],
        "password_policy": {"min_length": 14, "require_mixed_case": True,
                            "require_numbers": True},
        "autoblock": {"enabled": True, "attempts": 10, "within_minutes": 5},
        "signins": {"failed_24h": 2, "external_successful": []},
        "firewall": {"enabled": True, "default_policy": "deny",
                     "rules": [{"name": "lan", "action": "allow",
                                "source": "192.168.1.0/24"}]},
        "network": {"exposed_ports": []},
        "quickconnect": {"enabled": False},
        "ddns": {"enabled": False},
        "upnp": {"enabled": False, "rules": []},
        "services": {
            "smb": {"enabled": True, "min_protocol": "SMB2", "encryption": True},
            "nfs": {"enabled": False},
            "ftp": {"enabled": False}, "telnet": {"enabled": False},
            "ssh": {"enabled": False}},
        "backup": {"worm_supported": True,
                   "hyper_backup": {"enabled": True, "destination": "off-site"},
                   "backup_isolated": True,
                   "shares": [{"name": "home", "snapshot": {
                       "enabled": True, "retention_days": 30,
                       "immutable": True}}]},
        "incident": {"ransom_files": [], "log_ioc_markers": [], "ioc_ips": []},
    }
    for key, value in overrides.items():
        base[key] = value
    return base


def one(check_id, config):
    """Run a single check and return its Result."""
    return run_checks(config, only=[check_id])[0]


class TestHelpers(unittest.TestCase):
    def test_parse_version_plain(self):
        self.assertEqual(parse_version("7.2.2"), (7, 2, 2))

    def test_parse_version_with_build(self):
        self.assertEqual(parse_version("DSM 7.2.1-69057"), (7, 2, 1))

    def test_parse_version_two_parts(self):
        self.assertEqual(parse_version("7.2"), (7, 2, 0))

    def test_parse_version_none(self):
        self.assertIsNone(parse_version(None))
        self.assertIsNone(parse_version("unknown"))

    def test_dig_missing(self):
        self.assertIsNone(dig({}, "a", "b"))
        self.assertEqual(dig({"a": {"b": 3}}, "a", "b"), 3)
        self.assertEqual(dig({}, "a", default="x"), "x")

    def test_normalise_ports(self):
        self.assertEqual(normalise_ports([5000, "5001/tcp", {"port": 445}]),
                         {5000, 5001, 445})
        self.assertEqual(normalise_ports(None), set())
        self.assertEqual(normalise_ports(22), {22})

    def test_check_registry_complete(self):
        self.assertEqual(len(CHECK_IDS), 32)
        self.assertEqual(CHECK_IDS[0], "NS-001")
        self.assertEqual(CHECK_IDS[-1], "NS-032")
        self.assertEqual(len(set(CHECK_IDS)), 32)
        for check_id in CHECK_IDS:
            self.assertIn(check_id, nasseeker.CHECK_FUNCS)
            self.assertIn(check_id, nasseeker.FIX_KIND)


class TestDsmChecks(unittest.TestCase):
    def test_ns001_old_dsm_fails(self):
        r = one("NS-001", cfg(dsm={"version": "7.1.1-42962"}))
        self.assertEqual(r.status, "FAIL")

    def test_ns001_current_passes(self):
        self.assertEqual(one("NS-001", cfg()).status, "PASS")

    def test_ns001_missing_skips(self):
        self.assertEqual(one("NS-001", cfg(dsm={})).status, "SKIP")

    def test_ns002_missing_patch_fails(self):
        r = one("NS-002", cfg(dsm={"patched_advisories": ["SA-26:13"]}))
        self.assertEqual(r.status, "FAIL")
        self.assertIn("SA-26:19", r.detail)

    def test_ns002_all_patched_passes(self):
        self.assertEqual(one("NS-002", cfg()).status, "PASS")

    def test_ns003_notify_warns(self):
        self.assertEqual(one("NS-003", cfg(dsm={"auto_update": "notify"})).status, "WARN")

    def test_ns003_off_fails(self):
        self.assertEqual(one("NS-003", cfg(dsm={"auto_update": "off"})).status, "FAIL")


class TestAccountChecks(unittest.TestCase):
    def test_ns004_admin_enabled_fails(self):
        c = cfg(accounts=[{"name": "admin", "admin": True, "enabled": True}])
        self.assertEqual(one("NS-004", c).status, "FAIL")

    def test_ns004_admin_disabled_passes(self):
        self.assertEqual(one("NS-004", cfg()).status, "PASS")

    def test_ns005_admin_without_2fa_fails(self):
        c = cfg(accounts=[{"name": "jahanzaib", "admin": True, "two_factor": False}])
        self.assertEqual(one("NS-005", c).status, "FAIL")

    def test_ns006_default_password_fails(self):
        c = cfg(accounts=[{"name": "admin", "default_password": True}])
        self.assertEqual(one("NS-006", c).status, "FAIL")

    def test_ns007_weak_policy_fails(self):
        c = cfg(password_policy={"min_length": 6})
        self.assertEqual(one("NS-007", c).status, "FAIL")

    def test_ns007_medium_policy_warns(self):
        c = cfg(password_policy={"min_length": 8})
        self.assertEqual(one("NS-007", c).status, "WARN")

    def test_ns008_suspicious_account_fails(self):
        c = cfg(accounts=[{"name": "backdoor", "admin": True, "suspicious": True}])
        self.assertEqual(one("NS-008", c).status, "FAIL")

    def test_ns009_autoblock_off_fails(self):
        self.assertEqual(one("NS-009", cfg(autoblock={"enabled": False})).status, "FAIL")

    def test_ns010_external_signin_fails(self):
        c = cfg(signins={"failed_24h": 1, "external_successful": ["1.2.3.4"]})
        self.assertEqual(one("NS-010", c).status, "FAIL")

    def test_ns010_many_failures_warns(self):
        self.assertEqual(one("NS-010", cfg(signins={"failed_24h": 50})).status, "WARN")

    def test_ns010_brute_force_fails(self):
        self.assertEqual(one("NS-010", cfg(signins={"failed_24h": 500})).status, "FAIL")


class TestNetworkChecks(unittest.TestCase):
    def test_ns011_firewall_off_fails(self):
        self.assertEqual(one("NS-011", cfg(firewall={"enabled": False})).status, "FAIL")

    def test_ns012_allow_policy_fails(self):
        c = cfg(firewall={"enabled": True, "default_policy": "allow"})
        self.assertEqual(one("NS-012", c).status, "FAIL")

    def test_ns013_allow_any_fails(self):
        c = cfg(firewall={"enabled": True, "default_policy": "deny",
                          "rules": [{"name": "open", "action": "allow", "source": "all"}]})
        self.assertEqual(one("NS-013", c).status, "FAIL")

    def test_ns014_dsm_exposed_fails(self):
        self.assertEqual(one("NS-014", cfg(network={"exposed_ports": [5001]})).status, "FAIL")

    def test_ns015_smb_exposed_fails(self):
        self.assertEqual(one("NS-015", cfg(network={"exposed_ports": [445]})).status, "FAIL")

    def test_ns016_nfs_exposed_fails(self):
        self.assertEqual(one("NS-016", cfg(network={"exposed_ports": [2049]})).status, "FAIL")

    def test_ns017_ssh_exposed_fails(self):
        self.assertEqual(one("NS-017", cfg(network={"exposed_ports": [22]})).status, "FAIL")

    def test_ns018_quickconnect_fails(self):
        self.assertEqual(one("NS-018", cfg(quickconnect={"enabled": True})).status, "FAIL")

    def test_ns019_ddns_warns(self):
        r = one("NS-019", cfg(ddns={"enabled": True, "hostname": "x.synology.me"}))
        self.assertEqual(r.status, "WARN")

    def test_ns020_upnp_fails(self):
        c = cfg(upnp={"enabled": True, "rules": [{"port": 5001}]})
        self.assertEqual(one("NS-020", c).status, "FAIL")


class TestServiceChecks(unittest.TestCase):
    def test_ns021_smb1_fails(self):
        c = cfg(services={"smb": {"enabled": True, "min_protocol": "SMB1"}})
        self.assertEqual(one("NS-021", c).status, "FAIL")

    def test_ns022_no_encryption_warns(self):
        c = cfg(services={"smb": {"enabled": True, "min_protocol": "SMB2",
                                  "encryption": False}})
        self.assertEqual(one("NS-022", c).status, "WARN")

    def test_ns023_nfs_star_fails(self):
        c = cfg(services={"nfs": {"enabled": True, "allowed_hosts": ["*"]}})
        self.assertEqual(one("NS-023", c).status, "FAIL")

    def test_ns024_ftp_warns_telnet_fails(self):
        c = cfg(services={"ftp": {"enabled": True}, "telnet": {"enabled": False}})
        self.assertEqual(one("NS-024", c).status, "WARN")
        c = cfg(services={"ftp": {"enabled": False}, "telnet": {"enabled": True}})
        self.assertEqual(one("NS-024", c).status, "FAIL")

    def test_ns025_root_login_fails(self):
        c = cfg(services={"ssh": {"enabled": True, "permit_root_login": True}})
        self.assertEqual(one("NS-025", c).status, "FAIL")


class TestBackupAndIncidentChecks(unittest.TestCase):
    def test_ns026_no_schedule_fails(self):
        c = cfg(backup={"shares": [{"name": "home", "snapshot": {"enabled": False}}]})
        self.assertEqual(one("NS-026", c).status, "FAIL")

    def test_ns027_short_retention_fails(self):
        c = cfg(backup={"shares": [{"name": "home", "snapshot": {
            "enabled": True, "retention_days": 7}}]})
        self.assertEqual(one("NS-027", c).status, "FAIL")

    def test_ns028_no_worm_warns(self):
        c = cfg(backup={"worm_supported": True, "shares": [{"name": "home",
            "snapshot": {"enabled": True, "retention_days": 30, "immutable": False}}]})
        self.assertEqual(one("NS-028", c).status, "WARN")

    def test_ns028_unsupported_skips(self):
        c = cfg(backup={"worm_supported": False, "shares": [{"name": "home",
            "snapshot": {"enabled": True, "retention_days": 30}}]})
        self.assertEqual(one("NS-028", c).status, "SKIP")

    def test_ns029_no_backup_fails(self):
        c = cfg(backup={"hyper_backup": {"enabled": False}, "shares": []})
        self.assertEqual(one("NS-029", c).status, "FAIL")

    def test_ns030_no_isolation_fails(self):
        c = cfg(backup={"hyper_backup": {"enabled": False}, "shares": []})
        self.assertEqual(one("NS-030", c).status, "FAIL")

    def test_ns031_ransom_file_fails(self):
        c = cfg(incident={"ransom_files": ["/home/x.docx.L0CK3D"]})
        r = one("NS-031", c)
        self.assertEqual(r.status, "FAIL")

    def test_ns031_note_fails(self):
        c = cfg(incident={"ransom_files": ["/home/read-me3.txt"]})
        self.assertEqual(one("NS-031", c).status, "FAIL")

    def test_ns031_clean_passes(self):
        self.assertEqual(one("NS-031", cfg()).status, "PASS")

    def test_ns032_ioc_fails(self):
        c = cfg(incident={"log_ioc_markers": ["LD_PRELOAD=/tmp/x"], "ioc_ips": []})
        self.assertEqual(one("NS-032", c).status, "FAIL")

    def test_missing_section_skips(self):
        self.assertEqual(one("NS-011", {}).status, "SKIP")
        self.assertEqual(one("NS-026", {}).status, "SKIP")


class TestScoring(unittest.TestCase):
    def test_perfect_score(self):
        results = run_checks(cfg())
        score, grade = score_results(results)
        self.assertEqual(score, 100)
        self.assertEqual(grade, "A")

    def test_grade_bands(self):
        def fake(status, severity):
            return Result("NS-001", "t", "c", severity, status, "d", "r")
        self.assertEqual(score_results([fake("FAIL", "low")])[1], "A")
        many = [fake("FAIL", "critical") for _ in range(6)]
        score, grade = score_results(many)
        self.assertEqual(score, 40)
        self.assertEqual(grade, "D")
        self.assertEqual(score_results([fake("FAIL", "critical")] * 11)[0], 0)

    def test_summarise_counts(self):
        results = run_checks(cfg())
        summary = summarise(results)
        self.assertEqual(summary["total"], 32)
        self.assertEqual(summary["counts"]["FAIL"], 0)


class TestFixtures(unittest.TestCase):
    def test_vulnerable_fixture_is_bad(self):
        results = run_checks(load_config(VULN))
        summary = summarise(results)
        self.assertGreaterEqual(summary["counts"]["FAIL"], 15)
        self.assertLess(summary["score"], 40)
        self.assertEqual(summary["grade"], "F")
        by_id = {r.check_id: r for r in results}
        for check_id in ("NS-001", "NS-004", "NS-014", "NS-015", "NS-021", "NS-031", "NS-032"):
            self.assertEqual(by_id[check_id].status, "FAIL", check_id)

    def test_hardened_fixture_is_clean(self):
        results = run_checks(load_config(HARD))
        summary = summarise(results)
        self.assertEqual(summary["counts"]["FAIL"], 0)
        self.assertEqual(summary["counts"]["WARN"], 0)
        self.assertEqual(summary["score"], 100)


class TestFix(unittest.TestCase):
    def test_fix_plan_marks_manual(self):
        results = run_checks(load_config(VULN))
        steps, _fixed = build_fix_plan(load_config(VULN), results)
        by_id = {s["id"]: s for s in steps}
        self.assertEqual(by_id["NS-001"]["kind"], "manual")
        self.assertEqual(by_id["NS-002"]["kind"], "manual")
        self.assertEqual(by_id["NS-031"]["kind"], "manual")
        self.assertEqual(by_id["NS-011"]["kind"], "auto")
        self.assertEqual(by_id["NS-018"]["kind"], "auto")

    def test_fix_improves_score(self):
        vuln = load_config(VULN)
        results = run_checks(vuln)
        before = summarise(results)
        _steps, fixed = build_fix_plan(vuln, results)
        after = summarise(run_checks(fixed))
        self.assertGreater(after["score"], before["score"])
        self.assertLess(after["counts"]["FAIL"], before["counts"]["FAIL"])

    def test_fix_closes_ports_and_disables_admin(self):
        vuln = load_config(VULN)
        results = run_checks(vuln)
        _steps, fixed = build_fix_plan(vuln, results)
        self.assertEqual(fixed["network"]["exposed_ports"], [])
        admin = [a for a in fixed["accounts"] if a["name"] == "admin"][0]
        self.assertFalse(admin["enabled"])
        self.assertFalse(fixed["quickconnect"]["enabled"])
        self.assertEqual(fixed["services"]["smb"]["min_protocol"], "SMB2")
        self.assertTrue(fixed["firewall"]["enabled"])
        self.assertEqual(fixed["firewall"]["default_policy"], "deny")

    def test_fix_never_fixes_manual_items(self):
        vuln = load_config(VULN)
        _steps, fixed = build_fix_plan(vuln, run_checks(vuln))
        self.assertEqual(fixed["dsm"]["version"], "7.1.1-42962")
        self.assertIn("/photos/file.docx.L0CK3D", fixed["incident"]["ransom_files"])

    def test_fix_only_subset(self):
        vuln = load_config(VULN)
        results = run_checks(vuln)
        steps, fixed = build_fix_plan(vuln, results, only=["NS-018"])
        self.assertEqual(len(steps), 1)
        self.assertFalse(fixed["quickconnect"]["enabled"])
        self.assertTrue(fixed["firewall"]["enabled"] is False)


class TestConfigLoading(unittest.TestCase):
    def test_missing_file(self):
        with self.assertRaises(nasseeker.NasSeekerError):
            load_config("/nonexistent/nas.json")

    def test_invalid_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        try:
            with self.assertRaises(nasseeker.NasSeekerError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_non_object_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("[1, 2]")
            path = fh.name
        try:
            with self.assertRaises(nasseeker.NasSeekerError):
                load_config(path)
        finally:
            os.unlink(path)

    def test_unknown_check_id(self):
        with self.assertRaises(nasseeker.NasSeekerError):
            run_checks(cfg(), only=["NS-999"])


class TestChecklist(unittest.TestCase):
    def test_checklist_has_all_checks(self):
        items = checklist_items()
        self.assertEqual(len(items), 32)
        self.assertEqual([i["id"] for i in items], CHECK_IDS)
        for item in items:
            self.assertTrue(item["verify"])

    def test_interactive_all_yes(self):
        answers = iter(["y"] * 32)
        out = io.StringIO()
        result = run_checklist_interactive(input_fn=lambda _p: next(answers),
                                         print_fn=lambda *a, **k: print(*a, file=out, **k))
        self.assertEqual(len(result), 32)
        self.assertTrue(all(a["status"] == "PASS" for a in result))

    def test_interactive_mixed(self):
        answers = iter(["n", "s"] + ["y"] * 30)
        result = run_checklist_interactive(input_fn=lambda _p: next(answers),
                                         print_fn=lambda *a, **k: None)
        self.assertEqual(result[0]["status"], "FAIL")
        self.assertEqual(result[1]["status"], "SKIP")
        self.assertEqual(result[2]["status"], "PASS")


class TestCli(unittest.TestCase):
    def run_cli(self, *argv):
        return subprocess.run([sys.executable,
                               os.path.join(ROOT, "nasseeker.py"), *argv],
                              capture_output=True, text=True, cwd=ROOT)

    def test_audit_vulnerable_exit_1(self):
        proc = self.run_cli("audit", VULN)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("NS-001", proc.stdout)
        self.assertIn("Score:", proc.stdout)

    def test_audit_hardened_exit_0(self):
        proc = self.run_cli("audit", HARD)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("100/100", proc.stdout)

    def test_audit_json(self):
        proc = self.run_cli("audit", HARD, "--json")
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["score"], 100)
        self.assertEqual(len(payload["results"]), 32)

    def test_audit_missing_file_exit_2(self):
        proc = self.run_cli("audit", "/nope.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error", proc.stderr)

    def test_audit_only_flag(self):
        proc = self.run_cli("audit", VULN, "--only", "NS-001,NS-002")
        self.assertIn("2 checks", proc.stdout)

    def test_fix_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "fixed.json")
            proc = self.run_cli("fix", VULN, "--dry-run", "--output", out)
            self.assertEqual(proc.returncode, 1)  # manual FAILs remain
            self.assertFalse(os.path.exists(out))
            self.assertIn("Manual steps", proc.stdout)

    def test_fix_writes_fixed_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "fixed.json")
            proc = self.run_cli("fix", VULN, "--output", out)
            self.assertTrue(os.path.exists(out))
            fixed = load_config(out)
            self.assertEqual(fixed["network"]["exposed_ports"], [])
            self.assertIn("remediation plan", proc.stdout)

    def test_check_list(self):
        proc = self.run_cli("check", "--list")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("NS-001", proc.stdout)
        self.assertIn("NS-032", proc.stdout)

    def test_no_command_exit_2(self):
        proc = self.run_cli()
        self.assertEqual(proc.returncode, 2)

    def test_version_flag(self):
        proc = self.run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(nasseeker.__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main()
