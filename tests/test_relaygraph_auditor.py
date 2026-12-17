import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from relaygraph_auditor import (  # noqa: E402
    Host, audit, build_paths, choke_points, evaluate_host,
    parse_csv, parse_inventory, parse_json, parse_netexec, parse_nmap, SAMPLE_HOSTS,
)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def verdict(host, proto):
    return next(v for v in evaluate_host(host) if v.protocol == proto)


class TestEndpoints(unittest.TestCase):
    def test_smb_signing_required_blocks(self):
        self.assertEqual(verdict(Host("A", smb_signing="required"), "SMB").verdict, "blocked")

    def test_smb_signing_enabled_is_feasible(self):
        # Signing supported-but-not-required does NOT stop relay.
        self.assertEqual(verdict(Host("A", smb_signing="enabled"), "SMB").verdict, "feasible")

    def test_smb_unknown_is_conditional(self):
        self.assertEqual(verdict(Host("A"), "SMB").verdict, "conditional")

    def test_dc_role_scores_higher_than_workstation(self):
        dc = verdict(Host("DC", role="domain_controller", smb_signing="disabled"), "SMB")
        ws = verdict(Host("WS", role="workstation", smb_signing="disabled"), "SMB")
        self.assertGreater(dc.score, ws.score)

    def test_smb1_and_ntlmv1_raise_score(self):
        plain = verdict(Host("A", smb_signing="disabled"), "SMB").score
        legacy = verdict(Host("A", smb_signing="disabled", smb1=True, ntlm_v1=True), "SMB").score
        self.assertEqual(legacy - plain, 14)

    def test_score_capped_at_100(self):
        h = Host("DC", role="domain_controller", smb_signing="disabled", smb1=True, ntlm_v1=True,
                 ldap_signing="disabled", ldap_channel_binding="never")
        self.assertLessEqual(max(v.score for v in evaluate_host(h)), 100)

    def test_ldap_no_signing_no_cb_feasible(self):
        h = Host("DC", role="domain_controller", ldap_signing="enabled",
                 ldap_channel_binding="never")
        self.assertEqual(verdict(h, "LDAP").verdict, "feasible")

    def test_ldap_signing_required_blocks(self):
        h = Host("DC", role="domain_controller", ldap_signing="required",
                 ldap_channel_binding="never")
        self.assertEqual(verdict(h, "LDAP").verdict, "blocked")

    def test_ldap_cb_always_blocks(self):
        h = Host("DC", role="domain_controller", ldap_signing="disabled",
                 ldap_channel_binding="always")
        self.assertEqual(verdict(h, "LDAP").verdict, "blocked")

    def test_ldap_cb_when_supported_conditional(self):
        h = Host("DC", role="domain_controller", ldap_signing="disabled",
                 ldap_channel_binding="when_supported")
        self.assertEqual(verdict(h, "LDAP").verdict, "conditional")

    def test_adcs_esc8_feasible_without_epa(self):
        h = Host("CA", role="certificate_authority", adcs_http_enrollment=True, adcs_epa="disabled")
        v = verdict(h, "ADCS-HTTP")
        self.assertEqual(v.verdict, "feasible")
        self.assertIn("ESC8", " ".join(v.reasons))

    def test_adcs_epa_required_blocks(self):
        h = Host("CA", adcs_http_enrollment=True, adcs_epa="required")
        self.assertEqual(verdict(h, "ADCS-HTTP").verdict, "blocked")

    def test_no_adcs_endpoint_without_enrollment(self):
        self.assertNotIn("ADCS-HTTP", [v.protocol for v in evaluate_host(Host("A"))])

    def test_every_feasible_endpoint_has_a_fix(self):
        for h in (Host.from_dict(x) for x in SAMPLE_HOSTS):
            for v in evaluate_host(h):
                if v.verdict != "blocked":
                    self.assertTrue(v.fix, f"{h.name}/{v.protocol} missing fix")


class TestPathsAndChokePoints(unittest.TestCase):
    def setUp(self):
        self.hosts = [Host.from_dict(h) for h in SAMPLE_HOSTS]
        self.paths = build_paths(self.hosts)

    def test_paths_exist_in_sample(self):
        self.assertGreater(len(self.paths), 0)

    def test_no_self_relay_reflection_paths(self):
        self.assertTrue(all(p.source != p.target for p in self.paths))

    def test_blocked_targets_never_in_paths(self):
        # DB01 requires SMB signing and has no other endpoint.
        self.assertNotIn("DB01", [p.target for p in self.paths])

    def test_coercion_to_adcs_path_present(self):
        self.assertTrue(any(p.target == "CA01" and p.protocol == "ADCS-HTTP"
                            for p in self.paths))

    def test_hardened_network_has_no_paths(self):
        hosts = [Host("DC", role="domain_controller", smb_signing="required",
                      ldap_signing="required", ldap_channel_binding="always"),
                 Host("WS", role="workstation", smb_signing="required",
                      capture=["llmnr"], coercion=["spooler"])]
        self.assertEqual(build_paths(hosts), [])
        self.assertEqual(audit(hosts)["rating"], "LOW")

    def test_choke_points_break_every_path(self):
        fixes = choke_points(self.paths)
        self.assertEqual(fixes[-1]["paths_remaining_after"], 0)
        self.assertEqual(sum(f["paths_broken"] for f in fixes), len(self.paths))

    def test_choke_points_smaller_than_path_count(self):
        # The point of the tool: few fixes kill many paths.
        self.assertLess(len(choke_points(self.paths)), len(self.paths))

    def test_sample_rating_critical(self):
        self.assertEqual(audit(self.hosts)["rating"], "CRITICAL")


class TestParsers(unittest.TestCase):
    def test_parse_json_list_and_wrapped(self):
        rows = [{"name": "A", "smb_signing": "disabled"}]
        self.assertEqual(parse_json(json.dumps(rows))[0].name, "A")
        self.assertEqual(parse_json(json.dumps({"hosts": rows}))[0].smb_signing, "disabled")

    def test_parse_csv(self):
        hosts = parse_csv("name,ip,role,smb_signing,capture\nWS1,10.0.0.9,workstation,disabled,\"llmnr,mdns\"\n")
        self.assertEqual(hosts[0].capture, ["llmnr", "mdns"])

    def test_parse_nmap(self):
        text = ("Nmap scan report for FS01 (10.0.0.30)\n"
                "| smb-security-mode:\n|   message_signing: disabled\n")
        h = parse_nmap(text)[0]
        self.assertEqual((h.name, h.ip, h.smb_signing), ("FS01", "10.0.0.30", "disabled"))

    def test_parse_netexec(self):
        text = ("SMB  10.0.0.10  445  DC01  [*] Windows Server 2022 (name:DC01) "
                "(domain:corp.local) (signing:True) (SMBv1:False)\n"
                "SMB  10.0.0.30  445  FS01  [*] Windows Server 2019 (name:FS01) "
                "(domain:corp.local) (signing:False) (SMBv1:True)\n")
        hosts = parse_netexec(text)
        self.assertEqual([h.smb_signing for h in hosts], ["required", "disabled"])
        self.assertTrue(hosts[1].smb1)

    def test_parse_inventory_autodetect_and_reject_garbage(self):
        self.assertEqual(len(parse_inventory('[{"name":"A"}]')), 1)
        with self.assertRaises(ValueError):
            parse_inventory("hello world no commas here")

    def test_boolean_signing_normalised(self):
        self.assertEqual(Host("A", smb_signing=True).smb_signing, "required")
        self.assertEqual(Host("A", smb_signing=False).smb_signing, "disabled")


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "relaygraph_auditor.py"), *args],
                              capture_output=True, text=True)

    def test_demo_text(self):
        r = self.run_cli("--demo")
        self.assertEqual(r.returncode, 0)
        self.assertIn("CRITICAL", r.stdout)
        self.assertIn("Minimum remediation", r.stdout)

    def test_demo_json_is_valid(self):
        r = self.run_cli("--demo", "--format", "json")
        data = json.loads(r.stdout)
        self.assertGreater(data["relay_path_count"], 0)

    def test_fail_on_gate_exit_code(self):
        self.assertEqual(self.run_cli("--demo", "--fail-on", "high").returncode, 2)


if __name__ == "__main__":
    unittest.main()
