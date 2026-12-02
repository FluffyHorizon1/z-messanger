#!/usr/bin/env python3
"""Tests for tool/check_osv_ignores.py.

Each bypass case is a config that osv-scanner v2.7.1 really honours: run
against a lockfile with ws 8.17.0, the PackageOverrides and lowercase
ignoredvulns configs each hide advisories that the empty config reports.
The checker has to reject them.

    python3 tool/test_check_osv_ignores.py
"""

import datetime
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_osv_ignores as c  # noqa: E402

TODAY = datetime.date(2026, 12, 3)
SCRIPT = Path(__file__).resolve().parent / "check_osv_ignores.py"


def run(text):
    return c.check(tomllib.loads(text), TODAY)


VALID = """
[[IgnoredVulns]]
id = "GHSA-3h5v-q93c-6h6q"
reason = "No fixed release yet; tracked in #99."
effectiveUntil = 2027-01-15
"""


class CheckOsvIgnores(unittest.TestCase):
    def assertRejected(self, text, needle):
        errors, _w, _n = run(text)
        self.assertTrue(errors, "expected the config to be rejected")
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_valid_entry(self):
        self.assertEqual(run(VALID), ([], [], 1))

    def test_empty_file(self):
        self.assertEqual(run(""), ([], [], 0))

    def test_package_overrides_ecosystem_bypass(self):
        self.assertRejected('[[PackageOverrides]]\necosystem = "npm"\n'
                            'ignore = true\nreason = "x"\n', "PackageOverrides")

    def test_package_overrides_vulnerability_ignore_bypass(self):
        self.assertRejected('[[PackageOverrides]]\nname = "ws"\n'
                            'vulnerability.ignore = true\n'
                            'effectiveUntil = 2027-01-01\n', "PackageOverrides")

    def test_package_overrides_beside_a_valid_entry(self):
        self.assertRejected(VALID + '\n[[PackageOverrides]]\nignore = true\n',
                            "PackageOverrides")

    def test_lowercase_ignoredvulns_bypass(self):
        self.assertRejected('[[ignoredvulns]]\nid = "GHSA-3h5v-q93c-6h6q"\n'
                            'reason = "x"\neffectiveUntil = 2027-01-15\n',
                            "write it exactly as `IgnoredVulns`")

    def test_lowercase_packageoverrides_bypass(self):
        self.assertRejected('[[packageoverrides]]\nname = "ws"\nignore = true\n',
                            "packageoverrides")

    def test_unknown_top_level_key(self):
        self.assertRejected('GoVersionOverride = "1.22"\n', "GoVersionOverride")

    def test_ignored_vulns_not_an_array_of_tables(self):
        self.assertRejected('[IgnoredVulns]\nid = "GHSA-a-b"\n', "array of tables")

    def test_missing_field(self):
        self.assertRejected('[[IgnoredVulns]]\nid = "GHSA-3h5v-q93c-6h6q"\n'
                            'reason = "x"\n', "missing effectiveUntil")

    def test_blank_reason(self):
        self.assertRejected(VALID.replace("No fixed release yet; tracked in #99.", " "),
                            "`reason` must be a non-empty string")

    def test_extra_field(self):
        self.assertRejected(VALID + 'ignore = true\n', "not allowed: ignore")

    def test_deprecated_ignore_until_is_an_extra_field(self):
        self.assertRejected(VALID.replace("effectiveUntil", "ignoreUntil"),
                            "not allowed: ignoreUntil")

    def test_datetime_expiry(self):
        self.assertRejected(VALID.replace("2027-01-15", "2027-01-15T00:00:00Z"),
                            "is a datetime")

    def test_local_datetime_expiry(self):
        self.assertRejected(VALID.replace("2027-01-15", "2027-01-15T12:00:00"),
                            "is a datetime")

    def test_time_and_string_expiry(self):
        self.assertRejected(VALID.replace("2027-01-15", "12:00:00"), "must be a TOML date")
        self.assertRejected(VALID.replace("2027-01-15", '"2027-01-15"'), "must be a TOML date")

    def test_expiry_too_far_out(self):
        self.assertRejected(VALID.replace("2027-01-15", "2027-03-04"), "more than 90 days")

    def test_expiry_at_the_limit(self):
        self.assertEqual(run(VALID.replace("2027-01-15", "2027-03-03"))[0], [])

    def test_expired_entry_only_warns(self):
        errors, warnings, n = run(VALID.replace("2027-01-15", "2026-11-01"))
        self.assertEqual((errors, n), ([], 1))
        self.assertTrue(any("expired" in w for w in warnings), warnings)

    def test_wildcard_id(self):
        self.assertRejected(VALID.replace("GHSA-3h5v-q93c-6h6q", "*"),
                            "does not look like an advisory id")


class Cli(unittest.TestCase):
    def call(self, text=None):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "osv-scanner.toml"
            if text is not None:
                p.write_text(text)
            r = subprocess.run([sys.executable, str(SCRIPT), str(p)],
                               capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr

    def test_repo_file_passes(self):
        root = SCRIPT.parent.parent
        r = subprocess.run([sys.executable, str(SCRIPT), str(root / "osv-scanner.toml")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_bypass_fails_with_a_message(self):
        rc, out = self.call('[[PackageOverrides]]\necosystem = "npm"\nignore = true\n')
        self.assertEqual(rc, 1)
        self.assertIn("::error::", out)
        self.assertNotIn("Traceback", out)

    def test_datetime_fails_without_a_traceback(self):
        rc, out = self.call(VALID.replace("2027-01-15", "2027-01-15T00:00:00Z"))
        self.assertEqual(rc, 1)
        self.assertIn("is a datetime", out)
        self.assertNotIn("Traceback", out)

    def test_malformed_and_missing_files_fail(self):
        self.assertEqual(self.call("[[IgnoredVulns]\n")[0], 1)
        self.assertEqual(self.call(None)[0], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
