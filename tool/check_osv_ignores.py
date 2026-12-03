#!/usr/bin/env python3
"""Check that osv-scanner.toml holds nothing but reviewed, expiring ignores.

CI's Dependency audit runs osv-scanner with `--config=osv-scanner.toml` and
fails on an advisory of any severity. This file is the only way past one, so
the only thing it may contain is a list of single advisories, each with a
reason and an expiry:

    [[IgnoredVulns]]
    id = "GHSA-xxxx-xxxx-xxxx"
    reason = "No fixed release yet; tracked in #NN."
    effectiveUntil = 2027-02-28

This is an allowlist, not a list of known-bad keys. osv-scanner v2.7.1
honours more than IgnoredVulns, and the first version of this check (PR #65,
e00ad9b) read only that key, so two configs passed it while hiding every
advisory (found in QA review; verified against the v2.7.1 binary):

  * `[[PackageOverrides]]` with `ignore = true`, or
    `vulnerability.ignore = true`, drops a package, or a whole ecosystem
    when it has no name, with no id, reason or expiry.
  * osv-scanner matches table names case-insensitively, so
    `[[ignoredvulns]]` suppresses its advisory while a check that looks
    for `IgnoredVulns` sees no entries.

So:
  1. The only top-level key allowed is exactly `IgnoredVulns`, and it must
     be an array of tables. Any other key, in any case, fails.
  2. Each entry has exactly `id`, `reason` and `effectiveUntil`. A missing
     or an extra field fails (including the deprecated `ignoreUntil`).
  3. `id` and `reason` are non-empty strings, and `id` looks like an
     advisory id. osv-scanner matches ids exactly, but `*` should not even
     look like it was accepted.
  4. `effectiveUntil` is a plain TOML date (2027-02-28), not a datetime or a
     time, and at most 90 days from today. A past date only warns, because
     osv-scanner stops applying the entry and the advisory fails the audit
     again.

    python3 tool/check_osv_ignores.py [osv-scanner.toml]

Exit code 0 if the file is acceptable, 1 if it is not.
Tests: tool/test_check_osv_ignores.py.
"""

import datetime
import re
import sys
import tomllib
from pathlib import Path

TOP_KEY = "IgnoredVulns"
FIELDS = ("id", "reason", "effectiveUntil")
MAX_DAYS = 90
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9._:-]*$")


def check(data, today):
    """Return (errors, warnings, entry_count) for a parsed TOML document."""
    errors, warnings = [], []
    for key in data:
        if key != TOP_KEY:
            hint = ""
            if key.lower() == TOP_KEY.lower():
                hint = f" (write it exactly as `{TOP_KEY}`)"
            elif key.lower() == "packageoverrides":
                hint = " (package overrides can ignore whole packages or ecosystems)"
            errors.append(f"top-level key `{key}` is not allowed{hint}; "
                          f"only `[[{TOP_KEY}]]` entries may appear")
    entries = data.get(TOP_KEY, [])
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        errors.append(f"`{TOP_KEY}` must be an array of tables (`[[{TOP_KEY}]]`)")
        return errors, warnings, 0

    limit = today + datetime.timedelta(days=MAX_DAYS)
    for n, e in enumerate(entries, 1):
        label = f"entry {n}"
        vid = e.get("id")
        if isinstance(vid, str) and vid.strip():
            label = f"entry {n} ({vid})"
        missing = [f for f in FIELDS if f not in e]
        extra = sorted(k for k in e if k not in FIELDS)
        if missing:
            errors.append(f"{label}: missing {', '.join(missing)}")
        if extra:
            errors.append(f"{label}: field(s) not allowed: {', '.join(extra)}; "
                          f"an entry has exactly {', '.join(FIELDS)}")
        for f in ("id", "reason"):
            if f in e and (not isinstance(e[f], str) or not e[f].strip()):
                errors.append(f"{label}: `{f}` must be a non-empty string")
        if isinstance(vid, str) and vid.strip() and not ID_RE.match(vid):
            errors.append(f"{label}: `id` {vid!r} does not look like an advisory id "
                          f"(GHSA-..., CVE-..., OSV-...)")
        if "effectiveUntil" in e:
            until = e["effectiveUntil"]
            # datetime.datetime is a subclass of datetime.date, so test it first.
            if isinstance(until, datetime.datetime):
                errors.append(f"{label}: `effectiveUntil` is a datetime ({until}); "
                              f"write a plain date such as {until.date()}")
            elif not isinstance(until, datetime.date):
                errors.append(f"{label}: `effectiveUntil` must be a TOML date such as "
                              f"2027-02-28, not {type(until).__name__} {until!r}")
            elif until > limit:
                errors.append(f"{label}: `effectiveUntil` {until} is more than "
                              f"{MAX_DAYS} days out (limit {limit})")
            elif until < today:
                warnings.append(f"{label}: expired on {until}; osv-scanner no longer "
                                f"applies it. Remove it or renew it in review")
    return errors, warnings, len(entries)


def main(argv):
    path = Path(argv[1] if len(argv) > 1 else "osv-scanner.toml")
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        print(f"::error::{path} not found")
        return 1
    except tomllib.TOMLDecodeError as exc:
        print(f"::error::{path} is not valid TOML: {exc}")
        return 1
    errors, warnings, count = check(data, datetime.date.today())
    for w in warnings:
        print(f"::warning::{path}: {w}")
    for e in errors:
        print(f"::error::{path}: {e}")
    print(f"{path}: {count} reviewed ignore(s), {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
