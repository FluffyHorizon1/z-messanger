#!/usr/bin/env python3
"""Check that docs/AUDIT_SCOPE.md still describes this repository.

The audit brief is the first thing an external reviewer reads, and it is the
document with the shortest half-life in the project: every claim row names
files that get renamed, and every new test suite is a claim the table does
not yet make. A brief that names a file which no longer exists does not merely
look sloppy — it costs the reviewer the hour in which they conclude that
either the file or the claim is missing, and it teaches them to stop trusting
the rest of the table.

So the brief is checked mechanically. Three invariants, each of which has
failed at least once in this repository's history:

  1. Every path the brief names exists.
  2. The claim ids are contiguous, so C1..CN can be cited as a range.
  3. Every test file in the repository is cited by at least one claim.

The third is the one that catches real drift, and it runs in the direction
people forget: not "does the brief point at something real" but "is there
evidence here that the brief never mentions". A test suite no claim cites is
either a claim we forgot to write down or a test that guards nothing we say
publicly, and both are worth knowing before an auditor finds them.

Exit code 0 if the brief is honest, 1 if it is not.
"""

import pathlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRIEF = ROOT / "docs" / "AUDIT_SCOPE.md"

# Test files that deliberately back no public claim. Each needs a reason: an
# exemption without one is how this check gets hollowed out.
UNCITED_OK = {
    # Reporting (docs/reporting.md). What a report carries, and that the relay
    # keeps it in RAM only and refuses any other field, is the claim of
    # docs/reporting.md, which these hold; the brief makes no claim about
    # reporting yet, and an auditor would read that page for it.
    "app/test/reporting_test.dart":
        "the report payload and its transport; docs/reporting.md is the claim",
    "app/test/report_flow_test.dart":
        "the report screens; docs/reporting.md is the claim",
    "app/test/report_block_test.dart":
        "blocking from the report flow, across linked devices; "
        "docs/reporting.md is the claim",
    "server/test/reports_startup.test.js":
        "how the relay starts with /reports; docs/reporting.md is the claim",
    "server/test/reports.test.js":
        "the relay's /reports endpoint; docs/reporting.md is the claim",
    "app/test/screenshots_test.dart":
        "renders theme screenshots for the README; asserts no security property",
    "app/test/a11y_test.dart":
        "accessibility — Flutter's own tap-target, label and contrast "
        "guidelines on the pre-account screens. A usability property, and "
        "one Play assesses separately; not a claim about secrecy",
    "app/test/edge_to_edge_test.dart":
        "system-bar insets on Android 15+; a layout property, not a secret-carrying path",
    "app/test/paging_test.dart":
        "that a 50,000-message thread opens by loading one page — a performance "
        "property; the sealing of those rows is C11's, not this test's",
    "app/test/fanout_bench_test.dart":
        "a measurement, not an assertion about behaviour — it times group "
        "fan-out and reports where the cost goes (docs/PERFORMANCE.md). The "
        "one thing it asserts, that fan-out stays linear, is a design "
        "property rather than a security claim",
    "app/test/coldstart_bench_test.dart":
        "a measurement, not an assertion about behaviour — it times "
        "ChatService.init against the number of contacts (docs/PERFORMANCE.md, "
        "'Cold start'). The one thing it asserts, a per-contact budget, is a "
        "cost property rather than a security claim",
    "app/test/device_link_spread_bench_test.dart":
        "a measurement, not an assertion about behaviour — it stamps a "
        "linked device's copy of each message as the relay stamps it, "
        "relative to the contact's copy (THREAT_MODEL.md R19). The one thing "
        "it asserts, that the copies are a burst, exists so R19 is rewritten "
        "if the mirror is ever delayed",
    "app/test/group_spread_bench_test.dart":
        "a measurement, not an assertion about behaviour — it stamps one "
        "group message's copies as the relay stamps them and reports the "
        "spread (THREAT_MODEL.md R18). The one thing it asserts, that the "
        "copies are a burst, exists so R18 is rewritten if that ever changes",
    "app/test/delivery_receipts_test.dart":
        "that delivery receipts go out once per burst rather than once per "
        "message — a cost property (docs/PERFORMANCE.md). That a receipt is "
        "end-to-end encrypted and names only mids is C4's territory",
    "protocol/test/bench_test.dart":
        "that the cryptography benchmark keeps producing the rows "
        "docs/PERFORMANCE.md's 'Cryptography on the device' table names, at "
        "every scale, in the table form it is quoted in — a measurement's "
        "harness, not a security claim; the primitives it times are claimed "
        "by their own rows",
    "app/test/receive_bench_test.dart":
        "a measurement, not an assertion about behaviour — it times the "
        "inbound path and attributes it (docs/PERFORMANCE.md, 'Receive "
        "side'). The two things it asserts on the way, that an early "
        "arrival caches one key per message skipped and that late arrivals "
        "consume them, are covered as claims by skipped_keys_test.dart",
    "app/test/locale_es_test.dart":
        "the Spanish locale renders: plurals, stored system messages, no "
        "string copied through untranslated — a localisation property "
        "(G9), not a security claim",
    "app/test/system_text_test.dart":
        "that a stored system message renders in the user's language and a "
        "row from before the change still reads as written — a localization "
        "property. The rows themselves are sealed like every other message, "
        "which is C11's claim, not this test's",
    "app/test/account_alert_text_test.dart":
        "that the two owner-account banners are stored as a kind and its "
        "version numbers rather than an English sentence, and render in the "
        "reader's language — a localisation property (G9) guarded by "
        "check_l10n. The stored form carries only device-list versions, which "
        "are public by construction, so there is no secret here for C11",
    "app/test/unlock_error_test.dart":
        "that the launch-time unlock errors render in the reader's language "
        "from a typed error rather than English built in main.dart — a "
        "localisation property (G9), not a security claim",
    "app/test/failure_words_test.dart":
        "that the first screen, Add contact, Backup and Settings say what "
        "failed in the reader's language, chosen from what failed, and never "
        "show the exception's text — a localisation property (G9), not a "
        "security claim",
    "app/test/chat_group_failures_test.dart":
        "that a send, a forward, a reaction, a save, a pick or a new group "
        "that fails is said in the reader's language, in a line of its own, "
        "and never as the exception's text — a localisation property (G9), as "
        "unlock_error_test's is — and leaves the screen and the vault as they "
        "were: the text still in the composer, nothing of a refused group "
        "behind, through a write of the groups list made while it was being "
        "made as well, a message's action sheet and a failed message's menu "
        "that scroll. Screen and storage properties, not a security claim",
    "app/test/destructive_confirm_test.dart":
        "that resetting a secure session and removing a group member ask "
        "before they act, as every other destructive action does, and that "
        "an owner leaving their group is warned and offered a transfer "
        "first (ADR 0019) — a confirmation-UX property, not a claim about "
        "secrecy",
    "app/test/dead_controls_test.dart":
        "that the contact screen's disappearing-messages row opens the timer "
        "picker rather than sitting dead — a control-wiring property, not a "
        "claim about secrecy",
    "app/test/desktop_audio_test.dart":
        "24.1 — which desktop platforms register the media_kit voice-note "
        "backend (Linux/Windows only; the rest keep their native player). A "
        "platform-availability property. The secrecy property it must not "
        "break — a decrypted note never written to disk — is upheld by serving "
        "bytes over just_audio's loopback server rather than a file, the same "
        "path macOS already used, and is not this policy function's to assert",
    "app/test/qr_image_test.dart":
        "24.3 — the graceful-failure wrapper around QR-image decode: a decoded "
        "code comes back, and a missing code, an empty result or a decoder that "
        "throws (including a platform with none) is a quiet null so the screen "
        "says 'no code found' rather than crashing. A UI-robustness property; "
        "the decode itself is mobile_scanner's and platform-gated, and the code "
        "it reads is verified on add exactly as a pasted one is (C32/C37), not "
        "here",
    "app/test/desktop_startup_test.dart":
        "24.1/24.3 — the desktop app reaches its first screen whatever its "
        "audio backend does (P1-18: a Linux machine without libmpv), says "
        "what to install, and keeps voice playback off rather than failing; "
        "and 'Open a QR image' is offered only where a decoder exists. "
        "Availability and UI-honesty properties. The secrecy property next to "
        "them — a decrypted note never on disk — is untouched: with playback "
        "off a note is not read at all",
    "app/test/picked_file_test.dart":
        "continuous-b — a picked photo/video's bytes are read and the picker's "
        "plaintext cache copy deleted at once. A defence-in-depth erasure "
        "property (no plaintext copy left outside the vault); the sealing of "
        "what is then sent is C11's, and the file-picker call-site rule is "
        "client_review_p0_test 5's, not this helper's",
}


def claim_rows(text):
    """(id, claim, spec, evidence) for each row of the claims table."""
    rows = []
    for line in text.splitlines():
        m = re.match(r"^\|\s*(C\d+)\s*\|(.*)\|(.*)\|(.*)\|\s*$", line)
        if m:
            rows.append((m.group(1), m.group(2), m.group(3), m.group(4)))
    return rows


def paths_in(text):
    """Repo paths named in backticks. Bare filenames are resolved under docs/."""
    out = set()
    for raw in re.findall(r"`([^`\s]+\.(?:md|dart|js|py|json|yml|yaml|kts|sh))`", text):
        out.add(raw)
    return out


def suite_map(text):
    """Which claims each test suite backs, read from the brief itself.

    This mapping is not maintained anywhere: it is derived by asking which
    claim rows mention a suite's filename. That keeps `audit_verify.sh` from
    becoming a fifth place where the claim/evidence relationship is written
    down and a fifth place for it to go stale.
    """
    out = {}
    for cid, _claim, _spec, ev in claim_rows(text):
        pat = r"((?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+(?:_test\.dart|\.test\.js))"
        for name in re.findall(pat, ev):
            # The brief writes basenames; a runner needs to know which suite
            # to attribute the result to, so resolve back to a real path.
            hit = resolve(name)
            key = hit.relative_to(ROOT).as_posix() if hit else name
            if cid not in out.setdefault(key, []):
                out[key].append(cid)
    return out


SKIP_DIRS = {".git", "node_modules", "build", ".dart_tool", ".gradle", "linux",
             "windows", "macos", "ios", "web", ".venv"}


def index_basenames():
    """Every file in the repository, by basename.

    The brief names most files by basename alone (`pq_test.dart`, not
    `protocol/test/pq_test.dart`) because a reader with the repository open
    finds them instantly and the full paths would triple the width of an
    already dense table. So resolution here works the way a reader does:
    look for a file with that name anywhere that is not build output.
    """
    idx = {}
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts[:-1]):
            continue
        idx.setdefault(p.name, []).append(p)
    return idx


BASENAMES = None


def resolve(ref):
    """A reference resolves if it is a real path, or names a real file."""
    if (ROOT / ref).exists():
        return ROOT / ref
    hits = BASENAMES.get(pathlib.PurePosixPath(ref).name, [])
    return hits[0] if hits else None


def main():
    if "--map" in sys.argv:
        # path<TAB>C1,C4 — consumed by tool/audit_verify.sh
        global BASENAMES
        BASENAMES = index_basenames()
        for name, claims in sorted(suite_map(BRIEF.read_text()).items()):
            print(f"{name}\t{','.join(claims)}")
        return 0

    BASENAMES = index_basenames()

    text = BRIEF.read_text()
    rows = claim_rows(text)
    problems = []

    # 1. Everything named exists.
    for ref in sorted(paths_in(text)):
        if resolve(ref) is None:
            problems.append(
                f"AUDIT_SCOPE.md names `{ref}`, which does not exist. Either the "
                f"file moved and the brief was not updated, or the claim it "
                f"backs is no longer evidenced."
            )

    # 2. Contiguous ids, and no empty cells.
    if not rows:
        problems.append("no claim rows found — has the table format changed?")
    for i, (cid, claim, spec, ev) in enumerate(rows, start=1):
        if cid != f"C{i}":
            problems.append(f"claim ids are not contiguous: expected C{i}, found {cid}")
        if not claim.strip():
            problems.append(f"{cid} states no claim")
        if not spec.strip():
            problems.append(f"{cid} names no specification")
        if not ev.strip():
            problems.append(
                f"{cid} names no evidence. A claim with nothing behind it is the "
                f"one an auditor should look at first, so say so explicitly "
                f"rather than leaving the cell blank."
            )

    # 2b. No two rows state the same claim.
    #
    # Phase 17 added its work to this table four times by copying the row
    # above and appending one more citation, so C32-C35 were one claim under
    # four numbers — and each copy restated the "not yet built" sentence the
    # copy before it had already replaced, so the table contradicted itself
    # as well as repeating itself. A brief that says it makes 35 claims and
    # makes 32 is the wrong document to hand an auditor. Extend the row that
    # already makes the claim; a genuinely new claim says something new.
    seen = {}
    for cid, claim, _s, _e in rows:
        key = " ".join(claim.split())
        if key in seen:
            problems.append(
                f"{cid} states the same claim as {seen[key]}, word for word. "
                f"New evidence for a claim already in the table belongs in "
                f"that row's evidence cell, not in a second row with a new "
                f"number: the count at the top of this table is what tells a "
                f"reader how many distinct things are being claimed."
            )
        else:
            seen[key] = cid

    # 2c. Every UNCITED_OK entry resolves to a file that exists.
    #
    # This list reads like a set of reviewed decisions — each name a test
    # somebody looked at and judged to back no public claim. An entry for a
    # file that no longer exists is a decision about nothing: it can only
    # excuse a real file into which that path is later recreated, silently,
    # without the review the exemption implies. `widget_test.dart` (Flutter's
    # generated smoke test, deleted long ago) sat here unresolved and nothing
    # noticed. `check_relay_url.py` applies the same floor to its ACCEPTORS
    # list, and says why there.
    for rel in sorted(UNCITED_OK):
        if not (ROOT / rel).exists():
            problems.append(
                f"{rel} is in UNCITED_OK and does not exist. Either the test "
                f"moved — in which case the exemption now covers nothing and "
                f"its replacement is unexamined — or it is gone and the entry "
                f"is a decision about a file nobody can read. Remove it."
            )

    # 3. Every test file is cited by a claim's EVIDENCE.
    #
    # This used to ask whether the filename appeared anywhere in the
    # document, which a sentence disclaiming the suite satisfies just as well
    # as a citation — "`foo_test.dart` is not evidence for anything here"
    # passes it. Demonstrated in the 2026-09-13 review. The brief's whole
    # purpose is that a claim names what backs it, so the question is whether
    # the file appears in an evidence cell, and that is what is asked now.
    evidence = "\n".join(ev for _cid, _c, _s, ev in rows)
    tests = []
    for pat in ("protocol/test/*.dart", "app/test/*.dart", "server/test/*.js",
                "kt/test/*.js"):
        tests.extend(sorted(ROOT.glob(pat)))
    for t in tests:
        rel = t.relative_to(ROOT).as_posix()
        if rel in UNCITED_OK:
            continue
        if t.name not in evidence:
            where = " (it is mentioned in the prose, which is not a citation)" \
                if t.name in text else ""
            problems.append(
                f"{rel} is not cited by any claim's evidence{where}. Either "
                f"it guards something the brief should claim, or it belongs "
                f"in UNCITED_OK in this script with a reason."
            )

    # 5. An ambiguous name is qualified.
    #
    # `multidevice_test.dart` exists in both protocol/test/ and app/test/,
    # and the brief cited it bare in one row and qualified in another. A
    # reader following the bare one opens whichever they find first and
    # reads the wrong evidence for the claim; so does any tool. Where two
    # files share a name, the brief has to say which.
    ambiguous = {n for n, hits in BASENAMES.items() if len(hits) > 1}
    for cid, _c, _s, ev in rows:
        pat = r"(?<![/\w])([A-Za-z0-9_]+(?:_test\.dart|\.test\.js|\.dart|\.js))"
        for name in re.findall(pat, ev):
            if name in ambiguous:
                where = ", ".join(
                    sorted(h.relative_to(ROOT).as_posix() for h in BASENAMES[name]))
                problems.append(
                    f"{cid} cites `{name}` without a directory, and that name "
                    f"exists in more than one place ({where}). A reader "
                    f"following it reads whichever they find first, which for "
                    f"this claim may be the wrong evidence entirely."
                )

    # 4. Stated file counts match reality.
    #
    # These numbers were stale by 19 protocol tests, 5 relay tests and 3 app
    # test files when this check was written, which is what a hand-maintained
    # count does over eight phases. Test *totals* need the suites run and are
    # left to CI; file counts are free, and they are the ones that drift on
    # every commit that adds a suite.
    m = re.search(r"^# App: (\d+) test files", text, re.M)
    if m:
        actual = len(list(ROOT.glob("app/test/*.dart")))
        if int(m.group(1)) != actual:
            problems.append(
                f"AUDIT_SCOPE.md says {m.group(1)} app test files; there are "
                f"{actual}. A count nobody checks is a count nobody should "
                f"believe."
            )
    m = re.search(r"k lines in (\d+) modules", text)
    if m:
        actual = len(list(ROOT.glob("protocol/lib/src/*.dart")))
        if int(m.group(1)) != actual:
            problems.append(
                f"AUDIT_SCOPE.md says the protocol library has {m.group(1)} "
                f"modules; `protocol/lib/src/` holds {actual}."
            )
    m = re.search(r"(\d+) test files \(~[\d.]+ k lines\)", text)
    if m:
        actual = len(list(ROOT.glob("app/test/*.dart")))
        if int(m.group(1)) != actual:
            problems.append(
                f"AUDIT_SCOPE.md's system table says {m.group(1)} app test "
                f"files; there are {actual}."
            )

    # 6. The size of the residual-risk register, where the brief states it.
    #
    # Added the day R16 was appended and three documents went on claiming
    # fifteen. Counts stated in prose are the most reliable thing in a
    # repository to go stale, which is why four of this script's invariants
    # are about numbers.
    tm = ROOT / "docs" / "THREAT_MODEL.md"
    if tm.exists():
        rows_r = len(re.findall(r"^\| R\d+ \|", tm.read_text(), re.M))
        # Every number word from twelve to ninety-nine. This was a table that
        # stopped at "forty", so the row that took the register past forty
        # would have failed this check for want of a word rather than for a
        # wrong count — and ten branches adding rows at once would each have
        # had to extend the table in the same lines.
        units = ["one", "two", "three", "four", "five", "six", "seven",
                 "eight", "nine"]
        teens = ["twelve", "thirteen", "fourteen", "fifteen", "sixteen",
                 "seventeen", "eighteen", "nineteen"]
        tens = ["twenty", "thirty", "forty", "fifty", "sixty", "seventy",
                "eighty", "ninety"]
        words = {w: 12 + i for i, w in enumerate(teens)}
        for i, t in enumerate(tens):
            words[t] = 20 + 10 * i
            for j, u in enumerate(units):
                words[f"{t}-{u}"] = 20 + 10 * i + j + 1
        m = re.search(r"\b([a-z]+(?:-[a-z]+)?)-row residual-risk register", text)
        if m:
            said = words.get(m.group(1))
            # An unknown word used to pass: `words.get(...)` was None and
            # None was in the allowed pair. The first row past twenty would
            # have gone unchecked for as long as nobody noticed.
            if said is None:
                problems.append(
                    f"AUDIT_SCOPE.md calls the residual-risk register "
                    f"'{m.group(1)}-row'; write the number as a word this "
                    f"script knows."
                )
            elif said != rows_r:
                problems.append(
                    f"AUDIT_SCOPE.md calls the residual-risk register "
                    f"'{m.group(1)}-row'; THREAT_MODEL.md has {rows_r} rows."
                )
        m = re.search(r"\(R1[–-]R(\d+)\)", text)
        if m and int(m.group(1)) != rows_r:
            problems.append(
                f"AUDIT_SCOPE.md cites the register as R1-R{m.group(1)}; it "
                f"runs to R{rows_r}."
            )

    print(f"claims: {len(rows)}   paths checked: {len(paths_in(text))}   "
          f"test files: {len(tests)}")
    if problems:
        print(f"\n{len(problems)} problem(s):\n")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("AUDIT_SCOPE.md is consistent with the repository.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
