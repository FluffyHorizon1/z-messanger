#!/usr/bin/env python3
"""Track the migration of UI strings out of the widgets and into ARB.

Roughly 480 user-visible strings are hardcoded English across thirteen
screens. Migrating them is mechanical but not small, and much of it is
security wording — the safety-number banners, the "there is no way to recover
it" note — where a careless translation misleads somebody. So it is being done
screen by screen rather than in one pass.

The risk with "screen by screen" is that it stalls at screen two, and the risk
with a half-migrated file is that new literals get added to it because nobody
notices. This makes both visible:

  * A file listed in MIGRATED must contain NO user-visible literals. Adding one
    fails the build, so a migrated screen cannot silently regress.
  * Every other file is counted and reported, so the remaining work is a
    number that goes down rather than a vague intention.

The heuristic for "user-visible" is deliberately crude — a quoted string of
three or more characters containing a space or starting with a capital — and
it is allowed to be, because its only job on a migrated file is to be
suspicious. Anything it flags wrongly goes in ALLOWED with a reason.
"""

import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "app" / "lib" / "ui"
# main.dart lives at lib/ root, not lib/ui, so the screen glob never saw it —
# yet it renders user-visible text: the launch-time unlock errors and the
# fatal-start screen. It is held to zero literals, the same as a migrated
# screen (the 2026-09-14 review's finding 39: the unlock passphrase and
# biometric errors were built as English here, unseen by this check, so a
# Spanish user met them in English).
MAIN = ROOT / "app" / "lib" / "main.dart"
ARB = ROOT / "app" / "lib" / "l10n" / "app_en.arb"

# Screens whose strings live in lib/l10n/*.arb. Add a name here when it is
# migrated; the check then holds it to zero.
MIGRATED = {
    "unlock_screen.dart",
    "lock_screen.dart",
    "voice_widgets.dart",
    # The inline video bubble (continuous-b, playback half): its notice and
    # play/pause labels come from the ARB.
    "video_widgets.dart",
    "disappearing_timer.dart",
    "search_screen.dart",
    "home_screen.dart",
    "add_contact_screen.dart",
    "connect_tab.dart",
    "onboarding_screen.dart",
    "group_screens.dart",
    "link_device_screen.dart",
    "backup_screen.dart",
    "contact_info_screen.dart",
    "chat_screen.dart",
    "requests_screen.dart",
    # No strings of its own; listed so that one added later is caught.
    "theme.dart",
    "settings_screen.dart",
    "crypto_bench_screen.dart",
    # The cleartext-relay confirmation. Its words come from the ARB; listed
    # so that a literal added to it later is caught.
    "relay_warning.dart",
    # Shows an invite that arrived by link. No strings of its own; listed so
    # that one added later is caught.
    "invite_link_watcher.dart",
    # Handles (phase 38): Settings › Your handle, and Add contact's Handle
    # tab. Localised from the start.
    "handle_screen.dart",
    "find_handle_screen.dart",
    # Public links (phase 39): Settings › Your public link, and the screen
    # a link someone published opens on. Localised from the start.
    "intro_link_screen.dart",
    "open_link_screen.dart",
    # Reporting an account or a message (docs/reporting.md). Localised from
    # the start.
    "report_screen.dart",
}

# Literals that look user-visible and are not.
ALLOWED = {
    "package:flutter/material.dart", "package:flutter/services.dart",
    "theme.dart", "../core/app_lock.dart",
    # A paperclip is a paperclip in every locale.
    "📎 ",
    # The shape of a recovery code, shown as a hint in the field. The format
    # is fixed by BACKUP.md — 25 Crockford base32 characters in five groups —
    # so it is the same in every locale and translating it would be wrong.
    "ZBK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
    # The shape of a pairing code, shown as a hint in the field. Like the
    # recovery code above it is a fixed format, not prose.
    "ABCDE-FGHIJ-\u2026",
}

# Exemptions that are only safe in one file. A global entry hides a literal in
# all fifteen screens, which is too much reach for a word as ordinary as
# "Unknown": it would stop being flagged in the one place it IS a label.
ALLOWED_IN = {
    "settings_screen.dart": {
        # The shape of a relay URL, shown as a hint in the developer field.
        # A URL is a URL in every locale.
        "wss://relay.example.com",
    },
    "link_device_screen.dart": {
        # NOT a label. This is the value written into a contact's sealed
        # enc_name when the bundle carries no display name, and
        # core/chat_service.dart sets the same default in two other places.
        # Localising this one would make the same missing name appear in two
        # languages depending on which code path created the contact. The real
        # fix is to store the absence and render l.grpUnknown at display time,
        # which is a change to core and to every reader of that column, not to
        # this screen.
        "Unknown",
    },
}


def literals(src: str, name: str = ""):
    """Quoted strings that plausibly reach a user's eyes.

    [name] is the file's basename, used to apply ALLOWED_IN. Omitting it only
    ever over-reports, which is the safe direction.
    """
    here = ALLOWED_IN.get(name, frozenset())
    out = []
    # Both quote styles. The first version scanned single quotes only, and a
    # string with an apostrophe in it — "Recording isn't available" — is
    # exactly the one Dart authors write in double quotes; it sat in a screen
    # uncounted. Comment lines are skipped so prose in them is not flagged.
    # An escape inside the literal — \' in "device's", \n at a line break —
    # must not end the match: the first version stopped at any backslash and
    # so never saw "Z 1.0.0 — zero-trust messenger\n", which had been wrong
    # for eighteen releases.
    for m in re.finditer(
            r"'((?:[^'\\\n]|\\.){3,})'|\"((?:[^\"\\\n]|\\.){3,})\"", src):
        line_start = src.rfind("\n", 0, m.start()) + 1
        if src[line_start:m.start()].lstrip().startswith("//"):
            continue
        v = m.group(1) if m.group(1) is not None else m.group(2)
        v = v.replace("\\'", "'").replace('\\"', '"').replace("\\n", " ")
        if v in ALLOWED or v in here:
            continue
        # An import, a path, a URI or a MIME type: none has a space in it.
        # Until 2026-11-01 any literal with a "/" was taken for one, and the
        # chat screen's file card said "receiving ${f.gotChunks}/
        # ${f.totalChunks}…" in English in every language, unflagged.
        if v.startswith("package:") or ("/" in v and " " not in v) \
                or v.startswith("z/"):
            continue
        if " " in v or v[0].isupper():
            out.append((src.count("\n", 0, m.start()) + 1, v))
    return out


# Keys allowed to exist without a reference. Nothing is here yet; the entry
# format is "key": "why".
UNUSED_OK = {}


def arb_problems():
    """The ARB's own integrity, independent of any screen.

    Three things go wrong quietly over a migration this long. A key gets
    defined twice and the later one silently wins. A key gets added without a
    description, so a translator sees "confirm" with no idea what is being
    confirmed. And a key outlives its last reference — which costs real money,
    because somebody translates a string nobody will ever see. None of these
    fail a build on their own, so nothing catches them until a translator asks.
    """
    out = []
    raw = ARB.read_text(encoding="utf-8")

    # A duplicate key: the second silently replaces the first, so a parsed
    # document cannot show one. It is caught during parsing instead.
    #
    # This was a regex anchored at `^  "` — exactly two spaces — and every
    # check in this function walks the list it produced, so re-indenting the
    # file emptied the list and the duplicate check, the description check
    # and the unused-key check all passed over nothing while the script went
    # on reporting that all was well. Demonstrated before it was changed: the
    # same duplicated key is reported at two spaces and invisible at three.
    # An editor's "format document" would have done it.
    #
    # A looser regex would have been the same bug with a wider tolerance —
    # it matched the nested keys inside `@meta` blocks too. The parser knows
    # the structure, so it is what decides both the key list and the
    # duplicates, and neither depends on how the file is laid out.
    dups: list[str] = []

    def _pairs(items):
        seen: dict[str, object] = {}
        for k, v in items:
            if k in seen:
                dups.append(k)
            seen[k] = v
        return seen

    data = json.loads(raw, object_pairs_hook=_pairs)
    for key, n in collections.Counter(dups).items():
        out.append(f"app/lib/l10n/app_en.arb: \"{key}\" is defined "
                   f"{n + 1} times; the last one silently wins.")
    keys = [k for k in data if not k.startswith("@")]
    if not keys:
        out.append(
            "app/lib/l10n/app_en.arb: no keys at all, so every check below "
            "would pass over nothing. A check that finds nothing must say so "
            "rather than agree."
        )
    for key in keys:
        meta = data.get(f"@{key}")
        if not isinstance(meta, dict) or not meta.get("description"):
            out.append(f"app/lib/l10n/app_en.arb: \"{key}\" has no "
                       f"description. A translator cannot render a string "
                       f"whose purpose is not stated.")

    # Flutter has no reflection, so every reference is a static `l.name` or
    # `AppLocalizations.of(context).name` and can be found by reading.
    src = "".join(
        p.read_text(encoding="utf-8")
        for p in sorted((ROOT / "app" / "lib").rglob("*.dart"))
        if "l10n/app_localizations" not in p.as_posix()
    )
    used = set(re.findall(r"\bl\.([A-Za-z0-9_]+)", src))
    used |= set(re.findall(r"AppLocalizations\.of\(context\)\.([A-Za-z0-9_]+)",
                           src))
    for key in sorted(set(keys) - used - set(UNUSED_OK)):
        out.append(f"app/lib/l10n/app_en.arb: \"{key}\" is not referenced "
                   f"anywhere. Delete it, or record why it stays in "
                   f"UNUSED_OK in this script.")
    return out


def translation_problems():
    """Every other locale carries every English key, and only those.

    Added with the first translation. A missing key does not fail the build:
    gen-l10n falls back to English for it, so a screen quietly shows one
    English sentence among Spanish ones — which is how a partial translation
    ships without anyone noticing. An extra key is a string somebody
    translated for nothing. A placeholder that differs is a crash at render
    time in one locale only; a plural case that differs is a sentence that
    reads wrongly for one count only.
    """
    out = []
    en = json.loads(ARB.read_text(encoding="utf-8"))
    en_keys = {k for k in en if not k.startswith("@")}

    def shape(s):
        # Placeholders and plural cases, order-independent.
        holes = set(re.findall(r"\{([A-Za-z0-9_]+)\}", s))
        holes |= set(re.findall(r"\{(\w+),\s*plural", s))
        cases = set(re.findall(r"(=\d+|zero|one|two|few|many|other)\s*\{", s))
        return holes, cases

    for arb in sorted(ARB.parent.glob("app_*.arb")):
        if arb == ARB:
            continue
        name = f"app/lib/l10n/{arb.name}"
        data = json.loads(arb.read_text(encoding="utf-8"))
        keys = {k for k in data if not k.startswith("@")}
        for k in sorted(en_keys - keys):
            out.append(f"{name}: \"{k}\" is missing; that screen would show "
                       f"English for it and nothing would fail.")
        for k in sorted(keys - en_keys):
            out.append(f"{name}: \"{k}\" is not in app_en.arb; a string "
                       f"nobody will ever see.")
        for k in sorted(en_keys & keys):
            if shape(en[k]) != shape(data[k]):
                out.append(f"{name}: \"{k}\" has different placeholders or "
                           f"plural cases from app_en.arb.")
            if data[k].strip() == "" and en[k].strip() != "":
                out.append(f"{name}: \"{k}\" is empty.")
    return out


SERVICE = ROOT / "app" / "lib" / "core" / "chat_service.dart"


def service_problems():
    """The service must never store a system message as a sentence.

    Sixteen kinds of English were being written into the vault as prose
    ("You left the group.") and rendered verbatim in every locale. They are
    stored as a kind now, so every call must pass systemBody(...) — a string
    literal here is the old mistake coming back, and no screen count would
    ever show it.
    """
    out = []
    src = SERVICE.read_text(encoding="utf-8")
    for m in re.finditer(r"_insertSystemMessage\(\s*(.*?)\)\s*;", src, re.S):
        call = m.group(1)
        if "systemBody(" in call:
            continue
        if call.startswith("String rid"):  # the definition
            continue
        line = src.count("\n", 0, m.start()) + 1
        out.append(f"app/lib/core/chat_service.dart:{line}: _insertSystemMessage "
                   f"called without systemBody(...). A sentence stored in the "
                   f"vault is frozen in one language; store a kind.")
    return out


def main() -> int:
    problems = arb_problems() + translation_problems() + service_problems()
    remaining = {}

    # Every name in MIGRATED is a file that exists, or the rule it names
    # holds nothing. Renaming `search_screen.dart` to `search_view.dart`
    # dropped it out of the set by name: its literals were counted as
    # "remaining" and the guard said "no migrated screen has regressed" with
    # a hardcoded string sitting in a screen that had been migrated — and
    # `done = len(MIGRATED)` still said 17, so check_ga.py's "N of M screens"
    # matched GA_CHECKLIST too. The same rule check_relay_url.py applies to
    # its ACCEPTORS, for the same reason: an entry naming a file that is not
    # there is a reviewed decision about nothing.
    for name in sorted(MIGRATED):
        if not (UI / name).exists():
            problems.append(
                f"app/lib/ui/{name} is listed in MIGRATED and does not exist. "
                f"If the screen was renamed, rename it here too — until then "
                f"it is no longer held to zero literals and a regression in "
                f"it passes this check."
            )

    for path in sorted(UI.glob("*.dart")):
        found = literals(path.read_text(), path.name)
        if path.name in MIGRATED:
            for line, v in found:
                problems.append(
                    f"app/lib/ui/{path.name}:{line}: hardcoded string in a "
                    f"MIGRATED screen: \"{v[:60]}\". Add it to "
                    f"lib/l10n/app_en.arb and use AppLocalizations, or list it "
                    f"in ALLOWED (or ALLOWED_IN, if it is only safe here) in "
                    f"this script if it never reaches a user."
                )
        elif found:
            remaining[path.name] = len(found)

    # main.dart, held to zero the same way — see MAIN above.
    if not MAIN.exists():
        problems.append(
            "app/lib/main.dart is missing — this check scans it for hardcoded "
            "user-visible strings and cannot with the file gone."
        )
    else:
        for line, v in literals(MAIN.read_text(), MAIN.name):
            problems.append(
                f"app/lib/{MAIN.name}:{line}: hardcoded string: \"{v[:60]}\". "
                f"main.dart renders user-visible text (the unlock errors, the "
                f"fatal-start screen); add it to lib/l10n/app_en.arb and use "
                f"AppLocalizations, or list it in ALLOWED in this script if it "
                f"never reaches a user."
            )

    done = len(MIGRATED)
    total_files = len(list(UI.glob("*.dart")))
    left = sum(remaining.values())
    print(f"migrated: {done}/{total_files} screens   "
          f"strings still hardcoded: {left}")
    if remaining:
        for name, n in sorted(remaining.items(), key=lambda x: -x[1]):
            print(f"  {n:4d}  app/lib/ui/{name}")

    if problems:
        print(f"\n{len(problems)} problem(s):\n")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("\nno migrated screen has regressed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
