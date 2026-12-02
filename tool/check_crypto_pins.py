#!/usr/bin/env python3
"""Fail when the protocol and the app resolve a different crypto package.

protocol/pubspec.yaml pins pqcrypto exactly because a caret once let CI
test whatever 0.4.x was newest instead of the version the app ships.
Both lockfiles are committed. A later edit can still move one side's
pqcrypto, cryptography, or crypto and leave the other, and the two
suites then pass while testing different bytes.

A package is in scope when its name is ``crypto`` or contains
``crypto`` — that covers pqcrypto and cryptography — and it is pinned
by both lockfiles. A package only one side uses is not a disagreement.
pqcrypto has to be in both: it is the pin this check exists for.

The comparison is the version and the content hash. The same version
string with a different hash is still a different package.
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print(
        "PyYAML is not installed, so this cannot compare the crypto pins "
        "in protocol/pubspec.lock and app/pubspec.lock.\n"
        "Install it (python3 -m pip install PyYAML) — a green run without "
        "it would mean nothing.",
        file=sys.stderr,
    )
    sys.exit(1)

ROOT = Path(__file__).resolve().parent.parent
LOCKS = {
    "protocol": ROOT / "protocol" / "pubspec.lock",
    "app": ROOT / "app" / "pubspec.lock",
}


def is_crypto(name: str) -> bool:
    return name == "crypto" or "crypto" in name


def pins(path: Path) -> dict[str, tuple[str, str]]:
    doc = yaml.safe_load(path.read_text()) or {}
    packages = doc.get("packages") or {}
    found: dict[str, tuple[str, str]] = {}
    for name, meta in packages.items():
        if not isinstance(meta, dict):
            continue
        version = str(meta.get("version") or "")
        desc = meta.get("description") or {}
        sha = str(desc.get("sha256") or "") if isinstance(desc, dict) else ""
        found[str(name)] = (version, sha)
    return found


def main() -> int:
    problems: list[str] = []
    loaded: dict[str, dict[str, tuple[str, str]]] = {}
    for side, path in LOCKS.items():
        if not path.exists():
            problems.append(f"{path.relative_to(ROOT)} is missing")
            continue
        loaded[side] = pins(path)

    if problems:
        for p in problems:
            print(f"  - {p}")
        return 1

    protocol = loaded["protocol"]
    app = loaded["app"]
    if "pqcrypto" not in protocol or "pqcrypto" not in app:
        problems.append(
            "pqcrypto must be pinned in both protocol/pubspec.lock and "
            "app/pubspec.lock. It is the package this check exists for."
        )

    shared = sorted(
        name for name in (set(protocol) & set(app)) if is_crypto(name)
    )
    if not shared and not any("pqcrypto" in p for p in problems):
        problems.append(
            "no shared crypto package in the two lockfiles — expected at "
            "least pqcrypto"
        )

    compared: list[str] = []
    for name in shared:
        pv, ph = protocol[name]
        av, ah = app[name]
        compared.append(f"{name} {av}")
        if pv != av or ph != ah:
            problems.append(
                f"{name}: protocol/pubspec.lock has {pv or 'no version'} "
                f"({ph[:12] or 'no hash'}) and app/pubspec.lock has "
                f"{av or 'no version'} ({ah[:12] or 'no hash'}). "
                f"The protocol tests whatever it resolved; the app ships "
                f"the other. Move the two pins together."
            )

    print("shared crypto pins: " + (", ".join(compared) or "(none)"))
    if problems:
        print(f"\n{len(problems)} problem(s):\n")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("protocol and app crypto pins agree.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
