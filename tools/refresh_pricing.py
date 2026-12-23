#!/usr/bin/env python3
"""
Title: StratusScan Bundled Pricing Snapshot Generator
Version: v0.2.0
Date: DEC-22-2026

Description:
Regenerates every bundled ``reference/*-pricing.json`` snapshot from the AWS
Price List Bulk API public feed. Developer tool -- not on the CloudShell runtime
path, not imported by any exporter. Standard library only regardless.

It shares its extractors with the runtime fetch in ``pricing_feed.py``, so the
committed snapshot and a live fetch of the same feed version produce the same
records. That is deliberate: a fallback that is generated differently from the
live path is a second source of truth wearing the first one's name.

It derives nothing. No multipliers, no scaling across sizes within a family, no
extrapolation from an anchor SKU, no computing GovCloud from commercial, no
computing Windows from Linux. A price with no feed row is absent (records) or
``null``. Issue #296 is what the alternative looks like: 80% of the EC2
commercial block was synthesized from per-family base rates and overstated cost
by 8.6% on average for seven months.

Every Region an offer publishes is pulled (ordinary Regions only -- Local Zone
and Wavelength entries are not StratusScan Regions), GovCloud included, each
from its own feed. The run is all-or-nothing: if a published Region fails, or
returns no rows for a dataset (X-M09), nothing is written.

The feed needs no credentials and no IAM grant.

Usage:
    python tools/refresh_pricing.py --dry-run               # every offer, no write
    python tools/refresh_pricing.py --write                 # every offer
    python tools/refresh_pricing.py --offer AmazonS3 --write
    python tools/refresh_pricing.py --offer AmazonEC2 --dry-run

Expect a few minutes and roughly 10 GB of download for a full AmazonEC2 pass
(the feed host serves no compression and a Region's CSV is 200-300 MB). Nothing
is written to disk but the final JSON: each CSV is streamed and discarded, and
peak memory is the distilled records, not the feed.

Size guard: ``--max-reference-mb`` (default 25) refuses to write if the
``reference/`` directory would exceed it, and prints the per-file sizes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pricing_feed  # noqa: E402  (path shim must run first)

REFERENCE_DIR = _REPO_ROOT / "reference"
TOOL_VERSION = "v0.2.0"
DEFAULT_MAX_REFERENCE_MB = 25.0

#: Containers written one child per line so a monthly refresh PR shows a
#: reviewable per-record diff instead of one multi-megabyte line.
_ROW_PER_LINE = ("records", "regions")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_existing(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def dumps_snapshot(snapshot: dict[str, Any]) -> str:
    """
    Serialise a snapshot as JSON with one record (or Region) per line.

    Plain ``indent=2`` puts every rate on its own line and makes the committed
    files several times larger; one line per record keeps them compact and
    keeps ``git diff`` readable.
    """
    items = list(snapshot.items())
    lines = ["{"]
    for index, (key, value) in enumerate(items):
        comma = "," if index < len(items) - 1 else ""
        if key in _ROW_PER_LINE and isinstance(value, dict):
            lines.append(f"  {json.dumps(key)}: {{")
            children = list(value.items())
            for child_index, (child_key, child_value) in enumerate(children):
                child_comma = "," if child_index < len(children) - 1 else ""
                lines.append(
                    f"    {json.dumps(child_key)}: "
                    f"{json.dumps(child_value, separators=(',', ':'))}{child_comma}"
                )
            lines.append(f"  }}{comma}")
        else:
            body = json.dumps(value, indent=2).replace("\n", "\n  ")
            lines.append(f"  {json.dumps(key)}: {body}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


# -----------------------------------------------------------------------------
# Diff
# -----------------------------------------------------------------------------


def _leaves(snapshot: dict[str, Any]) -> dict[tuple[str, ...], Any]:
    """Flatten a snapshot's price content to ``{(region, name, field...): value}``."""
    out: dict[tuple[str, ...], Any] = {}
    if "records" in snapshot:
        for name, record in snapshot["records"].items():
            for field in ("vcpu", "memory_gib"):
                out[("*", name, field)] = record.get(field)
            for region, block in (record.get("pricing") or {}).items():
                if not isinstance(block, dict):
                    continue
                if isinstance(block.get("rates"), dict):  # RDS shape
                    block = block["rates"]
                for field, value in block.items():
                    out[(region, name, field)] = value
    # A pre-#323 flat file has only the us-east-1 ``rates`` block; read it so the
    # first regeneration diffs against the hand-built numbers it replaces.
    by_region = snapshot.get("regions")
    if by_region is None and isinstance(snapshot.get("rates"), dict):
        by_region = {"us-east-1": snapshot["rates"]}
    for region, block in (by_region or {}).items():
        for key, value in (block or {}).items():
            if isinstance(value, dict):
                for field, sub in value.items():
                    out[(region, key, field)] = sub
            else:
                out[(region, key)] = value
    return out


def diff_summary(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """
    Compare an existing snapshot against a freshly generated one.

    A refresh that nobody can review is how bad data survives, so this prints
    what changed -- counts overall and for the required Regions, and the largest
    movements -- rather than a record count. A file in a pre-#323 shape has no
    comparable leaves, so everything reads as newly priced.
    """
    before, after = _leaves(old), _leaves(new)
    lines = [f"values: {len(before):,} -> {len(after):,}"]
    scopes = [("all Regions", None)] + [(r, r) for r in pricing_feed.REQUIRED_REGIONS]
    for label, region in scopes:
        same = changed = filled = cleared = 0
        worst: list[tuple[float, tuple[str, ...], Any, Any]] = []
        for path in set(before) | set(after):
            if region is not None and path[0] != region:
                continue
            b, a = before.get(path), after.get(path)
            if b == a:
                same += 1
            elif b is None:
                filled += 1
            elif a is None:
                cleared += 1
            else:
                changed += 1
                if isinstance(a, (int, float)) and isinstance(b, (int, float)) and b:
                    worst.append((abs(a - b) / abs(b), path, b, a))
        lines.append(
            f"{label}: unchanged={same:,} changed={changed:,} "
            f"newly-priced={filled:,} now-absent={cleared:,}"
        )
        if region is not None:
            for ratio, path, b, a in sorted(worst, reverse=True)[:3]:
                lines.append(f"    {'/'.join(path[1:])}: {b} -> {a}  ({ratio:+.0%})")
    return lines


# -----------------------------------------------------------------------------
# Plan, check, write
# -----------------------------------------------------------------------------


def _offers_for(choice: str) -> list[str]:
    all_offers = sorted({d.offer_code for d in pricing_feed.DATASETS.values()})
    if choice == "all":
        return all_offers
    return [choice]


def _regions_for(
    offer: str, reference: set[str], override: list[str] | None, timeout: float
) -> tuple[list[str], list[str]]:
    """
    Decide which Regions to pull for one offer.

    Returns ``(regions, not_published)``. The offer's own region index is the
    authority for what can be pulled; ``reference`` (every ordinary Region the
    EC2 offer publishes) makes a gap visible: a Region the reference has and
    this offer lacks is recorded as not published, never silently dropped.

    Raises:
        pricing_feed.FeedError: A REQUIRED Region is not published by the offer.
    """
    published = pricing_feed.list_feed_regions(offer, timeout)
    missing_required = [r for r in pricing_feed.REQUIRED_REGIONS if r not in published]
    if missing_required:
        raise pricing_feed.FeedError(
            f"{offer} does not publish required Region(s) {missing_required}; refusing to "
            f"produce a snapshot that would silently lack them."
        )
    if override:
        unknown = [r for r in override if r not in published]
        if unknown:
            raise pricing_feed.FeedError(f"{offer} does not publish Region(s) {unknown}")
        return override, sorted(reference - set(published))
    return published, sorted(reference - set(published))


def main(argv: list[str] | None = None) -> int:
    all_offers = sorted({d.offer_code for d in pricing_feed.DATASETS.values()})
    parser = argparse.ArgumentParser(
        description="Regenerate the bundled pricing snapshots from the AWS price feed."
    )
    parser.add_argument(
        "--offer",
        default="all",
        choices=["all", *all_offers],
        help="Offer to regenerate (default: all of them).",
    )
    parser.add_argument(
        "--regions",
        default="",
        help="Comma-separated Region override. A partial pull is refused for --write "
        "unless --allow-partial is given.",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Permit --write with a --regions subset (development only).",
    )
    parser.add_argument(
        "--timeout", type=float, default=60.0, help="Per-socket timeout in seconds."
    )
    parser.add_argument(
        "--max-reference-mb",
        type=float,
        default=DEFAULT_MAX_REFERENCE_MB,
        help="Refuse to write if reference/ would exceed this many MB.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="Write the regenerated snapshots.")
    group.add_argument("--dry-run", action="store_true", help="Fetch and diff without writing.")
    args = parser.parse_args(argv)

    override = [r.strip() for r in args.regions.split(",") if r.strip()] or None
    if args.write and override and not args.allow_partial:
        print(
            "FAILED: --write with --regions would write a partial snapshot that looks "
            "complete. Drop --regions, or pass --allow-partial to override.",
            file=sys.stderr,
        )
        return 2

    print(f"refresh_pricing.py {TOOL_VERSION}  sha256 {_sha256(Path(__file__))}")
    print(f"Offers: {', '.join(_offers_for(args.offer))}")
    print("Streaming the feed. Bodies are never retained on disk.\n")

    def say(line: str) -> None:
        print(f"  {line}", flush=True)

    try:
        reference = set(pricing_feed.list_feed_regions("AmazonEC2", args.timeout))
        reference |= set(pricing_feed.REQUIRED_REGIONS)
        produced: dict[str, dict[str, Any]] = {}
        generator_sha = _sha256(Path(__file__))
        for offer in _offers_for(args.offer):
            regions, not_published = _regions_for(offer, reference, override, args.timeout)
            say(f"{offer}: {len(regions)} Regions to pull; not published: {not_published or 'none'}")
            snapshots = pricing_feed.build_snapshots(
                offer,
                tuple(regions),
                timeout=args.timeout,
                progress=say,
                not_published=not_published,
            )
            for name, snapshot in snapshots.items():
                snapshot["provenance"]["generator_sha256"] = generator_sha
                produced[name] = snapshot
    except pricing_feed.FeedError as exc:
        print(f"\nFAILED: {exc}", file=sys.stderr)
        print("Nothing was written.", file=sys.stderr)
        return 1

    # Serialise everything first: the size guard needs the real bytes, and a
    # serialisation error must happen before any file is touched.
    rendered = {name: dumps_snapshot(s) for name, s in produced.items()}
    new_sizes = {pricing_feed.DATASETS[n].filename: len(text.encode("utf-8")) for n, text in rendered.items()}

    print("\nDiff against the committed snapshots:")
    for name, snapshot in produced.items():
        dataset = pricing_feed.DATASETS[name]
        print(f"\n[{name}] {dataset.filename}  feed {snapshot['provenance']['feed_version']}  "
              f"{snapshot['record_count']:,} records")
        for line in diff_summary(_load_existing(REFERENCE_DIR / dataset.filename), snapshot):
            print(f"  {line}")

    total = 0
    print("\nSizes (bytes):")
    for path in sorted(REFERENCE_DIR.glob("*.json")):
        size = new_sizes.get(path.name, path.stat().st_size)
        total += size
        old = path.stat().st_size
        marker = "" if path.name in new_sizes else "  (unchanged, not regenerated)"
        print(f"  {path.name:34s} {old:>11,} -> {size:>11,}{marker}")
    for filename in sorted(set(new_sizes) - {p.name for p in REFERENCE_DIR.glob("*.json")}):
        total += new_sizes[filename]
        print(f"  {filename:34s} {'(new)':>11s} -> {new_sizes[filename]:>11,}")
    print(f"  {'TOTAL':34s} {'':>11s}    {total:>11,}  (limit {int(args.max_reference_mb * 1024 * 1024):,})")

    if total > args.max_reference_mb * 1024 * 1024:
        print(
            f"\nFAILED: reference/ would be {total / 1048576:.1f} MB, over the "
            f"{args.max_reference_mb:.0f} MB limit. Nothing was written. Trim the stored "
            f"attributes or raise --max-reference-mb deliberately.",
            file=sys.stderr,
        )
        return 3

    if args.dry_run:
        print("\nDry run. Nothing written.")
        return 0

    REFERENCE_DIR.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    try:
        for name, text in rendered.items():
            target = REFERENCE_DIR / pricing_feed.DATASETS[name].filename
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=REFERENCE_DIR, suffix=".tmp", delete=False
            ) as handle:
                handle.write(text)
                temp = Path(handle.name)
            os.replace(temp, target)
            written.append(target)
    except OSError as exc:
        print(f"\nFAILED while writing: {exc}. Written so far: {[p.name for p in written]}", file=sys.stderr)
        return 1
    for target in written:
        print(f"Wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
