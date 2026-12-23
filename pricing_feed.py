#!/usr/bin/env python3
"""
Title: StratusScan AWS Price List Bulk Feed Client
Version: v0.2.0
Date: DEC-22-2026

Description:
Single source of pricing rates for StratusScan. Every rate served by this
module comes from a row in AWS's published Price List Bulk API feed -- either
fetched at runtime, replayed from a version-keyed local cache, or read from the
bundled snapshot in ``reference/`` that ``tools/refresh_pricing.py`` generated
from that same feed with this same extractor.

Nothing here derives a price. There are no multipliers, no linear scaling
across instance sizes within a family, and no extrapolation from an anchor SKU.
A rate that has no feed row is recorded as ``None``, never as a neighbour's
value. Issue #296 documented what synthesis costs: 80% of the EC2 commercial
block was computed rather than retrieved, overstating cost by 8.6% on average
for seven months without anyone noticing.

The feed is public and unauthenticated -- no credentials, no IAM grant, no
``pricing:GetProducts``. That matters because the Price List Query API has no
endpoint in the ``aws-us-gov`` partition, so a GovCloud CloudShell run could
never call it (verified against botocore: ``get_available_regions('pricing',
partition_name='aws-us-gov')`` returns ``[]``).

Feed layout (verified 2026-09-17):
    https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<Offer>/current/region_index.json
    https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<Offer>/<version>/<region>/index.csv

Operational limits this module is built around, all measured:
- The feed host serves no compression. ``Accept-Encoding: gzip`` is ignored and
  no ``Content-Encoding`` header comes back, so raw bytes are wire bytes. The
  ``AmazonEC2`` ``us-east-1`` CSV is 302,856,576 bytes; ``us-gov-west-1`` is
  205,737,309.
- CloudShell gives 1 vCPU, 2 GiB RAM and 1 GB of persistent ``$HOME`` storage
  (AWS CloudShell User Guide, "Service quotas and restrictions").
- The raw body is therefore streamed and discarded, never written to disk.
  Peak RSS measured at 24 MB; the distilled EC2 artifact is ~112 KB, five
  thousand times under the $HOME quota.

Standard library only. This module is on the CloudShell runtime path.
"""

from __future__ import annotations

import csv
import datetime
import io
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_LOG = logging.getLogger("stratusscan.pricing_feed")

FEED_BASE = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws"

# The CSV carries five metadata lines before the header row. The header row is
# the first line beginning with the SKU column.
_HEADER_FIRST_FIELD = "SKU"

# Hours-per-month convention used by every reference file in this repo.
HOURS_PER_MONTH = 730

SCHEMA_VERSION = "3.0.0"

# Defaults mirrored in advanced_settings.get_default_settings()['pricing'].
DEFAULT_LIVE_FEED_ENABLED = True
DEFAULT_CACHE_TTL_HOURS = 168  # 7 days
# 640 MiB. The ceiling is checked against the SUM across Regions, and
# AmazonEC2 totals 508,593,885 bytes (302,856,576 us-east-1 +
# 205,737,309 us-gov-west-1), so a smaller value silently disables the live
# path for the one offer this is built for.
DEFAULT_MAX_FEED_BYTES = 671088640
DEFAULT_TIMEOUT_SECONDS = 30  # per-socket connect/read timeout
DEFAULT_MAX_SECONDS = 180  # hard wall-clock budget for one offer's fetch

_REFERENCE_DIR = Path(__file__).parent / "reference"


class FeedError(Exception):
    """Raised when the feed cannot be reached, parsed, or trusted."""


# =============================================================================
# PROVENANCE
# =============================================================================

#: ``source`` values recorded in provenance and surfaced in export output.
SOURCE_LIVE_FEED = "live-feed"
SOURCE_CACHED_FEED = "cached-feed"
SOURCE_BUNDLED = "bundled-snapshot"
SOURCE_UNAVAILABLE = "unavailable"


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


#: A bundled snapshot older than this is shown with a stale warning (#323). Old
#: prices are still used -- never hidden, never passed off as current.
STALE_AFTER_DAYS = 60


def format_snapshot_date(value: str | None) -> str:
    """
    Render an ISO date or timestamp as ``MM.DD.YYYY`` (the project date format).

    Anything that does not start with ``YYYY-MM-DD`` is returned unchanged, and
    an empty value renders as ``"unknown date"`` -- a note must never be blank.
    """
    text = (value or "").strip()
    if not text:
        return "unknown date"
    try:
        parsed = datetime.date.fromisoformat(text[:10])
    except ValueError:
        return text
    return parsed.strftime("%m.%d.%Y")


def _snapshot_date_of(provenance: dict[str, Any]) -> str:
    """The date a bundled snapshot was pulled (``snapshot_date``), else its feed date."""
    return (
        provenance.get("snapshot_date")
        or provenance.get("feed_publication_date")
        or provenance.get("retrieved_at")
        or ""
    )[:10]


def snapshot_age_days(
    provenance: dict[str, Any], today: datetime.date | None = None
) -> int | None:
    """
    Age in whole days of a bundled snapshot, or None when it cannot be known.

    Args:
        provenance: A provenance dict from :func:`get_pricing` or the bundled readers.
        today: The date to measure against. Injected so the 60-day rule can be
            tested with a fixed clock; defaults to the current UTC date.
    """
    raw = _snapshot_date_of(provenance)
    try:
        pulled = datetime.date.fromisoformat(raw)
    except ValueError:
        return None
    reference = today or datetime.datetime.now(datetime.timezone.utc).date()
    return (reference - pulled).days


def stale_warning(
    provenance: dict[str, Any], today: datetime.date | None = None
) -> str | None:
    """
    Return the stale-snapshot warning text, or None when no warning applies.

    Only a bundled snapshot can be stale: a live or cached feed read is current
    by construction. An undated bundled snapshot is treated as stale, because
    its age cannot be shown to be under the limit.
    """
    if provenance.get("source") != SOURCE_BUNDLED:
        return None
    age = snapshot_age_days(provenance, today)
    if age is None:
        return (
            "STALE PRICES: the bundled price snapshot has no readable date, so its "
            "age cannot be confirmed. Shown prices may not be current."
        )
    if age > STALE_AFTER_DAYS:
        return (
            f"STALE PRICES: the bundled price snapshot is {age} days old "
            f"(limit {STALE_AFTER_DAYS}). Shown prices may not be current; run with "
            "network access to the AWS price feed, or update StratusScan."
        )
    return None


def provenance_note(
    provenance: dict[str, Any], today: datetime.date | None = None
) -> str:
    """
    Render a provenance block as one short phrase for a workbook cell.

    This is the string that goes in an exporter's ``Cost Note`` column, so a
    reader can tell where a cost figure came from, and how old it is, without
    opening the repo. A bundled snapshot older than :data:`STALE_AFTER_DAYS`
    carries the stale warning in the same cell.

    Args:
        provenance: A provenance dict from :func:`get_pricing`.
        today: Clock for the stale rule; tests inject a fixed date.

    Returns:
        A phrase such as ``"AWS price feed, snapshot 09.17.2026 (live, feed
        version 20260917181725)"`` or ``"AWS price feed, snapshot 12.23.2026
        (bundled)"``. Never empty.
    """
    source = provenance.get("source", SOURCE_UNAVAILABLE)
    version = provenance.get("feed_version")

    if source in (SOURCE_LIVE_FEED, SOURCE_CACHED_FEED) and version:
        when = format_snapshot_date(provenance.get("retrieved_at"))
        kind = "live" if source == SOURCE_LIVE_FEED else "cached"
        return f"AWS price feed, snapshot {when} ({kind}, feed version {version})"

    if source == SOURCE_BUNDLED:
        note = f"AWS price feed, snapshot {format_snapshot_date(_snapshot_date_of(provenance))} (bundled"
        reason = provenance.get("fallback_reason")
        note += f"; {reason})" if reason else ")"
        warning = stale_warning(provenance, today)
        return f"{note}. {warning}" if warning else note

    reason = provenance.get("fallback_reason")
    return f"pricing source unavailable ({reason})" if reason else "pricing source unavailable"


# =============================================================================
# FEED ACCESS
# =============================================================================


def _open(url: str, timeout: float, method: str = "GET"):
    """Open a feed URL with an explicit timeout, raising FeedError on failure."""
    request = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": "StratusScan/pricing-feed", "Accept": "*/*"},
    )
    try:
        return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 (https literal)
    except urllib.error.HTTPError as exc:
        raise FeedError(f"HTTP {exc.code} from {url}") from exc
    except urllib.error.URLError as exc:
        raise FeedError(f"Cannot reach {url}: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise FeedError(f"Network error for {url}: {exc}") from exc


def resolve_current_version(
    offer_code: str, region: str, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> tuple[str, str]:
    """
    Resolve the feed version currently published for one offer and Region.

    Reads ``<offer>/current/region_index.json`` (~18 KB) and pulls the version
    out of the Region's ``currentVersionUrl``.

    The version is path segment 5 of
    ``/offers/v1.0/aws/AmazonEC2/20260917181725/us-east-1/index.json``. The
    audit harness that preceded this module read segment 4 -- the offer code --
    and that off-by-one is the reason this is spelled out here rather than
    inlined. Do not "simplify" it to ``split('/')[4]``.

    Args:
        offer_code: AWS offer code, e.g. ``"AmazonEC2"``.
        region: AWS Region code, e.g. ``"us-east-1"``.
        timeout: Per-socket timeout in seconds.

    Returns:
        ``(version, publication_date)`` -- e.g. ``("20260917181725",
        "2026-09-17T18:17:25Z")``.

    Raises:
        FeedError: The index is unreachable, malformed, or has no such Region.
    """
    url = f"{FEED_BASE}/{offer_code}/current/region_index.json"
    with _open(url, timeout) as response:
        try:
            index = json.loads(response.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise FeedError(f"Malformed region index for {offer_code}: {exc}") from exc

    entry = index.get("regions", {}).get(region)
    if not entry:
        raise FeedError(f"Offer {offer_code} publishes no feed for Region {region}")

    version_url = entry.get("currentVersionUrl", "")
    segments = version_url.split("/")
    # ['', 'offers', 'v1.0', 'aws', '<OfferCode>', '<version>', '<region>', 'index.json']
    if len(segments) < 7 or segments[4] != offer_code:
        raise FeedError(f"Unexpected currentVersionUrl for {offer_code}/{region}: {version_url!r}")
    version = segments[5]
    if not version.isdigit():
        raise FeedError(f"Feed version is not a version stamp: {version!r}")

    return version, index.get("publicationDate", "")


def feed_content_length(
    offer_code: str, version: str, region: str, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> int:
    """
    Return the exact byte size of one Region's CSV, without downloading it.

    The feed host serves no compression, so this is also the number of bytes
    that will cross the wire. Checked before every fetch so an operator is
    never surprised by a 302 MB transfer.

    Raises:
        FeedError: The HEAD request fails or returns no usable Content-Length.
    """
    url = f"{FEED_BASE}/{offer_code}/{version}/{region}/index.csv"
    with _open(url, timeout, method="HEAD") as response:
        raw = response.headers.get("Content-Length")
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise FeedError(f"No usable Content-Length for {url}") from exc


def iter_feed_rows(
    offer_code: str,
    version: str,
    region: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> Iterator[dict[str, str]]:
    """
    Stream one Region's price CSV a row at a time.

    The body is never buffered and never written to disk -- the us-east-1 EC2
    CSV is 302 MB against a 1 GB CloudShell ``$HOME``, and 2 GiB of RAM.
    Measured peak RSS for a full EC2 pass is 24 MB.

    Args:
        offer_code: AWS offer code.
        version: Feed version stamp from :func:`resolve_current_version`.
        region: AWS Region code.
        timeout: Per-socket timeout in seconds.
        deadline: Optional ``time.monotonic()`` value; the stream aborts once
            passed, so a slow link degrades to the bundled snapshot instead of
            hanging an export.

    Yields:
        One dict per CSV row, keyed by the feed's own column names.

    Raises:
        FeedError: Network failure, missing header row, or deadline exceeded.
    """
    url = f"{FEED_BASE}/{offer_code}/{version}/{region}/index.csv"
    response = _open(url, timeout)
    try:
        text = io.TextIOWrapper(response, encoding="utf-8", newline="")

        header: list[str] | None = None
        for _ in range(32):  # five metadata lines today; a small margin, not a guess
            line = text.readline()
            if not line:
                break
            if line.lstrip('"').startswith(_HEADER_FIRST_FIELD):
                header = next(csv.reader([line]))
                break
        if not header:
            raise FeedError(f"No header row found in {url}")

        reader = csv.DictReader(text, fieldnames=header)
        for checked, row in enumerate(reader, start=1):
            # Checking the clock every row would cost more than the parse.
            if deadline is not None and checked % 5000 == 0 and time.monotonic() > deadline:
                raise FeedError(f"Time budget exhausted while streaming {url}")
            yield row
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FeedError(f"Stream failed for {url}: {exc}") from exc
    finally:
        response.close()


# =============================================================================
# EXTRACTORS -- the only place a feed row becomes a stored value
# =============================================================================

#: Bare-metal instances are published under their own Product Family. Filtering
#: on "Compute Instance" alone silently drops all 158 ``.metal`` types with no
#: error -- an empty result that looks exactly like a correct one. Both values
#: are required.
EC2_PRODUCT_FAMILIES = ("Compute Instance", "Compute Instance (bare metal)")

#: On-demand SKU dimensions. Every one of these is required; dropping any of
#: them pulls in Spot, Dedicated, BYOL or bundled-software rows that look like
#: base rates and are not.
EC2_ONDEMAND_FILTERS: dict[str, str] = {
    "TermType": "OnDemand",
    # Capacity Block rows (operation RunInstances:CB) are also TermType
    # OnDemand and carry a $0.00 PricePerUnit. Without this filter they shadow
    # the real rate on exactly the instances where it matters most:
    # p6-b200.48xlarge would export at $0.00/month instead of $83,169.
    "MarketOption": "OnDemand",
    "Tenancy": "Shared",
    "CapacityStatus": "Used",
    "Pre Installed S/W": "NA",
    "License Model": "No License required",
    "Unit": "Hrs",
}

#: Reserved SKU dimensions, for ``linux_reserved_1yr_monthly_usd``.
EC2_RESERVED_FILTERS: dict[str, str] = {
    "TermType": "Reserved",
    "Tenancy": "Shared",
    "CapacityStatus": "Used",
    "Pre Installed S/W": "NA",
    "License Model": "No License required",
    "Unit": "Hrs",
    "LeaseContractLength": "1yr",
    "PurchaseOption": "No Upfront",
    "OfferingClass": "standard",
}

_EC2_OPERATING_SYSTEMS = ("Linux", "Windows")


def _matches(row: dict[str, str], filters: dict[str, str]) -> bool:
    """
    True when every filter column equals its wanted value.

    An absent column reads as ``""``. The feed's column set differs per Region
    file -- ``AmazonRDS`` ap-east-2 has no ``Deployment Model`` column at all
    because it has no RDS Custom -- and reading the absent column as ``None``
    made the ``"Deployment Model": ""`` filter reject every row, so 8 Regions
    produced zero RDS records.
    """
    return all((row.get(key) or "") == value for key, value in filters.items())


def _parse_price(raw: str | None) -> float | None:
    """Parse a feed PricePerUnit. Returns None for absent or unparseable values."""
    if raw is None or raw == "":
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _parse_vcpu(raw: str | None) -> int | None:
    if not raw:
        return None
    try:
        return int(float(raw))
    except ValueError:
        return None


def _parse_memory_gib(raw: str | None) -> float | None:
    """
    Parse the feed's ``Memory`` column, e.g. ``"8 GiB"``.

    Returns None for ``"NA"`` and for any unit that is not GiB, rather than
    guessing at a conversion.
    """
    if not raw:
        return None
    parts = raw.strip().split()
    if len(parts) != 2 or parts[1] != "GiB":
        return None
    try:
        return float(parts[0].replace(",", ""))
    except ValueError:
        return None


def extract_ec2_records(
    rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's EC2 feed rows into the ``reference/ec2-pricing.json`` shape.

    Used unchanged by both the runtime fetch and ``tools/refresh_pricing.py``,
    so a cached artifact and a bundled snapshot of the same feed version are
    byte-identical in their record block. That equivalence is the point: one
    extractor means the fallback path cannot drift from the live path.

    Every field written here is read from a feed row. Specifically:

    - Windows is the published Windows rate, never Linux plus a license
      formula. The current bundled file was built the wrong way -- its
      Windows-minus-Linux delta is exactly ``$0.046 x vCPU`` throughout, which
      is how issue #296 proved the block had been computed.
    - ``vcpu`` and ``memory_gib`` come from the feed's ``vCPU`` and ``Memory``
      columns, not from a per-size default. The bundled file records every
      ``.medium`` as 2 vCPU / 4 GiB and every ``.metal`` as 192 vCPU / 384 GiB;
      92 vCPU and 155 memory values disagree with AWS.
    - An instance type with no matching row for an OS gets ``None``.

    Args:
        rows: Row iterator from :func:`iter_feed_rows`.
        region_key: Region key to write under ``record['pricing']``.
        records: Accumulator, so several Regions fold into one record set.

    Returns:
        The same ``records`` dict, mutated in place.
    """
    for row in rows:
        instance_type = row.get("Instance Type")
        if not instance_type:
            continue
        if row.get("Product Family") not in EC2_PRODUCT_FAMILIES:
            continue

        is_ondemand = _matches(row, EC2_ONDEMAND_FILTERS)
        is_reserved = _matches(row, EC2_RESERVED_FILTERS)
        if not (is_ondemand or is_reserved):
            continue

        operating_system = row.get("Operating System")
        if operating_system not in _EC2_OPERATING_SYSTEMS:
            continue

        hourly = _parse_price(row.get("PricePerUnit"))
        if hourly is None:
            continue
        if hourly <= 0:
            # No compute instance is free. A zero here is a promotional,
            # capacity-reservation or placeholder row, and writing it would
            # report an expensive instance as costing nothing -- the one
            # failure mode worse than overstating cost.
            _LOG.debug(
                "Ignoring zero-price row for %s (%s, operation=%s)",
                instance_type,
                operating_system,
                row.get("operation"),
            )
            continue

        record = records.setdefault(
            instance_type,
            {
                "vcpu": None,
                "memory_gib": None,
                # The feed cannot distinguish arm64 from x86_64: its
                # "Processor Architecture" column only ever reads "64-bit" or
                # "32-bit or 64-bit". Inferring arm64 from the processor name
                # would be derivation, which this module does not do, so the
                # field stays null and the raw processor string is carried
                # instead. Callers needing a real architecture must use
                # ec2:DescribeInstanceTypes.
                "architecture": None,
                "physical_processor": None,
                "pricing": {},
            },
        )

        # Hardware specs are partition-independent; take them from whichever
        # Region supplies them first and leave them alone thereafter.
        if record["vcpu"] is None:
            record["vcpu"] = _parse_vcpu(row.get("vCPU"))
        if record["memory_gib"] is None:
            record["memory_gib"] = _parse_memory_gib(row.get("Memory"))
        if record["physical_processor"] is None:
            processor = (row.get("Physical Processor") or "").strip()
            record["physical_processor"] = processor or None

        block = record["pricing"].setdefault(
            region_key,
            {
                "linux_on_demand_monthly_usd": None,
                "linux_reserved_1yr_monthly_usd": None,
                "windows_on_demand_monthly_usd": None,
            },
        )

        monthly = round(hourly * HOURS_PER_MONTH, 2)
        if is_ondemand and operating_system == "Linux":
            field = "linux_on_demand_monthly_usd"
        elif is_ondemand and operating_system == "Windows":
            field = "windows_on_demand_monthly_usd"
        elif is_reserved and operating_system == "Linux":
            field = "linux_reserved_1yr_monthly_usd"
        else:
            continue

        existing = block[field]
        if existing is None:
            block[field] = monthly
        elif existing != monthly:
            # Two rows passed the same filter set with different prices, so the
            # filters do not pin a single SKU. Keeping the first is arbitrary,
            # which is exactly why it is logged rather than done quietly --
            # "last row wins" is how a Capacity Block row at $0.00 came to
            # shadow a real rate.
            _LOG.warning(
                "Ambiguous %s for %s in %s: keeping %s, also saw %s (operation=%s)",
                field,
                instance_type,
                region_key,
                existing,
                monthly,
                row.get("operation"),
            )

    return records


# =============================================================================
# RDS EXTRACTOR
# =============================================================================

#: On-demand RDS instance-hour SKU dimensions, verified against the live
#: ``AmazonRDS`` us-east-1 and us-gov-west-1 CSV headers (feed 20261210180110).
#: Each one excludes a product that shares the instance-hour unit but is not the
#: rate for a standard RDS instance:
#:
#: - ``Location Type``: Outposts rows are a different product at different rates.
#: - ``Deployment Model`` empty: ``Custom`` marks RDS Custom, a separate product
#:   whose rows share engine/edition/license text with the standard ones but
#:   carry different prices (db.m5.12xlarge Oracle EE Single-AZ: $4.104 BYOL vs
#:   $4.925 RDS Custom).
#: - ``Extended Support Pricing Year`` empty: Extended Support is billed
#:   separately and must not be mistaken for the instance rate.
RDS_ONDEMAND_FILTERS: dict[str, str] = {
    "Product Family": "Database Instance",
    "TermType": "OnDemand",
    "Unit": "Hrs",
    "Location Type": "AWS Region",
    "Deployment Model": "",
    "Extended Support Pricing Year": "",
}

#: Joins the four feed dimensions into one rate key. The values are the feed's
#: own strings, never normalised, so a key is always traceable to a feed row.
RDS_KEY_SEP = "|"


def rds_rate_key(engine: str, edition: str, license_model: str, deployment: str) -> str:
    """
    Build the rate key for one RDS product from the feed's four dimensions.

    ``engine``/``edition``/``license_model``/``deployment`` are the feed's
    ``Database Engine``, ``Database Edition``, ``License Model`` and
    ``Deployment Option`` columns. ``edition`` is the empty string for engines
    the feed does not split by edition (MySQL, PostgreSQL, MariaDB, Aurora).
    """
    return RDS_KEY_SEP.join((engine, edition, license_model, deployment))


def extract_rds_records(
    rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's ``AmazonRDS`` feed rows into the ``reference/rds-pricing.json`` shape.

    Shape: ``records[instance_class]['pricing'][region_key]['rates'][rate_key]``
    is the on-demand monthly USD rate, where ``rate_key`` comes from
    :func:`rds_rate_key`. Every combination of engine, edition, license model
    and deployment option is its own key, so nothing is substituted across
    editions or between Single-AZ and Multi-AZ: Multi-AZ is the published
    Multi-AZ row, never a multiple of the Single-AZ row.

    Two row classes that share a key are deliberately not stored:

    - ``UnusedBox:`` usage types repeat the ``InstanceUsage:`` price for the
      same SKU, so they add nothing.
    - ``InstanceUsageIOOptimized`` (Aurora I/O-Optimized) is a different rate
      for the same engine; folding it under the standard key would be exactly
      the cross-product substitution this module forbids. It is left out, so an
      I/O-Optimized Aurora instance has no row and prices as N/A.

    Args:
        rows: Row iterator from :func:`iter_feed_rows`.
        region_key: Region key to write under ``record['pricing']``.
        records: Accumulator, so several Regions fold into one record set.

    Returns:
        The same ``records`` dict, mutated in place.
    """
    for row in rows:
        instance_class = row.get("Instance Type")
        if not instance_class:
            continue
        if not _matches(row, RDS_ONDEMAND_FILTERS):
            continue

        usage_type = row.get("usageType") or ""
        if "UnusedBox" in usage_type or "IOOptimized" in usage_type:
            continue

        engine = row.get("Database Engine") or ""
        deployment = row.get("Deployment Option") or ""
        license_model = row.get("License Model") or ""
        if not (engine and deployment and license_model):
            continue

        hourly = _parse_price(row.get("PricePerUnit"))
        if hourly is None or hourly <= 0:
            # A free database instance does not exist; a zero is a placeholder
            # and would report an expensive instance as costing nothing.
            continue

        record = records.setdefault(
            instance_class, {"vcpu": None, "memory_gib": None, "pricing": {}}
        )
        if record["vcpu"] is None:
            record["vcpu"] = _parse_vcpu(row.get("vCPU"))
        if record["memory_gib"] is None:
            record["memory_gib"] = _parse_memory_gib(row.get("Memory"))

        rates = record["pricing"].setdefault(region_key, {"rates": {}})["rates"]
        key = rds_rate_key(engine, row.get("Database Edition") or "", license_model, deployment)
        monthly = round(hourly * HOURS_PER_MONTH, 2)

        existing = rates.get(key)
        if existing is None:
            rates[key] = monthly
        elif existing != monthly:
            # Filters did not pin a single SKU. Keep the first, but say so:
            # "last row wins" is how a wrong rate hides.
            _LOG.warning(
                "Ambiguous RDS rate for %s %s in %s: keeping %s, also saw %s (operation=%s)",
                instance_class,
                key,
                region_key,
                existing,
                monthly,
                row.get("operation"),
            )

    return records


# =============================================================================
# SHARED HELPERS FOR THE FLAT / PER-SERVICE EXTRACTORS (Issue #323)
# =============================================================================

#: Usage types carry a Region prefix such as ``USE1-``, ``UGW1-`` or ``EU-``
#: except in a few us-east-1 rows. It is stripped before a usage type is used as
#: part of a key, so a key never names a Region -- the Region is its own level.
_USAGE_PREFIX_RE = re.compile(r"^[A-Z0-9]+-")
_P = r"(?:[A-Z0-9]+-)?"  # optional Region prefix inside a usage-type pattern

#: Row classes that are a published price, not a placeholder.
_STORAGE_UNITS = ("GB-Mo", "GB-month", "GB-Month")


def _strip_region_prefix(usage_type: str) -> str:
    return _USAGE_PREFIX_RE.sub("", usage_type or "", count=1)


def _first(row: dict[str, str], *names: str) -> str:
    """
    Return the first non-empty value among ``names``.

    Column names are not stable across feeds: ``AmazonSageMaker`` us-east-1
    carries ``Memory(GB)`` and ``us-gov-west-1`` does not, and the vCPU column
    is ``V CPU`` in one offer and ``vCPU`` in another. Reading by a guessed
    header raised ``KeyError`` on a real file, so every optional column goes
    through here.
    """
    for name in names:
        value = row.get(name)
        if value:
            return value
    return ""


def _is_region_row(row: dict[str, str]) -> bool:
    """True for ordinary in-Region rows; False for Outposts / Local Zone / Wavelength."""
    return (row.get("Location Type") or "AWS Region") == "AWS Region"


def _on_demand_price(row: dict[str, str]) -> float | None:
    """The row's price when it is an on-demand row with a positive price, else None."""
    if row.get("TermType") != "OnDemand":
        return None
    price = _parse_price(row.get("PricePerUnit"))
    if price is None or price <= 0:
        # A zero is a free-tier or placeholder row. Writing it would report a
        # billed resource as costing nothing.
        return None
    return price


def _put_rate(
    target: dict[str, Any], key: str, value: Any, label: str, region_key: str, row: dict[str, str]
) -> None:
    """
    Store ``value`` under ``key``; if two rows disagree the key becomes ``None``.

    Two rows that pass the same filters with different prices mean the filters
    do not pin a single SKU. Keeping either one is a guess, so the rate is
    withheld (``None``, which consumers treat as "no feed row") and the conflict
    is logged for the refresh reviewer. A key already ``None`` stays ``None``.
    """
    if key not in target:
        target[key] = value
    elif target[key] is not None and target[key] != value:
        _LOG.warning(
            "Ambiguous %s rate %r in %s: %s vs %s (usageType=%s) -- withheld as null",
            label,
            key,
            region_key,
            target[key],
            value,
            row.get("usageType"),
        )
        target[key] = None


def _monthly(hourly: float) -> float:
    return round(hourly * HOURS_PER_MONTH, 2)


# =============================================================================
# EC2 OFFER: EBS, NAT GATEWAY, DEDICATED HOSTS
# =============================================================================

#: Provisioned-storage rows only. ``EBS:VolumeUsage`` (Magnetic), ``.gp2``,
#: ``.gp3``, ``.piops`` (io1), ``.io2``, ``.st1``, ``.sc1``. Excluded on
#: purpose: ``MULTI_AZ_1`` configurations (a different product at a different
#: rate), ``VolumeConsumedUsage`` (adaptive volumes billed on consumption) and
#: the ``.tier2`` rows.
_EBS_USAGE_RE = re.compile(rf"^{_P}EBS:VolumeUsage(?:\.(?:gp2|gp3|piops|io2|st1|sc1))?$")


def extract_ebs_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's EBS provisioned-storage rows into ``{volume_type: USD/GB-month}``.

    Keyed by the feed's own ``Volume API Name`` (``gp2``, ``gp3``, ``io1``,
    ``io2``, ``st1``, ``sc1``, ``standard``), which is also the API's
    ``VolumeType`` string, so an exporter looks a volume up directly.
    Provisioned IOPS, throughput and snapshot charges are separate feed rows and
    are not in this table.

    Written to ``reference/ebs-pricing.json`` (``AmazonEC2`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        if row.get("Product Family") != "Storage" or not _is_region_row(row):
            continue
        if row.get("Unit") not in _STORAGE_UNITS or not _EBS_USAGE_RE.match(row.get("usageType") or ""):
            continue
        price = _on_demand_price(row)
        volume_type = row.get("Volume API Name") or ""
        if price is None or not volume_type:
            continue
        _put_rate(block, volume_type, price, "EBS", region_key, row)
    return rates_by_region


_NATGW_HOURLY_RE = re.compile(rf"^{_P}NatGateway-Hours$")
_NATGW_BYTES_RE = re.compile(rf"^{_P}NatGateway-Bytes$")


def extract_natgw_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's standard NAT Gateway rows into ``hourly`` and ``data_processing_per_gb`` (USD).

    Regional NAT Gateways (``RegionalNatGateway-*``), provisioned-bandwidth
    gateways (``NatGateway-Prvd-*``) and the Transit Gateway / Cloud WAN
    variants are different products and are left out by the usage-type match.

    Written to ``reference/natgw-pricing.json`` (``AmazonEC2`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        if row.get("Product Family") != "NAT Gateway" or not _is_region_row(row):
            continue
        usage = row.get("usageType") or ""
        price = _on_demand_price(row)
        if price is None:
            continue
        if _NATGW_HOURLY_RE.match(usage) and row.get("Unit") == "Hrs":
            _put_rate(block, "hourly", price, "NAT gateway", region_key, row)
        elif _NATGW_BYTES_RE.match(usage) and row.get("Unit") == "GB":
            _put_rate(block, "data_processing_per_gb", price, "NAT gateway", region_key, row)
    return rates_by_region


_HOST_USAGE_RE = re.compile(rf"^{_P}HostUsage:(.+)$")


def extract_dedicated_host_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's on-demand Dedicated Host rows into ``{instance_family: {hourly, monthly}}``.

    The key is the family named in ``HostUsage:<family>`` (``m5``, ``c5n``,
    ``u-18tb1``), which is what ``describe_hosts`` reports as ``InstanceFamily``.
    Reserved Dedicated Host rows are a different term and are excluded.

    Written to ``reference/dedicated-host-pricing.json`` (``AmazonEC2`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        if row.get("Product Family") != "Dedicated Host" or not _is_region_row(row):
            continue
        if row.get("Unit") != "Hrs":
            continue
        match = _HOST_USAGE_RE.match(row.get("usageType") or "")
        price = _on_demand_price(row)
        if not match or price is None:
            continue
        entry = {"on_demand_hourly_usd": price, "on_demand_monthly_usd": _monthly(price)}
        _put_rate(block, match.group(1), entry, "dedicated host", region_key, row)
    return rates_by_region


# =============================================================================
# S3, EFS, FSX
# =============================================================================

#: usageType (Region prefix removed) -> rate key. The first three keys are the
#: ones ``s3_export.py`` and ``utils.estimate_s3_monthly_cost`` already use, so
#: the compatibility view below can be a straight copy. Every key is one
#: published row; nothing is computed.
#: Each usage type is paired with the ``Volume Type`` it must carry: in
#: ap-southeast-6 two Intelligent-Tiering ``...ObjectOverhead`` rows reuse the
#: Standard usage type at a different price, and only the Volume Type tells
#: them apart.
_S3_STORAGE_KEYS: dict[str, tuple[str, str]] = {
    "TimedStorage-ByteHrs": ("STANDARD", "Standard"),
    "TimedStorage-INT-FA-ByteHrs": ("INTELLIGENT_TIERING", "Intelligent-Tiering Frequent Access"),
    "TimedStorage-SIA-ByteHrs": ("STANDARD_IA", "Standard - Infrequent Access"),
    "TimedStorage-ZIA-ByteHrs": ("ONEZONE_IA", "One Zone - Infrequent Access"),
    "TimedStorage-GlacierByteHrs": ("GLACIER", "Amazon Glacier"),
    "TimedStorage-GIR-ByteHrs": ("GLACIER_IR", "Glacier Instant Retrieval"),
    # No ``TimedStorage-GDA-ByteHrs`` row exists in the AmazonS3 offer (checked
    # against feed 20261214230727: only ``TimedStorage-GDA-Staging``, a
    # different charge). DEEP_ARCHIVE is therefore absent -- never the staging
    # rate, and never the Intelligent-Tiering Deep Archive Access rate that the
    # hand-built file stored under this name.
    "TimedStorage-INT-IA-ByteHrs": (
        "INTELLIGENT_TIERING_INFREQUENT_ACCESS", "Intelligent-Tiering Infrequent Access"
    ),
    "TimedStorage-INT-AIA-ByteHrs": (
        "INTELLIGENT_TIERING_ARCHIVE_INSTANT_ACCESS", "Intelligent-Tiering Archive Instant Access"
    ),
    "TimedStorage-INT-AA-ByteHrs": (
        "INTELLIGENT_TIERING_ARCHIVE_ACCESS", "IntelligentTieringArchiveAccess"
    ),
    "TimedStorage-INT-DAA-ByteHrs": (
        "INTELLIGENT_TIERING_DEEP_ARCHIVE_ACCESS", "IntelligentTieringDeepArchiveAccess"
    ),
    "TimedStorage-RRS-ByteHrs": ("REDUCED_REDUNDANCY", "Reduced Redundancy"),
    "TimedStorage-XZ-ByteHrs": ("EXPRESS_ONEZONE", "Express One Zone"),
}


def extract_s3_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's S3 storage rows into ``{storage_class: USD/GB-month}``.

    S3 storage is tiered (the first 50 TB, the next 450 TB, over 500 TB). The
    stored rate is the first tier (``StartingRange`` 0), which is what the
    estimate has always meant; higher tiers are separate rows and are not
    stored, so a bucket over 50 TB is slightly over-estimated rather than
    averaged. Selection is by usage type, not by the ``Volume Type`` label --
    ``Volume Type`` "Glacier Deep Archive" also labels the *staging* row.

    Written to ``reference/s3-pricing.json`` (``AmazonS3`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        if row.get("Product Family") != "Storage" or not _is_region_row(row):
            continue
        if row.get("Unit") not in _STORAGE_UNITS or (row.get("StartingRange") or "0") != "0":
            continue
        # ``Files-TimedStorage`` and ``Tables-``/``Vectors-`` rows carry another
        # prefix after the Region and do not match.
        usage = _strip_region_prefix(row.get("usageType") or "")
        mapped = _S3_STORAGE_KEYS.get(usage)
        price = _on_demand_price(row)
        if mapped is None or price is None or (row.get("Volume Type") or "") != mapped[1]:
            continue
        _put_rate(block, mapped[0], price, "S3", region_key, row)
    return rates_by_region


_EFS_STORAGE_KEYS: dict[str, str] = {
    "TimedStorage-ByteHrs": "regional_standard_per_gb_month",
    "IATimedStorage-ByteHrs": "regional_ia_per_gb_month",
    "TimedStorage-Z-ByteHrs": "one_zone_standard_per_gb_month",
    "IATimedStorage-Z-ByteHrs": "one_zone_ia_per_gb_month",
    "ArchiveTimedStorage-ByteHrs": "regional_archive_per_gb_month",
}
_EFS_THROUGHPUT_USAGE = "ProvisionedTP-MiBpsHrs"


def extract_efs_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's EFS rows into storage rates (USD/GB-month) and provisioned throughput.

    Keys beginning ``regional_`` / ``one_zone_`` are the names ``efs_export.py``
    already reads. ``provisioned_throughput_per_mibps_month`` is the published
    Provisioned Throughput row. Elastic Throughput read/write and IA access
    charges are per-GB transfer rows and are not stored.

    Written to ``reference/efs-pricing.json`` (``AmazonEFS`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        family = row.get("Product Family")
        if family not in ("Storage", "Provisioned Throughput") or not _is_region_row(row):
            continue
        usage = _strip_region_prefix(row.get("usageType") or "")
        price = _on_demand_price(row)
        if price is None:
            continue
        if family == "Storage" and row.get("Unit") in _STORAGE_UNITS and usage in _EFS_STORAGE_KEYS:
            _put_rate(block, _EFS_STORAGE_KEYS[usage], price, "EFS", region_key, row)
        elif family == "Provisioned Throughput" and usage == _EFS_THROUGHPUT_USAGE:
            _put_rate(block, "provisioned_throughput_per_mibps_month", price, "EFS", region_key, row)
    return rates_by_region


def fsx_rate_key(file_system_type: str, deployment: str, storage_type: str, storage_tier: str, usage: str) -> str:
    """
    Build the FSx rate key from the feed's own dimensions.

    ``file_system_type``, ``deployment``, ``storage_type`` and ``storage_tier``
    are the feed's ``File system type``, ``Deployment option``, ``Storage type``
    and ``Storage tier`` columns; ``usage`` is the usage type with its Region
    prefix removed (``Storage.MultiAZ:SSD``). The usage type is part of the key
    because FSx for Lustre persistent SSD is published once per throughput tier
    (``Storage.SSD.50`` ... ``Storage.SSD.1000``) with the same four dimensions.
    """
    return RDS_KEY_SEP.join((file_system_type, deployment, storage_type, storage_tier, usage))


def extract_fsx_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's FSx storage and backup rows into ``{rate_key: USD/GB-month}``.

    Every combination of file-system type, deployment option, storage type and
    tier is its own key (:func:`fsx_rate_key`); Multi-AZ is the published
    Multi-AZ row, never a multiple of Single-AZ. Throughput, IOPS and request
    charges are other Product Families and are not stored. FSx File Cache rows
    have no file-system type and are skipped.

    Written to ``reference/fsx-pricing.json`` (``AmazonFSx`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        if row.get("Product Family") != "Storage" or not _is_region_row(row):
            continue
        if row.get("Unit") not in _STORAGE_UNITS:
            continue
        fs_type = _first(row, "File system type")
        price = _on_demand_price(row)
        if not fs_type or price is None:
            continue
        key = fsx_rate_key(
            fs_type,
            _first(row, "Deployment option"),
            _first(row, "Storage type"),
            _first(row, "Storage tier"),
            _strip_region_prefix(row.get("usageType") or ""),
        )
        _put_rate(block, key, price, "FSx", region_key, row)
    return rates_by_region


# =============================================================================
# INSTANCE-HOUR OFFERS: ELASTICACHE, OPENSEARCH, REDSHIFT, NEPTUNE, DOCUMENTDB, SAGEMAKER
# =============================================================================


def _record_for(records: dict[str, dict[str, Any]], name: str, **specs: Any) -> dict[str, Any]:
    """Get or create ``records[name]``; spec fields already set are left alone."""
    record = records.setdefault(name, {"vcpu": None, "memory_gib": None, "pricing": {}})
    for spec_name, value in specs.items():
        if record.get(spec_name) is None:
            record[spec_name] = value
    return record


def _hour_pair(prefix: str, hourly: float) -> dict[str, float]:
    return {f"{prefix}on_demand_hourly_usd": hourly, f"{prefix}on_demand_monthly_usd": _monthly(hourly)}


def _fold_pair(
    block: dict[str, Any], pair: dict[str, float], label: str, region_key: str, row: dict[str, str]
) -> None:
    for key, value in pair.items():
        _put_rate(block, key, value, label, region_key, row)


_ELASTICACHE_USAGE_RE = re.compile(rf"^{_P}NodeUsage:(cache\..+)$")
_ELASTICACHE_ENGINES = {"Memcached": "memcached", "Redis": "redis", "Valkey": "valkey"}


def extract_elasticache_records(
    rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's ElastiCache node rows into ``records[node_type]['pricing'][region]``.

    Fields per engine: ``{memcached|redis|valkey}_on_demand_{hourly,monthly}_usd``.
    Only plain ``NodeUsage:`` rows are taken. ``ExtendedSupport*`` (billed on
    top of the node) and ``SyncDurability`` (a different configuration) usage
    types do not match and are never folded in under the plain key. A size with
    no row for an engine has no field for it -- no scaling from a neighbour.

    Written to ``reference/elasticache-pricing.json`` (``AmazonElastiCache`` offer).
    """
    for row in rows:
        if row.get("Product Family") != "Cache Instance" or not _is_region_row(row):
            continue
        if row.get("Unit") != "Hrs":
            continue
        match = _ELASTICACHE_USAGE_RE.match(row.get("usageType") or "")
        engine = _ELASTICACHE_ENGINES.get(row.get("Cache Engine") or "")
        price = _on_demand_price(row)
        if not match or not engine or price is None:
            continue
        node_type = match.group(1)
        record = _record_for(
            records,
            node_type,
            vcpu=_parse_vcpu(row.get("vCPU")),
            memory_gib=_parse_memory_gib(row.get("Memory")),
            family=(row.get("Instance Family") or None),
        )
        block = record["pricing"].setdefault(region_key, {})
        _fold_pair(block, _hour_pair(f"{engine}_", price), "ElastiCache", region_key, row)
    return records


_OPENSEARCH_USAGE_RE = re.compile(rf"^{_P}ESInstance:(.+)$")


def extract_opensearch_records(
    rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's OpenSearch Service instance rows into ``records[<type>.search]``.

    Keyed by the feed's ``Instance Type`` (``m7i.2xlarge.search``), which is the
    API's ``InstanceType``. ``EnhancedOSExtendedSupport`` rows (extra charge on
    end-of-life versions) are excluded by the usage-type match.

    Written to ``reference/opensearch-pricing.json`` (``AmazonES`` offer).
    """
    for row in rows:
        if row.get("Product Family") != "Amazon OpenSearch Service Instance" or not _is_region_row(row):
            continue
        if row.get("Unit") != "Hrs" or not _OPENSEARCH_USAGE_RE.match(row.get("usageType") or ""):
            continue
        instance_type = row.get("Instance Type") or ""
        price = _on_demand_price(row)
        if not instance_type or price is None:
            continue
        memory_raw = _first(row, "Memory (GiB)")
        memory = None
        if memory_raw:
            try:
                memory = float(memory_raw.replace(",", ""))
            except ValueError:
                memory = None
        record = _record_for(
            records, instance_type, vcpu=_parse_vcpu(row.get("vCPU")), memory_gib=memory
        )
        block = record["pricing"].setdefault(region_key, {})
        _fold_pair(block, _hour_pair("", price), "OpenSearch", region_key, row)
    return records


_REDSHIFT_USAGE_RE = re.compile(rf"^{_P}Node:(.+)$")


def extract_redshift_records(
    rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's Redshift on-demand node rows into ``records[node_type]``.

    Reserved nodes, Serverless, Concurrency Scaling and Managed Storage are
    other Product Families / terms and are not stored.

    Written to ``reference/redshift-pricing.json`` (``AmazonRedshift`` offer).
    """
    for row in rows:
        if row.get("Product Family") != "Compute Instance" or not _is_region_row(row):
            continue
        if row.get("Unit") != "Hrs":
            continue
        match = _REDSHIFT_USAGE_RE.match(row.get("usageType") or "")
        price = _on_demand_price(row)
        if not match or price is None:
            continue
        record = _record_for(
            records,
            match.group(1),
            vcpu=_parse_vcpu(row.get("vCPU")),
            memory_gib=_parse_memory_gib(row.get("Memory")),
            storage=(row.get("Storage") or None),
        )
        block = record["pricing"].setdefault(region_key, {})
        _fold_pair(block, _hour_pair("", price), "Redshift", region_key, row)
    return records


def _database_instance_extractor(
    label: str,
) -> Callable[[Iterator[dict[str, str]], str, dict[str, dict[str, Any]]], dict[str, dict[str, Any]]]:
    """Build the Neptune / DocumentDB extractor: same feed layout, different offer."""

    def extract(
        rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
    ) -> dict[str, dict[str, Any]]:
        for row in rows:
            if row.get("Product Family") != "Database Instance" or not _is_region_row(row):
                continue
            if row.get("Unit") != "Hrs":
                continue
            usage = _strip_region_prefix(row.get("usageType") or "")
            if usage.startswith("InstanceUsageIOOptimized:"):
                prefix = "io_optimized_"
            elif usage.startswith("InstanceUsage:"):
                prefix = ""
            else:
                continue
            instance_class = row.get("Instance Type") or ""
            price = _on_demand_price(row)
            if not instance_class or price is None:
                continue
            record = _record_for(
                records,
                instance_class,
                vcpu=_parse_vcpu(row.get("vCPU")),
                memory_gib=_parse_memory_gib(row.get("Memory")),
                family=(_first(row, "Instance Family", "Instance Type Family") or None),
            )
            block = record["pricing"].setdefault(region_key, {})
            _fold_pair(block, _hour_pair(prefix, price), label, region_key, row)
        return records

    extract.__doc__ = (
        f"Fold one Region's {label} instance rows into ``records[db_class]['pricing'][region]``.\n\n"
        "``on_demand_*`` is the Standard (pay-per-use I/O) rate -- the configuration the\n"
        "exporter has always priced. ``io_optimized_on_demand_*`` is the separately published\n"
        "I/O-Optimized row. A class with no row for a configuration has no field for it:\n"
        "nothing is scaled from a neighbouring size."
    )
    return extract


extract_neptune_records = _database_instance_extractor("Neptune")
extract_neptune_records.__name__ = "extract_neptune_records"
extract_documentdb_records = _database_instance_extractor("DocumentDB")
extract_documentdb_records.__name__ = "extract_documentdb_records"


#: SageMaker prices the same ``ml.*`` type differently per component, so each
#: component gets its own fields. The hand-built file held one number per type
#: and applied it to notebooks, training jobs and endpoints alike.
_SAGEMAKER_COMPONENTS: dict[str, str] = {
    "Notebk": "notebook",
    "Train": "training",
    "Host": "hosting",
    "Processing": "processing",
    "Tsform": "batch_transform",
}
_SAGEMAKER_USAGE_RE = re.compile(rf"^{_P}(Notebk|Train|Host|Processing|Tsform):(ml\.[a-z0-9-]+\.[a-z0-9]+)$")


def extract_sagemaker_records(
    rows: Iterator[dict[str, str]], region_key: str, records: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's SageMaker ``ML Instance`` rows into ``records[ml.type]``.

    Fields: ``{notebook|training|hosting|processing|batch_transform}_on_demand_{hourly,monthly}_usd``.
    Studio, RStudio, async inference and HyperPod cluster usage types are
    different components and are not stored. ``on_demand_hourly_usd`` is added
    afterwards only where every published component agrees (see
    :func:`_sagemaker_single_rate`); choosing one component's rate for another
    is a substitution.

    Written to ``reference/sagemaker-pricing.json`` (``AmazonSageMaker`` offer).
    """
    for row in rows:
        if row.get("Product Family") != "ML Instance" or not _is_region_row(row):
            continue
        if row.get("Unit") != "Hrs":
            continue
        match = _SAGEMAKER_USAGE_RE.match(row.get("usageType") or "")
        price = _on_demand_price(row)
        if not match or price is None:
            continue
        component = _SAGEMAKER_COMPONENTS[match.group(1)]
        gpu_raw = _first(row, "GPU")
        record = _record_for(
            records,
            match.group(2),
            vcpu=_parse_vcpu(_first(row, "V CPU", "vCPU")),
            memory_gib=_parse_memory_gib(row.get("Memory")),
            gpu=(int(gpu_raw) if gpu_raw.isdigit() else None),
        )
        block = record["pricing"].setdefault(region_key, {})
        _fold_pair(block, _hour_pair(f"{component}_", price), "SageMaker", region_key, row)
    return records


def _sagemaker_single_rate(records: dict[str, dict[str, Any]]) -> None:
    """
    Add the legacy single ``on_demand_hourly_usd`` where it is unambiguous.

    ``sagemaker_export.py`` still reads one rate per ``ml.*`` type and applies it
    to notebooks, training jobs and endpoints. The field is written ONLY when
    every component the feed publishes for that type and Region has the same
    hourly price, so the single number is true of whichever component the
    exporter applies it to. Where components differ (``ml.t3.medium`` notebook
    vs hosting) no field is written and the exporter reports N/A rather than
    pick one component's rate for another. Removed with the exporter migration.
    """
    for record in records.values():
        for block in record["pricing"].values():
            hourly = {
                value
                for key, value in block.items()
                if key.endswith("_on_demand_hourly_usd") and value is not None
            }
            if len(hourly) == 1:
                block.update(_hour_pair("", next(iter(hourly))))


# =============================================================================
# RDS DATABASE STORAGE (Issue #319)
# =============================================================================


def rds_storage_key(
    engine: str,
    edition: str,
    license_model: str,
    volume_type: str,
    deployment: str,
    deployment_model: str,
) -> str:
    """
    Build the RDS storage rate key from the feed's own dimensions.

    The arguments are the feed's ``Database Engine``, ``Database Edition``,
    ``License Model``, ``Volume Type``, ``Deployment Option`` and
    ``Deployment Model`` (``Custom`` for RDS Custom, empty otherwise) columns;
    ``edition`` and ``license_model`` are empty where the feed leaves them so.
    Single-AZ, Multi-AZ, Multi-AZ (readable standbys) and SQL Server Mirror are
    distinct ``deployment`` values with their own rows. Edition is part of the
    key because RDS Custom for SQL Server prices storage differently by edition.
    """
    return RDS_KEY_SEP.join(
        (engine, edition, license_model, volume_type, deployment, deployment_model)
    )


def extract_rds_storage_rates(
    rows: Iterator[dict[str, str]], region_key: str, rates_by_region: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """
    Fold one Region's ``Database Storage`` rows into ``{rate_key: USD/GB-month}``.

    RDS storage has its own rows (``RDS:GP3-Storage``, ``Aurora:StorageUsage``,
    ...) at rates that differ from EBS's, so an RDS instance is never priced
    from ``ebs-pricing.json``. Provisioned-IOPS and throughput charges and
    Aurora I/O request charges are other units and are not stored here.

    Written to ``reference/rds-storage-pricing.json`` (``AmazonRDS`` offer).
    """
    block = rates_by_region.setdefault(region_key, {})
    for row in rows:
        if row.get("Product Family") != "Database Storage" or not _is_region_row(row):
            continue
        if row.get("Unit") not in _STORAGE_UNITS:
            continue
        engine = row.get("Database Engine") or ""
        volume_type = row.get("Volume Type") or ""
        deployment = row.get("Deployment Option") or ""
        price = _on_demand_price(row)
        if not (engine and volume_type and deployment) or price is None:
            continue
        key = rds_storage_key(
            engine,
            row.get("Database Edition") or "",
            row.get("License Model") or "",
            volume_type,
            deployment,
            row.get("Deployment Model") or "",
        )
        _put_rate(block, key, price, "RDS storage", region_key, row)
    return rates_by_region


#: API ``StorageType`` -> the feed's ``Volume Type`` labels for it. The feed labels
#: the same volume differently by engine (``General Purpose`` for MySQL and
#: PostgreSQL, ``General Purpose (SSD)`` for SQL Server and Oracle), so each type
#: lists every label observed against its own usage type (RDS:GP2-Storage,
#: RDS:PIOPS-Storage, ...). Verified against the 12.22.2026 AmazonRDS feed.
RDS_STORAGE_VOLUME_LABELS: dict[str, tuple[str, ...]] = {
    "standard": ("Magnetic",),
    "gp2": ("General Purpose", "General Purpose (SSD)"),
    "gp3": ("General Purpose-GP3",),
    "io1": ("Provisioned IOPS", "Provisioned IOPS (SSD)"),
    "io2": ("Provisioned IOPS-IO2",),
}


def rds_storage_rate(
    region_rates: dict[str, Any],
    feed_engine: str,
    edition: str,
    license_model: str,
    storage_type: str,
    deployment: str,
) -> tuple[float | None, str]:
    """
    Look up one RDS storage rate (USD per GB-month) in a Region's storage block.

    The rate is the ``Database Storage`` row for exactly this engine, edition,
    license, volume type and deployment option (Single-AZ and Multi-AZ are
    separate rows). It never reads EBS rates, never falls back to another
    engine's row, and never combines rows.

    ``region_rates`` is the raw Region block, so a key the feed publishes twice
    at different prices (stored as ``null``) is seen as ambiguous and returns
    no price rather than being skipped.

    Returns:
        ``(rate, reason)``; ``reason`` is empty when priced.
    """
    labels = RDS_STORAGE_VOLUME_LABELS.get(storage_type)
    if labels is None:
        return None, f"no RDS storage rate for storage type '{storage_type}'"

    if license_model == "Bring your own media":
        scopes = [(f"{edition}-BYOM", license_model), (f"{edition}-BYOM", "")]
    else:
        scopes = [(edition, license_model), (edition, "")]

    for scope_edition, scope_license in scopes:
        found = {
            label: region_rates[key]
            for label in labels
            for key in (rds_storage_key(
                feed_engine, scope_edition, scope_license, label, deployment, ""
            ),)
            if key in region_rates
        }
        if not found:
            continue
        values = set(found.values())
        if None in values or len(values) != 1:
            return None, (
                f"the feed publishes conflicting {storage_type} {deployment} storage "
                "rates for this engine"
            )
        return float(values.pop()), ""
    return None, f"no feed storage rate for {feed_engine} {storage_type} {deployment}"


# =============================================================================
# DATASET REGISTRY
# =============================================================================


@dataclass(frozen=True)
class Dataset:
    """
    One bundled ``reference/`` file and the extractor that generates it.

    Several datasets can share one offer (``AmazonEC2`` yields compute, EBS,
    NAT gateway and Dedicated Host files), so the feed is streamed once per
    Region and each row is offered to every dataset whose ``families`` match.

    Attributes:
        name: Stable identifier, used in provenance and ``--dataset``.
        offer_code: Price List offer the rows come from.
        filename: File under ``reference/``.
        extractor: ``extractor(rows, region_key, accumulator)``.
        layout: ``"records"`` (``records[name]['pricing'][region]``) or
            ``"flat"`` (``regions[region][key]``).
        families: Feed ``Product Family`` values this extractor reads; rows of
            other families are never offered to it.
        unit: Human-readable unit of a flat rate.
        sku_filters: The row selection, recorded in the snapshot.
    """

    name: str
    offer_code: str
    filename: str
    extractor: Callable[..., dict[str, Any]]
    layout: str
    families: frozenset
    unit: str = ""
    sku_filters: dict[str, Any] = field(default_factory=dict)
    finalize: Callable[[dict[str, Any]], None] | None = None


_ON_DEMAND = {"TermType": "OnDemand"}

DATASETS: dict[str, Dataset] = {
    d.name: d
    for d in (
        Dataset(
            "ec2", "AmazonEC2", "ec2-pricing.json", extract_ec2_records, "records",
            frozenset(EC2_PRODUCT_FAMILIES),
            sku_filters={
                "on_demand": dict(EC2_ONDEMAND_FILTERS),
                "reserved_1yr": dict(EC2_RESERVED_FILTERS),
                "operating_systems": list(_EC2_OPERATING_SYSTEMS),
            },
        ),
        Dataset(
            "ebs", "AmazonEC2", "ebs-pricing.json", extract_ebs_rates, "flat",
            frozenset({"Storage"}), "USD per GB per month",
            {**_ON_DEMAND, "Product Family": "Storage", "usageType": _EBS_USAGE_RE.pattern,
             "key": "Volume API Name"},
        ),
        Dataset(
            "natgw", "AmazonEC2", "natgw-pricing.json", extract_natgw_rates, "flat",
            frozenset({"NAT Gateway"}), "USD per NAT gateway hour; USD per GB processed",
            {**_ON_DEMAND, "Product Family": "NAT Gateway",
             "usageType": [_NATGW_HOURLY_RE.pattern, _NATGW_BYTES_RE.pattern]},
        ),
        Dataset(
            "dedicated_host", "AmazonEC2", "dedicated-host-pricing.json",
            extract_dedicated_host_rates, "flat", frozenset({"Dedicated Host"}),
            "USD per dedicated host per hour; monthly = hourly x 730",
            {**_ON_DEMAND, "Product Family": "Dedicated Host", "Unit": "Hrs",
             "usageType": _HOST_USAGE_RE.pattern},
        ),
        Dataset(
            "rds", "AmazonRDS", "rds-pricing.json", extract_rds_records, "records",
            frozenset({"Database Instance"}),
            sku_filters={
                "on_demand": dict(RDS_ONDEMAND_FILTERS),
                "excluded_usage_types": ["UnusedBox", "IOOptimized"],
                "rate_key": "Database Engine|Database Edition|License Model|Deployment Option",
            },
        ),
        Dataset(
            "rds_storage", "AmazonRDS", "rds-storage-pricing.json", extract_rds_storage_rates,
            "flat", frozenset({"Database Storage"}), "USD per GB per month",
            {**_ON_DEMAND, "Product Family": "Database Storage", "Unit": "GB-Mo",
             "rate_key": "Database Engine|Database Edition|License Model|Volume Type|"
                        "Deployment Option|Deployment Model"},
        ),
        Dataset(
            "s3", "AmazonS3", "s3-pricing.json", extract_s3_rates, "flat",
            frozenset({"Storage"}), "USD per GB per month (first pricing tier)",
            {**_ON_DEMAND, "Product Family": "Storage", "StartingRange": "0",
             "usageType": sorted(_S3_STORAGE_KEYS),
             "volume_type_pinned": True},
        ),
        Dataset(
            "efs", "AmazonEFS", "efs-pricing.json", extract_efs_rates, "flat",
            frozenset({"Storage", "Provisioned Throughput"}),
            "USD per GB per month; throughput USD per MiBps-month",
            {**_ON_DEMAND, "usageType": sorted(_EFS_STORAGE_KEYS) + [_EFS_THROUGHPUT_USAGE]},
        ),
        Dataset(
            "fsx", "AmazonFSx", "fsx-pricing.json", extract_fsx_rates, "flat",
            frozenset({"Storage"}), "USD per GB per month (storage and backup only)",
            {**_ON_DEMAND, "Product Family": "Storage",
             "rate_key": "File system type|Deployment option|Storage type|Storage tier|usageType"},
        ),
        Dataset(
            "elasticache", "AmazonElastiCache", "elasticache-pricing.json",
            extract_elasticache_records, "records", frozenset({"Cache Instance"}),
            sku_filters={**_ON_DEMAND, "Product Family": "Cache Instance", "Unit": "Hrs",
                         "usageType": _ELASTICACHE_USAGE_RE.pattern,
                         "engines": sorted(_ELASTICACHE_ENGINES)},
        ),
        Dataset(
            "opensearch", "AmazonES", "opensearch-pricing.json", extract_opensearch_records,
            "records", frozenset({"Amazon OpenSearch Service Instance"}),
            sku_filters={**_ON_DEMAND, "Unit": "Hrs", "usageType": _OPENSEARCH_USAGE_RE.pattern},
        ),
        Dataset(
            "redshift", "AmazonRedshift", "redshift-pricing.json", extract_redshift_records,
            "records", frozenset({"Compute Instance"}),
            sku_filters={**_ON_DEMAND, "Product Family": "Compute Instance", "Unit": "Hrs",
                         "usageType": _REDSHIFT_USAGE_RE.pattern},
        ),
        Dataset(
            "neptune", "AmazonNeptune", "neptune-pricing.json", extract_neptune_records,
            "records", frozenset({"Database Instance"}),
            sku_filters={**_ON_DEMAND, "Product Family": "Database Instance", "Unit": "Hrs",
                         "usageType": ["InstanceUsage:", "InstanceUsageIOOptimized:"]},
        ),
        Dataset(
            "documentdb", "AmazonDocDB", "documentdb-pricing.json", extract_documentdb_records,
            "records", frozenset({"Database Instance"}),
            sku_filters={**_ON_DEMAND, "Product Family": "Database Instance", "Unit": "Hrs",
                         "usageType": ["InstanceUsage:", "InstanceUsageIOOptimized:"]},
        ),
        Dataset(
            "sagemaker", "AmazonSageMaker", "sagemaker-pricing.json", extract_sagemaker_records,
            "records", frozenset({"ML Instance"}),
            sku_filters={**_ON_DEMAND, "Product Family": "ML Instance", "Unit": "Hrs",
                         "usageType": _SAGEMAKER_USAGE_RE.pattern},
            finalize=_sagemaker_single_rate,
        ),
    )
}

#: Offer code -> (reference filename, extractor) for the one dataset the RUNTIME
#: path (``get_pricing``) serves per offer. Unchanged contract; the other
#: datasets are generated by ``tools/refresh_pricing.py`` and read by exporters
#: straight from ``reference/``.
EXTRACTORS: dict[str, tuple[str, Callable[..., dict[str, Any]]]] = {
    "AmazonEC2": (DATASETS["ec2"].filename, DATASETS["ec2"].extractor),
    "AmazonRDS": (DATASETS["rds"].filename, DATASETS["rds"].extractor),
}

#: Region codes StratusScan prices: ordinary Regions only. Local Zone, Wavelength
#: and Outposts feed entries (``us-east-1-atl-1``, ``us-east-1-wl1-bos1``) do not
#: match, and StratusScan's own region validation uses the same shape.
FEED_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")

#: Regions every dataset must carry rows for. A snapshot where one of these has
#: no data is rejected, not written (X-M09: GovCloud returning zero records must
#: never be accepted as a complete pull).
REQUIRED_REGIONS = ("us-east-1", "us-gov-west-1", "us-gov-east-1")

#: Dataset -> {region: reason} for a Region the feed publishes but where the
#: dataset legitimately has no rows. Every entry is a claim about AWS's catalog
#: and needs a reason; an unexplained empty Region is a failed pull.
KNOWN_EMPTY_REGIONS: dict[str, dict[str, str]] = {
    "natgw": {
        "sa-west-1": (
            "AmazonEC2 feed 20261222214950 publishes no NAT Gateway rows for sa-west-1 "
            "(13 Storage and 209 Dedicated Host rows, none under Product Family 'NAT Gateway'); "
            "checked 12.22.2026. A NAT gateway there has no feed price and exports as N/A."
        ),
    },
}

#: Regions pulled at RUNTIME by ``get_pricing`` (see build_snapshot callers).
FEED_REGIONS = ("us-east-1", "us-gov-west-1")


def datasets_for_offer(offer_code: str) -> list[Dataset]:
    return [d for d in DATASETS.values() if d.offer_code == offer_code]


def list_feed_regions(offer_code: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> list[str]:
    """
    Regions an offer publishes a feed for, restricted to ordinary Regions.

    Read from ``<offer>/current/region_index.json``. The refresh tool pulls
    exactly this list, so a Region the feed adds is picked up automatically and
    one it drops is noticed rather than silently kept.

    Raises:
        FeedError: The index cannot be fetched or parsed.
    """
    url = f"{FEED_BASE}/{offer_code}/current/region_index.json"
    with _open(url, timeout) as response:
        try:
            index = json.loads(response.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise FeedError(f"Malformed region index for {offer_code}: {exc}") from exc
    return sorted(r for r in (index.get("regions") or {}) if FEED_REGION_RE.match(r))


def _region_has_data(dataset: Dataset, accumulator: dict[str, Any], region: str) -> bool:
    if dataset.layout == "flat":
        return bool(accumulator.get(region))
    return any(region in (record.get("pricing") or {}) for record in accumulator.values())


#: Dataset -> rate keys every pulled Region must carry. A Volume Type label
#: renamed by AWS would otherwise make a key vanish from every Region and still
#: leave each Region "non-empty".
REQUIRED_RATE_KEYS: dict[str, tuple[str, ...]] = {
    "ebs": ("gp3",),
    "natgw": ("hourly", "data_processing_per_gb"),
    "s3": ("STANDARD", "STANDARD_IA", "GLACIER"),
    "efs": ("regional_standard_per_gb_month",),
}


def check_completeness(
    dataset: Dataset, accumulator: dict[str, Any], regions: tuple[str, ...] | list[str]
) -> list[str]:
    """
    Describe every way a pull is incomplete for ``dataset``; empty list means complete.

    Two failures are reported: a pulled Region that produced no rows at all
    (unless it is listed in :data:`KNOWN_EMPTY_REGIONS` for the dataset, with a
    reason), and a pulled Region missing a key in :data:`REQUIRED_RATE_KEYS`.
    """
    excused = KNOWN_EMPTY_REGIONS.get(dataset.name, {})
    problems = [
        f"no rows for {region}"
        for region in regions
        if not _region_has_data(dataset, accumulator, region) and region not in excused
    ]
    if dataset.layout == "flat":
        for region in regions:
            block = accumulator.get(region) or {}
            if not block:
                continue
            for key in REQUIRED_RATE_KEYS.get(dataset.name, ()):
                if block.get(key) is None:
                    problems.append(f"{region} has no usable '{key}' rate")
    return problems


def _sku_filter_provenance(offer_code: str) -> dict[str, Any]:
    """The SKU filters an offer's primary extractor applies, recorded in the snapshot."""
    primary = "rds" if offer_code == "AmazonRDS" else "ec2"
    return dict(DATASETS[primary].sku_filters)


def build_snapshots(
    offer_code: str,
    regions: tuple[str, ...] | list[str] = FEED_REGIONS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_seconds: float | None = None,
    progress: Callable[[str], None] | None = None,
    datasets: list[str] | None = None,
    not_published: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """
    Build every requested dataset's snapshot from one streaming pass per Region.

    Args:
        offer_code: Offer to stream.
        regions: Region codes to pull, each from its own feed.
        timeout: Per-socket timeout in seconds.
        max_seconds: Optional wall-clock budget across all Regions.
        progress: Optional progress callback. The library never prints (#171).
        datasets: Dataset names to build; default is every dataset of the offer.
        not_published: Regions the caller expected but this offer does not
            publish, recorded in provenance so a missing Region is explained
            rather than silent.

    Returns:
        ``{dataset_name: snapshot}``.

    Raises:
        FeedError: A Region fails to resolve, fetch or parse, or a pulled Region
            produced no rows for a dataset (see :func:`check_completeness`). A
            partial snapshot is never returned.
    """
    wanted = [d for d in datasets_for_offer(offer_code) if datasets is None or d.name in datasets]
    if not wanted:
        raise FeedError(f"No dataset registered for offer {offer_code}")
    regions = tuple(regions)
    deadline = None if max_seconds is None else time.monotonic() + max_seconds

    by_family: dict[str, list[Dataset]] = {}
    for dataset in wanted:
        for family in dataset.families:
            by_family.setdefault(family, []).append(dataset)
    accumulators: dict[str, dict[str, Any]] = {d.name: {} for d in wanted}

    versions: dict[str, str] = {}
    publication_dates: dict[str, str] = {}
    sizes: dict[str, int] = {}

    for region in regions:
        version, publication_date = resolve_current_version(offer_code, region, timeout)
        versions[region] = version
        publication_dates[region] = publication_date
        sizes[region] = feed_content_length(offer_code, version, region, timeout)
        if progress:
            progress(
                f"{offer_code} {region}: feed version {version}, "
                f"{sizes[region]:,} bytes (uncompressed on the wire)"
            )
        for row in iter_feed_rows(offer_code, version, region, timeout, deadline):
            targets = by_family.get(row.get("Product Family") or "")
            if not targets:
                continue
            for dataset in targets:
                dataset.extractor(iter((row,)), region, accumulators[dataset.name])
        for dataset in wanted:
            # Make an empty Region visible as an empty block, not an absent one.
            if dataset.layout == "flat":
                accumulators[dataset.name].setdefault(region, {})

    problems = []
    for dataset in wanted:
        for issue in check_completeness(dataset, accumulators[dataset.name], regions):
            problems.append(f"{dataset.name}: {issue}")
    if problems:
        raise FeedError(
            "Incomplete pull -- "
            + "; ".join(problems)
            + ". Nothing was accepted."
        )

    for dataset in wanted:
        if dataset.finalize is not None:
            dataset.finalize(accumulators[dataset.name])

    distinct = set(versions.values())
    if len(distinct) != 1:
        _LOG.warning(
            "Offer %s published different feed versions per Region: %s", offer_code, versions
        )
    feed_version = sorted(distinct)[-1]
    retrieved_at = _utc_now_iso()
    primary_region = "us-east-1" if "us-east-1" in publication_dates else regions[0]

    snapshots: dict[str, dict[str, Any]] = {}
    for dataset in wanted:
        accumulator = accumulators[dataset.name]
        provenance: dict[str, Any] = {
            "method": "aws-price-list-bulk-api",
            "offer_code": offer_code,
            "dataset": dataset.name,
            "feed_version": feed_version,
            "feed_versions_by_region": versions,
            "feed_publication_date": publication_dates.get(primary_region, ""),
            "retrieved_at": retrieved_at,
            "regions": list(regions),
            "regions_not_published": sorted(not_published or []),
            "regions_without_rows": {
                r: reason
                for r, reason in KNOWN_EMPTY_REGIONS.get(dataset.name, {}).items()
                if r in regions and not _region_has_data(dataset, accumulator, r)
            },
            "feed_bytes_by_region": sizes,
            "sku_filters": dataset.sku_filters,
            "hours_per_month": HOURS_PER_MONTH,
            "generator": "tools/refresh_pricing.py",
            "derived_values": "none",
        }
        snapshot: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "source": f"AWS Price List Bulk API public feed, offer {offer_code}",
            "snapshot_date": retrieved_at[:10],
            "currency": "USD",
        }
        if dataset.layout == "records":
            snapshot["pricing_basis"] = "monthly"
            snapshot["record_count"] = len(accumulator)
            snapshot["provenance"] = provenance
            snapshot["records"] = accumulator
        else:
            snapshot["unit"] = dataset.unit
            snapshot["record_count"] = sum(len(block) for block in accumulator.values())
            snapshot["provenance"] = provenance
            snapshot["regions"] = {r: accumulator[r] for r in sorted(accumulator)}
        snapshots[dataset.name] = snapshot
    return snapshots


def build_snapshot(
    offer_code: str,
    regions: tuple[str, ...] = FEED_REGIONS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_seconds: float | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """
    Build the runtime snapshot (the offer's :data:`EXTRACTORS` dataset) from the feed.

    This is the code path behind the runtime cache fill; ``tools/refresh_pricing.py``
    uses :func:`build_snapshots` for every dataset.

    Raises:
        FeedError: Any Region fails to resolve, fetch, or parse, or comes back
            empty. A partial snapshot is never returned -- half a price table
            looks exactly like a whole one to an exporter.
    """
    if offer_code not in EXTRACTORS:
        raise FeedError(f"No extractor registered for offer {offer_code}")
    primary = "rds" if offer_code == "AmazonRDS" else "ec2"
    return build_snapshots(
        offer_code, regions, timeout, max_seconds, progress, datasets=[primary]
    )[primary]


# =============================================================================
# VERSION-KEYED CACHE
# =============================================================================


def cache_dir() -> Path:
    """
    Directory holding fetched pricing artifacts.

    Defaults to ``$HOME/.stratusscan/pricing-cache``; ``STRATUSSCAN_PRICING_CACHE_DIR``
    overrides it. ``$HOME`` persists between CloudShell sessions, and an EC2
    artifact is ~112 KB against the 1 GB quota.
    """
    override = os.environ.get("STRATUSSCAN_PRICING_CACHE_DIR")
    base = Path(override) if override else Path.home() / ".stratusscan" / "pricing-cache"
    return base


def _cache_file(offer_code: str, feed_version: str, regions: tuple[str, ...] = ()) -> Path:
    suffix = "".join(f"-{region}" for region in sorted(regions))
    return cache_dir() / f"{offer_code}-{feed_version}{suffix}.json"


def load_cached_snapshot(
    offer_code: str, feed_version: str, ttl_hours: float, regions: tuple[str, ...] = ()
) -> dict[str, Any] | None:
    """
    Return a cached snapshot for this exact feed version, or None.

    Keyed by feed version, so a newly published feed can never be served from a
    stale entry regardless of TTL. The TTL only bounds how long a still-current
    version is reused without re-checking.
    """
    path = _cache_file(offer_code, feed_version, regions)
    try:
        if not path.is_file():
            return None
        if ttl_hours > 0:
            age_hours = (time.time() - path.stat().st_mtime) / 3600.0
            if age_hours > ttl_hours:
                _LOG.info("Pricing cache for %s is %.1fh old (TTL %.1fh)", offer_code, age_hours, ttl_hours)
                return None
        with path.open(encoding="utf-8") as handle:
            snapshot = json.load(handle)
    except (OSError, ValueError) as exc:
        _LOG.warning("Unusable pricing cache %s: %s", path, exc)
        return None

    if snapshot.get("provenance", {}).get("feed_version") != feed_version:
        _LOG.warning("Pricing cache %s does not carry feed version %s", path, feed_version)
        return None
    if regions and sorted(snapshot.get("provenance", {}).get("regions") or []) != sorted(regions):
        _LOG.warning("Pricing cache %s does not carry Regions %s", path, list(regions))
        return None
    return snapshot


def store_cached_snapshot(offer_code: str, snapshot: dict[str, Any]) -> None:
    """Write a snapshot to the cache. A cache failure is never fatal."""
    feed_version = snapshot.get("provenance", {}).get("feed_version")
    if not feed_version:
        return
    regions = tuple(snapshot.get("provenance", {}).get("regions") or ())
    path = _cache_file(offer_code, feed_version, regions)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".json.tmp")
        with temp.open("w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, separators=(",", ":"))
        temp.replace(path)
    except OSError as exc:
        _LOG.warning("Could not cache pricing snapshot at %s: %s", path, exc)


# =============================================================================
# BUNDLED SNAPSHOT
# =============================================================================


def load_bundled_snapshot(offer_code: str) -> dict[str, Any] | None:
    """Read the committed ``reference/`` snapshot for one offer, or None."""
    entry = EXTRACTORS.get(offer_code)
    if not entry:
        return None
    path = _REFERENCE_DIR / entry[0]
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        _LOG.warning("Cannot read bundled pricing snapshot %s: %s", path, exc)
        return None


def _bundled_provenance(snapshot: dict[str, Any], reason: str) -> dict[str, Any]:
    """Normalise a bundled snapshot's provenance, old schema or new."""
    existing = dict(snapshot.get("provenance") or {})
    existing.setdefault("feed_version", None)
    existing.setdefault("feed_publication_date", snapshot.get("snapshot_date", ""))
    existing.setdefault("retrieved_at", snapshot.get("generated_at", ""))
    existing["source"] = SOURCE_BUNDLED
    existing["snapshot_date"] = snapshot.get("snapshot_date", "")
    existing["fallback_reason"] = reason
    return existing


_REFERENCE_CACHE: dict[str, dict[str, Any] | None] = {}
_REFERENCE_LOCK = threading.Lock()


def load_reference_snapshot(dataset_name: str) -> dict[str, Any] | None:
    """
    Read (once per process) the bundled ``reference/`` file for one dataset.

    Returns None when the dataset is unknown or the file is unreadable; the
    caller must then report "no pricing", never treat it as a zero price.
    """
    dataset = DATASETS.get(dataset_name)
    if dataset is None:
        return None
    with _REFERENCE_LOCK:
        if dataset_name in _REFERENCE_CACHE:
            return _REFERENCE_CACHE[dataset_name]
        path = _REFERENCE_DIR / dataset.filename
        try:
            with path.open(encoding="utf-8") as handle:
                loaded: dict[str, Any] | None = json.load(handle)
        except (OSError, ValueError) as exc:
            _LOG.warning("Cannot read bundled pricing snapshot %s: %s", path, exc)
            loaded = None
        _REFERENCE_CACHE[dataset_name] = loaded
        return loaded


def _reference_provenance(
    dataset_name: str, snapshot: dict[str, Any] | None, region: str, rows: int
) -> dict[str, Any]:
    """Provenance for a read of one Region of a bundled file."""
    if snapshot is None:
        return {
            "source": SOURCE_UNAVAILABLE,
            "dataset": dataset_name,
            "region": region,
            "region_rows": 0,
            "fallback_reason": f"bundled snapshot for {dataset_name} unreadable",
        }
    provenance = dict(snapshot.get("provenance") or {})
    provenance["source"] = SOURCE_BUNDLED
    provenance["snapshot_date"] = snapshot.get("snapshot_date", "")
    provenance.setdefault("dataset", dataset_name)
    provenance["region"] = region
    provenance["region_rows"] = rows
    provenance.pop("fallback_reason", None)
    return provenance


def flat_region_rates(dataset_name: str, region: str) -> tuple[dict[str, float], dict[str, Any]]:
    """
    Rates of one Region from a flat bundled file (EBS, NAT gateway, S3, ...).

    Only that Region's own rows are returned. A Region with no row yields ``{}``
    -- never another Region's or partition's rate -- and a withheld (``null``)
    key is dropped, so a caller's ``.get(key)`` is None exactly when the feed
    has no single unambiguous price.

    Returns:
        ``(rates, provenance)``; ``provenance['region_rows']`` is the number of
        rates found, 0 meaning the cost note must say there is no price.
    """
    snapshot = load_reference_snapshot(dataset_name)
    block = ((snapshot or {}).get("regions") or {}).get(region) or {}
    rates = {key: value for key, value in block.items() if value is not None}
    return rates, _reference_provenance(dataset_name, snapshot, region, len(rates))


def record_region_pricing(
    dataset_name: str, region: str
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """
    One Region's price block per instance type from a records bundled file.

    Returns ``({type: region_block}, provenance)`` with only the types the feed
    prices in that Region. Types or Regions with no row are simply absent.
    """
    snapshot = load_reference_snapshot(dataset_name)
    out: dict[str, dict[str, Any]] = {}
    for name, info in ((snapshot or {}).get("records") or {}).items():
        block = (info.get("pricing") or {}).get(region)
        if block:
            out[name] = block
    return out, _reference_provenance(dataset_name, snapshot, region, len(out))


def region_cost_note(provenance: dict[str, Any], today: datetime.date | None = None) -> str:
    """
    The ``Cost Note`` for an estimate priced from one Region's rows.

    Names the Region, the source and the snapshot date, carries the stale
    warning, and says outright when the Region has no rows so no price was
    produced (rather than silently showing another Region's).
    """
    region = provenance.get("region") or "this Region"
    source_note = provenance_note(provenance, today)
    if provenance.get("source") == SOURCE_UNAVAILABLE:
        return f"Not estimated: no price data available ({source_note})"
    if not provenance.get("region_rows"):
        return (
            f"Not estimated: the AWS price feed snapshot has no rows for {region} "
            f"({source_note})"
        )
    return f"Estimate ({region} pricing; {source_note})"


# =============================================================================
# SINGLE ENTRY POINT
# =============================================================================

_PRICING_LOCK = threading.Lock()
_PRICING_CACHE: dict[tuple[str, tuple[str, ...]], tuple[dict[str, Any], dict[str, Any]]] = {}


def get_pricing(
    offer_code: str,
    live_feed_enabled: bool = DEFAULT_LIVE_FEED_ENABLED,
    cache_ttl_hours: float = DEFAULT_CACHE_TTL_HOURS,
    max_feed_bytes: int = DEFAULT_MAX_FEED_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    regions: tuple[str, ...] | list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Return ``(records, provenance)`` for one offer -- the only pricing entry point.

    Resolution order, all in one code path so live and bundled data are served
    identically and differ only in what provenance says:

    1. Process cache, if this offer was already resolved this run.
    2. Bundled ``reference/`` snapshot, loaded first so a fallback is always in
       hand before any network call is attempted.
    3. Live feed, when enabled: resolve the current version, serve a cached
       artifact for that exact version if one is fresh, otherwise check the
       feed's byte size against ``max_feed_bytes`` and stream it.

    Any failure at step 3 -- no egress, DNS blocked, proxy denial, timeout,
    budget exhausted, oversized feed -- falls back to the bundled snapshot with
    the reason recorded in provenance. An export is never blocked or delayed
    past ``max_seconds`` by pricing.

    Args:
        offer_code: An offer code present in :data:`EXTRACTORS`.
        live_feed_enabled: Attempt the network at all.
        cache_ttl_hours: How long a cached artifact for a still-current version
            is reused. 0 means no expiry.
        max_feed_bytes: Refuse to stream a feed larger than this. The host
            serves no compression, so this is literal wire bytes.
        timeout_seconds: Per-socket connect/read timeout.
        max_seconds: Wall-clock budget for the whole fetch.
        regions: Region(s) to fetch live -- the Region(s) being scanned. Each
            Region has its own feed file (EC2 is ~200-300 MB per Region), so
            only these are streamed. Default :data:`FEED_REGIONS`. The bundled
            fallback always carries every Region, so a failed live fetch never
            leaves the scanned Region unpriced. A live snapshot carries rows
            for the requested Regions only.

    Returns:
        ``(records, provenance)``. ``records`` is ``{}`` only when the bundled
        snapshot is also unreadable, in which case provenance says so -- callers
        must treat an empty map as "no pricing", never as "nothing costs
        anything".
    """
    wanted = tuple(sorted(set(regions))) if regions else FEED_REGIONS
    key = (offer_code, wanted)
    with _PRICING_LOCK:
        if key in _PRICING_CACHE:
            return _PRICING_CACHE[key]

        result = _resolve_pricing(
            offer_code,
            live_feed_enabled,
            cache_ttl_hours,
            max_feed_bytes,
            timeout_seconds,
            max_seconds,
            wanted,
        )
        _PRICING_CACHE[key] = result
        return result


def _resolve_pricing(
    offer_code: str,
    live_feed_enabled: bool,
    cache_ttl_hours: float,
    max_feed_bytes: int,
    timeout_seconds: float,
    max_seconds: float,
    regions: tuple[str, ...] = FEED_REGIONS,
) -> tuple[dict[str, Any], dict[str, Any]]:
    bundled = load_bundled_snapshot(offer_code)

    if not live_feed_enabled:
        return _bundled_result(bundled, "live feed disabled in advanced settings")

    deadline = time.monotonic() + max_seconds
    try:
        version, publication_date = resolve_current_version(
            offer_code, regions[0], timeout_seconds
        )
    except FeedError as exc:
        _LOG.info("Price feed unreachable for %s (%s) -- using bundled snapshot", offer_code, exc)
        return _bundled_result(bundled, "price feed unreachable")

    cached = load_cached_snapshot(offer_code, version, cache_ttl_hours, regions)
    if cached is not None:
        provenance = dict(cached.get("provenance") or {})
        provenance["source"] = SOURCE_CACHED_FEED
        return cached.get("records", {}), provenance

    try:
        total_bytes = sum(
            feed_content_length(offer_code, version, region, timeout_seconds)
            for region in regions
        )
    except FeedError as exc:
        _LOG.info("Cannot size price feed for %s (%s) -- using bundled snapshot", offer_code, exc)
        return _bundled_result(bundled, "price feed unreachable")

    if total_bytes > max_feed_bytes:
        _LOG.info(
            "Price feed for %s is %d bytes, over the %d byte ceiling -- using bundled snapshot",
            offer_code,
            total_bytes,
            max_feed_bytes,
        )
        return _bundled_result(bundled, "feed exceeds configured size ceiling")

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return _bundled_result(bundled, "pricing time budget exhausted")

    try:
        snapshot = build_snapshot(
            offer_code, regions, timeout_seconds, max_seconds=remaining
        )
    except FeedError as exc:
        _LOG.info("Price feed fetch failed for %s (%s) -- using bundled snapshot", offer_code, exc)
        return _bundled_result(bundled, "price feed fetch failed")

    if not snapshot.get("records"):
        # An empty feed parse is a defect, not an account with no instances.
        _LOG.warning("Price feed for %s parsed to zero records -- using bundled snapshot", offer_code)
        return _bundled_result(bundled, "price feed returned no records")

    store_cached_snapshot(offer_code, snapshot)
    provenance = dict(snapshot["provenance"])
    provenance["source"] = SOURCE_LIVE_FEED
    provenance.setdefault("feed_publication_date", publication_date)
    return snapshot["records"], provenance


def _bundled_result(
    bundled: dict[str, Any] | None, reason: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not bundled:
        return {}, {"source": SOURCE_UNAVAILABLE, "fallback_reason": reason}
    return bundled.get("records", {}), _bundled_provenance(bundled, reason)


def reset_pricing_cache() -> None:
    """Clear the in-process cache. For tests; not part of the export path."""
    with _PRICING_LOCK:
        _PRICING_CACHE.clear()
