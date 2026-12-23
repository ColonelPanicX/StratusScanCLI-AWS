#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: StratusScan Utilities Module
Version: v0.1.0
Date: NOV-15-2025

Description:
Shared utility functions for StratusScan scripts with multi-partition support.
Works seamlessly in both AWS Commercial and AWS GovCloud environments with
automatic partition detection. This module provides common functionality such as
path handling, file operations, standardized output formatting, account mapping,
region and partition handling, and cross-partition resource management.

Features:
- Multi-partition support (AWS Commercial & GovCloud)
- Automatic partition detection from credentials
- Partition-aware region selection and ARN building
- Service availability validation by partition
- Full service availability including Trusted Advisor (Commercial)
- Zero-configuration cross-environment compatibility
- Phase 4B Performance Optimization (concurrent region scanning, session-level caching)
"""

import contextlib
import datetime
import functools
import glob
import importlib
import json
import logging
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass
from functools import wraps
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional, TypeVar, Union

import boto3
import botocore
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError

# openpyxl is imported lazily inside _adjust_column_widths to avoid a hard
# import failure when the package is not installed (e.g. fresh clone before
# running pip install).  stratusscan.py only needs utils for the menu; Excel
# output is only needed when exporters actually write files.

# ---------------------------------------------------------------------------
# IAM actions utils.py itself calls (Issue #318). tests/test_iam_actions_318.py
# keeps these in step with the code; tools/build_policies.py builds policies/
# from them. sts:GetCallerIdentity needs no permission and is not listed.
# ---------------------------------------------------------------------------

#: Needed on every run (region discovery).
REQUIRED_ACTIONS = [
    "ec2:DescribeRegions",
]
#: Only for org-scan (--org): list the member accounts.
ORG_SCAN_ACTIONS = [
    "organizations:ListAccounts",
]
#: Only for org-scan: assume the scan role in each member account. Not in the
#: generated policies, because it must be scoped to the target role ARNs, which
#: only the operator knows (see policies/README.md).
ORG_ASSUME_ACTIONS = [
    "sts:AssumeRole",
]
#: Only for S3 delivery (output_settings.s3). Write access: separate policy,
#: policies/s3-upload-permissions.json, scoped to one bucket and prefix.
S3_DELIVERY_ACTIONS = [
    "s3:DeleteObject",
    "s3:GetBucketLocation",
    "s3:ListBucket",
    "s3:PutObject",
]

# Global logger instance
logger = None
# Tracks whether setup_logging() has been explicitly called
_logging_configured = False

# ---------------------------------------------------------------------------
# Script args store — populated by parse_script_args() at script start
# ---------------------------------------------------------------------------

_SCRIPT_ARGS: Optional["argparse.Namespace"] = None


def get_script_args() -> Optional["argparse.Namespace"]:
    """Return the parsed script args namespace, or None if not yet parsed."""
    return _SCRIPT_ARGS


# ---------------------------------------------------------------------------
# Navigation signals — raised by prompt_menu() for b / x input
# ---------------------------------------------------------------------------

class BackSignal(Exception):
    """Raised when the user enters 'b' to return to the parent menu."""


class ExitToMainSignal(Exception):
    """Raised when the user enters 'x' to exit directly to the main menu."""


class QuitSignal(Exception):
    """Raised when the user enters 'q' to quit."""


# ---------------------------------------------------------------------------
# Interaction constants — the single-voice standard for every interactive prompt
# ---------------------------------------------------------------------------

#: Status glyphs. Green check / red x is the tool-wide standard — use these
#: instead of ✓/✗/ERROR: so status output reads the same everywhere.
GLYPH_OK = "✅"
GLYPH_FAIL = "❌"

#: The single invalid-input message for every menu / selection prompt.
MSG_INVALID_SELECTION = "Invalid selection. Please try again."


def _nav_footer(
    allow_back: bool = True,
    allow_exit: bool = True,
    allow_quit: bool = True,
) -> str:
    """
    Build the canonical navigation footer shown beneath interactive menus.

    Returns a single line like ``  b = back  |  x = main menu  |  q = quit``,
    including only the keys that are enabled. The wording and punctuation here
    are the single-voice standard — every menu footer routes through this.
    """
    parts = []
    if allow_back:
        parts.append("b = back")
    if allow_exit:
        parts.append("x = main menu")
    if allow_quit:
        parts.append("q = quit")
    return "  " + "  |  ".join(parts)


def get_version() -> str:
    """Return the installed package version, or 'dev' if not installed."""
    try:
        return _pkg_version("stratusscancli-aws")
    except PackageNotFoundError:
        return "dev"


def _cleanup_old_logs(logs_dir: Path, log_retention_days: int = 14) -> None:
    """
    Remove log files older than log_retention_days from the logs directory.

    Args:
        logs_dir: Path to the logs directory
        log_retention_days: Number of days to retain log files (default: 14)
    """
    try:
        cutoff = datetime.datetime.now() - datetime.timedelta(days=log_retention_days)
        cutoff_timestamp = cutoff.timestamp()
        removed = 0
        for log_file in logs_dir.glob("*.log"):
            try:
                if log_file.stat().st_mtime < cutoff_timestamp:
                    log_file.unlink()
                    removed += 1
            except Exception:
                pass  # Skip files we cannot stat or remove
        if removed:
            logging.getLogger('stratusscan').debug(
                f"Cleaned up {removed} log file(s) older than {log_retention_days} days"
            )
    except Exception:
        pass  # Log cleanup is best-effort; never raise


def setup_logging(script_name: str = "stratusscan", log_to_file: bool = True) -> logging.Logger:
    """
    Setup comprehensive logging for StratusScan with both console and file output.

    Args:
        script_name (str): Name of the script for log file naming
        log_to_file (bool): Whether to log to file in addition to console

    Returns:
        logging.Logger: Configured logger instance
    """
    global logger, _logging_configured

    # Owner-only permissions for everything this process writes from here on:
    # logs, exports, markers, run reports (#320). Every exporter calls this first.
    restrict_new_file_permissions()

    # An exporter process exits non-zero, with a FAILED marker, if any AWS call,
    # save or upload failed during the run (#324).
    if _is_exporter_process():
        enable_failure_ledger_enforcement()

    # Create logger
    logger = logging.getLogger('stratusscan')
    logger.setLevel(logging.DEBUG)

    # Clear any existing handlers
    logger.handlers = []

    # Create formatters
    console_formatter = logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    file_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    # Console handler — WARNING+ only; INFO goes to the log file exclusively
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.WARNING)
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    # File handler (if enabled)
    if log_to_file:
        try:
            # Create logs directory if it doesn't exist
            logs_dir = Path(__file__).parent / "logs"
            logs_dir.mkdir(exist_ok=True)
            secure_output_dir(logs_dir)

            # Remove stale log files before creating the new one
            _cleanup_old_logs(logs_dir)

            # Generate timestamp for log filename: MM.DD.YYYY-HHMM
            timestamp = datetime.datetime.now().strftime("%m.%d.%Y-%H%M")
            log_filename = f"logs-{script_name}-{timestamp}.log"
            # Two runs of one exporter in the same minute keep both logs (-v2),
            # and append mode never truncates a file another process holds (#328).
            log_filepath = unique_output_path(logs_dir, log_filename)

            # File handler
            file_handler = logging.FileHandler(log_filepath, mode='a', encoding='utf-8')
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(file_formatter)
            logger.addHandler(file_handler)

            # Log the initialization
            logger.info(_scrub_log(f"StratusScan logging initialized - Log file: {log_filepath}"))
            logger.info(_scrub_log(f"Script: {script_name}"))
            logger.info(f"Timestamp: {timestamp}")
            logger.info("=" * 80)

        except Exception as e:
            # If file logging fails, continue with console only
            logger.error(f"Failed to setup file logging: {e}")
            logger.warning("Continuing with console logging only")

    _logging_configured = True
    return logger

def get_logger() -> logging.Logger:
    """
    Get the current logger instance, creating one if it doesn't exist.
    If setup_logging() has not yet been called, returns a logger with a
    NullHandler so that library usage does not emit spurious output.

    Returns:
        logging.Logger: Logger instance
    """
    global logger, _logging_configured
    if logger is None:
        if _logging_configured:
            # setup_logging() was called but logger was somehow cleared — reinitialise
            logger = setup_logging()
        else:
            # setup_logging() has not been called yet; return a silent logger
            # so importing utils as a library doesn't emit unexpected output
            _null_logger = logging.getLogger('stratusscan')
            if not _null_logger.handlers:
                _null_logger.addHandler(logging.NullHandler())
            return _null_logger
    return logger

# Do NOT call setup_logging() or get_logger() at module import time.
# Scripts must call utils.setup_logging() explicitly to activate logging.
# This prevents side effects (file creation, console output) on import.

# AWS Commercial constants
DEFAULT_REGIONS = ['us-east-1', 'us-west-2', 'us-west-1', 'eu-west-1']
AWS_PARTITION = 'aws'

def prompt_menu(
    title: str,
    options: list[str],
    allow_back: bool = True,
    allow_exit: bool = True,
    allow_quit: bool = True,
) -> int:
    """
    Display a bordered numbered menu and return the user's choice.

    Navigation follows the single-voice standard: ``b`` = back, ``x`` = main
    menu, ``q`` = quit — surfaced as BackSignal / ExitToMainSignal / QuitSignal.

    Args:
        title: Menu title displayed above the border
        options: List of option strings (displayed as 1..N)
        allow_back: If True, show and accept 'b' to go back (default: True)
        allow_exit: If True, show and accept 'x' for the main menu (default: True)
        allow_quit: If True, show and accept 'q' to quit (default: True)

    Returns:
        int 1..N if the user picks a numbered option.

    Raises:
        BackSignal: if the user enters 'b' (and allow_back is True).
        ExitToMainSignal: if the user enters 'x' (and allow_exit is True).
        QuitSignal: if the user enters 'q' (and allow_quit is True) or
            presses Ctrl-C.
    """
    if is_auto_run():
        return 1

    print(f"\n{title}")
    print("=" * 64)
    for i, opt in enumerate(options, 1):
        print(f"  {i}. {opt}")
    print("-" * 64)
    if allow_back or allow_exit or allow_quit:
        print(_nav_footer(allow_back, allow_exit, allow_quit))
    print("=" * 64)

    valid = {str(i) for i in range(1, len(options) + 1)}
    if allow_back:
        valid.add("b")
    if allow_exit:
        valid.add("x")
    if allow_quit:
        valid.add("q")

    while True:
        try:
            choice = input("Enter your choice: ").strip().lower()
        except KeyboardInterrupt:
            print()
            if allow_quit:
                raise QuitSignal from None
            continue

        if choice in valid:
            if choice == 'b':
                raise BackSignal
            if choice == 'x':
                raise ExitToMainSignal
            if choice == 'q':
                raise QuitSignal
            return int(choice)
        print(MSG_INVALID_SELECTION)


def prompt_multiselect(
    title: str,
    options: list[str],
    all_label: Optional[str] = None,
    allow_back: bool = True,
    allow_exit: bool = True,
    allow_quit: bool = True,
) -> list[int]:
    """
    Present a numbered multi-select menu and return the chosen option indices.

    Numbers are entered space-separated (e.g. ``1 3 5``). When *all_label* is
    provided it is shown as the first numbered row; selecting it returns every
    option — this replaces the old magic ``0 = All`` convention so every row is
    a real, consistently-numbered choice. Navigation follows the single-voice
    standard: ``b``/``x``/``q`` surface as BackSignal / ExitToMainSignal /
    QuitSignal.

    Args:
        title: Menu title displayed above the border.
        options: Selectable option labels (shown after the optional All row).
        all_label: If given, adds a leading "select all" row with this label.
        allow_back / allow_exit / allow_quit: Which navigation keys to offer.

    Returns:
        list[int]: 1-based indices into *options* (never empty).

    Raises:
        BackSignal / ExitToMainSignal / QuitSignal per the standard.
    """
    if is_auto_run():
        return list(range(1, len(options) + 1))

    has_all = all_label is not None
    while True:
        print(f"\n{title}")
        print("=" * 64)
        rows = ([all_label] if has_all else []) + list(options)
        for i, row in enumerate(rows, 1):
            print(f"  {i:2d}. {row}")
        print("-" * 64)
        if allow_back or allow_exit or allow_quit:
            print(_nav_footer(allow_back, allow_exit, allow_quit))
        print("=" * 64)

        try:
            raw = input(
                "Enter number(s) separated by spaces (e.g. 1  or  1 3 5): "
            ).strip().lower()
        except KeyboardInterrupt:
            print()
            if allow_quit:
                raise QuitSignal from None
            continue

        if allow_back and raw == 'b':
            raise BackSignal
        if allow_exit and raw == 'x':
            raise ExitToMainSignal
        if allow_quit and raw == 'q':
            raise QuitSignal

        tokens = raw.split()
        if not tokens or not all(t.isdigit() for t in tokens):
            print(MSG_INVALID_SELECTION)
            continue

        picks = [int(t) for t in tokens]
        if any(p < 1 or p > len(rows) for p in picks):
            print(MSG_INVALID_SELECTION)
            continue

        # The "All" row (row 1, when present) short-circuits to every option.
        if has_all and 1 in picks:
            return list(range(1, len(options) + 1))

        # De-dupe, preserve order, and offset past the All row.
        offset = 1 if has_all else 0
        seen: set = set()
        result: list[int] = []
        for p in picks:
            option_index = p - offset
            if option_index >= 1 and option_index not in seen:
                seen.add(option_index)
                result.append(option_index)
        if result:
            return result
        print(MSG_INVALID_SELECTION)


def _menu_all_regions(partition: str) -> list[str]:
    """
    All regions of ``partition`` for an interactive menu. The operator sees the
    error and can pick another option, so the failed lookup is not a gap in an
    export and stays out of the ledger.
    """
    with suppress_failure_ledger():
        return get_partition_regions(partition, all_regions=True)


def prompt_region_selection(
    service_name: Optional[str] = None,
) -> Union[list[str], str]:
    """
    Prompt user for AWS region selection with a standardized 3-option menu.

    Args:
        service_name: Optional name of the AWS service (e.g. "EC2", "Lambda").
                      Displayed as context before the menu.

    Returns:
        List[str] of selected region names, 'back', or 'exit'.
        Never calls sys.exit() directly.
    """
    # STRATUSSCAN_REGIONS is a request for these regions, with or without
    # AUTO_RUN: the regions requested are the regions scanned (#326).
    auto_regions = get_auto_regions()
    if auto_regions:
        return auto_regions

    # Automation mode: bypass interactive prompts when STRATUSSCAN_AUTO_RUN is set
    if is_auto_run():
        _partition = detect_partition()
        return get_partition_regions(_partition, all_regions=True)

    # CLI flag override — takes precedence over interactive prompts
    if _SCRIPT_ARGS is not None:
        if _SCRIPT_ARGS.region:
            return [_SCRIPT_ARGS.region]
        if _SCRIPT_ARGS.regions:
            return [r.strip() for r in _SCRIPT_ARGS.regions.split(",") if r.strip()]
        if _SCRIPT_ARGS.all_regions:
            _partition = detect_partition()
            return get_partition_regions(_partition, all_regions=True)

    partition = detect_partition()
    default_regions = get_default_regions()
    default_str = ", ".join(default_regions[:4])
    if len(default_regions) > 4:
        default_str += ", ..."

    if service_name:
        print(f"\n{service_name} region selection")

    options = [
        f"Default Regions    ({default_str})",
        "All Regions        (scan every region in the partition)",
        "Select Regions     (choose one or more from a list)",
    ]

    while True:
        try:
            choice = prompt_menu("REGION SELECTION", options)
        except BackSignal:
            return 'back'
        except (ExitToMainSignal, QuitSignal):
            return 'exit'

        if choice == 1:
            return default_regions

        if choice == 2:
            try:
                all_regions = _menu_all_regions(partition)
            except RegionEnumerationError as e:
                print(f"\n{e}")
                continue
            print(f"\nScanning all {len(all_regions)} available regions.")
            return all_regions

        if choice == 3:
            # Sub-list: let user pick one or more regions by number
            try:
                available = _menu_all_regions(partition)
            except RegionEnumerationError as e:
                print(f"\n{e}")
                continue
            while True:
                print("\nAVAILABLE REGIONS")
                print("=" * 64)
                # 2-column layout when > 8 regions
                if len(available) > 8:
                    half = (len(available) + 1) // 2
                    for i in range(half):
                        left = f"  {i + 1:2d}. {available[i]}"
                        if i + half < len(available):
                            right = f"  {i + half + 1:2d}. {available[i + half]}"
                            print(f"{left:<34}{right}")
                        else:
                            print(left)
                else:
                    for i, r in enumerate(available, 1):
                        print(f"  {i:2d}. {r}")
                print("=" * 64)
                print(_nav_footer())
                print("=" * 64)

                try:
                    raw = input(
                        "Enter region number(s) separated by spaces (e.g. 1  or  1 4 7): "
                    ).strip().lower()
                except KeyboardInterrupt:
                    print()
                    return 'exit'

                if raw == 'b':
                    break  # back to main region menu
                if raw in ('x', 'q'):
                    return 'exit'

                tokens = raw.split()
                valid = True
                selected = []
                for tok in tokens:
                    try:
                        idx = int(tok)
                        if 1 <= idx <= len(available):
                            selected.append(available[idx - 1])
                        else:
                            print(
                                f"Invalid number {tok}. "
                                f"Please enter values between 1 and {len(available)}."
                            )
                            valid = False
                            break
                    except ValueError:
                        print(f"Invalid input '{tok}'. Please enter numbers only.")
                        valid = False
                        break

                if valid and selected:
                    return selected
                if valid and not selected:
                    print("No regions selected. Please enter at least one number.")

def get_organization_name() -> str:
    """
    Get the organization name from configuration.

    Returns:
        str: Organization name or default
    """
    _, cfg = get_config()
    return cfg.get('organization_name', 'YOUR-ORGANIZATION')

def get_aws_environment() -> str:
    """
    Get the AWS environment type from configuration.

    Returns:
        str: Environment type (e.g., 'production', 'staging') or default
    """
    _, cfg = get_config()
    return cfg.get('aws_environment', 'production')

def _scrub_log(value: object) -> str:
    """
    Sanitize a value for safe logging (CWE-117 / log-forging prevention).

    Collapses carriage returns and line feeds to spaces so untrusted data
    (e.g. an invalid account ID or ARN) cannot inject forged log lines.
    Messages without CR/LF are returned unchanged.
    """
    return str(value).replace("\r", " ").replace("\n", " ")

def log_error(error_message: str, error_obj: Optional[Exception] = None) -> None:
    """
    Log an error message to both console and file.

    Args:
        error_message: The error message to display
        error_obj: Optional exception object
    """
    current_logger = get_logger()
    if error_obj:
        current_logger.error(_scrub_log(f"{error_message}: {str(error_obj)}"))
        # Log stack trace for debugging
        current_logger.debug(_scrub_log(f"Exception details: {error_obj}"), exc_info=True)
    else:
        current_logger.error(_scrub_log(error_message))

def log_warning(warning_message: str) -> None:
    """
    Log a warning message to both console and file.

    Args:
        warning_message: The warning message to display
    """
    current_logger = get_logger()
    current_logger.warning(_scrub_log(warning_message))

def log_info(info_message: str) -> None:
    """
    Log an informational message to both console and file.

    Args:
        info_message: The information message to display
    """
    current_logger = get_logger()
    current_logger.info(_scrub_log(info_message))

def log_debug(debug_message: str) -> None:
    """
    Log a debug message (file only, not console).

    Args:
        debug_message: The debug message to log
    """
    current_logger = get_logger()
    current_logger.debug(_scrub_log(debug_message))

def log_success(success_message: str) -> None:
    """
    Log a success message to both console and file.

    Args:
        success_message: The success message to display
    """
    current_logger = get_logger()
    current_logger.info(_scrub_log(f"SUCCESS: {success_message}"))
    print(f"[✓] {success_message}", flush=True)

def log_aws_info(message: str) -> None:
    """
    Log AWS-specific informational message to both console and file.

    Args:
        message: The AWS-specific message to display
    """
    current_logger = get_logger()
    current_logger.info(f"AWS: {message}")

def log_partition_info(partition: str, regions: list[str]) -> None:
    """
    Log AWS partition information for user awareness.

    Args:
        partition: AWS partition ('aws' or 'aws-us-gov')
        regions: List of regions being used
    """
    current_logger = get_logger()
    partition_name = "AWS GovCloud" if partition == 'aws-us-gov' else "AWS Commercial"
    current_logger.info(_scrub_log(f"AWS PARTITION: {partition_name} ({partition})"))
    current_logger.info(f"REGIONS: {', '.join(regions)}")

    if partition == 'aws-us-gov':
        current_logger.info("NOTE: GovCloud has different service availability - some features may not be available")

def log_script_start(script_name: str, description: str = "") -> None:
    """
    Log the start of a script execution with standardized format.

    Args:
        script_name: Name of the script being executed
        description: Optional description of the script's purpose
    """
    current_logger = get_logger()
    current_logger.info("=" * 80)
    current_logger.info(_scrub_log(f"SCRIPT START: {script_name}"))
    if description:
        current_logger.info(f"DESCRIPTION: {description}")
    current_logger.info(f"START TIME: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    current_logger.info("=" * 80)

def log_script_end(script_name: str, start_time: Optional[datetime.datetime] = None) -> None:
    """
    Log the end of a script execution with standardized format.

    Args:
        script_name: Name of the script that was executed
        start_time: Optional start time to calculate duration
    """
    current_logger = get_logger()
    end_time = datetime.datetime.now()

    current_logger.info("=" * 80)
    current_logger.info(_scrub_log(f"SCRIPT END: {script_name}"))
    current_logger.info(f"END TIME: {end_time.strftime('%Y-%m-%d %H:%M:%S')}")

    if start_time:
        duration = end_time - start_time
        current_logger.info(f"DURATION: {duration}")

    current_logger.info("=" * 80)

def log_section(section_name: str) -> None:
    """
    Log a section header for better log organization.

    Args:
        section_name: Name of the section
    """
    current_logger = get_logger()
    current_logger.info("-" * 50)
    current_logger.info(_scrub_log(f"SECTION: {section_name}"))
    current_logger.info("-" * 50)

def log_aws_operation(operation_name: str, service: str, region: Optional[str] = None, details: str = "") -> None:
    """
    Log AWS API operations for audit trail.

    Args:
        operation_name: Name of the AWS operation (e.g., describe_instances)
        service: AWS service name (e.g., EC2)
        region: AWS region (optional)
        details: Additional details about the operation
    """
    current_logger = get_logger()
    region_info = f" in {region}" if region else ""
    details_info = f" - {details}" if details else ""
    current_logger.info(f"AWS API: {service}.{operation_name}{region_info}{details_info}")

def log_export_summary(resource_type: str, count: int, output_file: str) -> None:
    """
    Log export operation summary.

    Args:
        resource_type: Type of resource exported
        count: Number of resources exported
        output_file: Path to output file
    """
    current_logger = get_logger()
    current_logger.info(f"EXPORT SUMMARY: {resource_type}")
    current_logger.info(f"  Resources exported: {count}")
    current_logger.info(f"  Output file: {output_file}")

def log_system_info() -> None:
    """
    Log system information for debugging purposes.
    """
    current_logger = get_logger()
    current_logger.info("SYSTEM INFORMATION:")
    current_logger.info(f"  Platform: {platform.system()} {platform.release()}")
    current_logger.info(f"  Python version: {sys.version}")
    current_logger.info(f"  Working directory: {os.getcwd()}")
    current_logger.info(f"  Script location: {Path(__file__).parent}")

def log_menu_selection(menu_path: str, selection_name: str) -> None:
    """
    Log menu selections for user activity tracking.

    Args:
        menu_path: Path through menu (e.g., "4.2.1")
        selection_name: Name of the selected option
    """
    current_logger = get_logger()
    current_logger.info(_scrub_log(f"MENU SELECTION: {menu_path} - {selection_name}"))

def get_current_log_file() -> Optional[str]:
    """
    Get the path to the current log file if file logging is enabled.

    Returns:
        str: Path to current log file or None if not file logging
    """
    current_logger = get_logger()
    for handler in current_logger.handlers:
        if isinstance(handler, logging.FileHandler):
            return handler.baseFilename
    return None

def prompt_confirmation(message: str) -> str:
    """
    Display a confirmation prompt and return the user's navigation choice.

    Args:
        message: Confirmation message to display before the prompt.

    Returns:
        'confirm' if the user presses Enter,
        'back' if the user enters 'b',
        'exit' if the user enters 'x'.
    """
    if is_auto_run():
        return 'confirm'

    print(f"\n{message}")
    while True:
        try:
            raw = input("Press Enter to confirm, b to go back, x to exit: ").strip().lower()
        except KeyboardInterrupt:
            print()
            return 'exit'

        if raw == '':
            return 'confirm'
        if raw == 'b':
            return 'back'
        if raw == 'x':
            return 'exit'
        print("Please press Enter, b, or x.")


def prompt_for_confirmation(message: str = "Do you want to continue?", default: bool = True) -> bool:
    """
    Prompt the user for confirmation.

    Args:
        message: Message to display
        default: Default response if user just presses Enter

    Returns:
        bool: True if confirmed, False otherwise
    """
    if is_auto_run():
        return default

    # CLI flag override — --yes / -y skips confirmation
    if _SCRIPT_ARGS is not None and _SCRIPT_ARGS.yes:
        return True

    # TODO: Issue #C — add b/x navigation support here
    default_prompt = " (Y/n): " if default else " (y/N): "
    response = input(f"{message}{default_prompt}").strip().lower()

    if not response:
        return default

    return response.lower() in ['y', 'yes']

def format_bytes(size_bytes: Union[int, float]) -> str:
    """
    Format bytes to human-readable format.

    Args:
        size_bytes: Size in bytes

    Returns:
        str: Formatted size string (e.g., "1.23 GB")
    """
    if size_bytes == 0:
        return "0 B"

    size_names = ("B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB")
    i = 0

    while size_bytes >= 1024 and i < len(size_names) - 1:
        size_bytes /= 1024.0
        i += 1

    return f"{size_bytes:.2f} {size_names[i]}"

def get_log_timestamp() -> str:
    """
    Get current timestamp in ISO-style format for log messages.

    Returns:
        str: Timestamp string in ``YYYY-MM-DD HH:MM:SS`` format
    """
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_export_date() -> str:
    """
    Get current date in the StratusScan export-filename format.

    Returns:
        str: Date string in ``MM.DD.YYYY`` format
    """
    return datetime.datetime.now().strftime("%m.%d.%Y")


def get_current_timestamp() -> str:
    """
    Get current timestamp in a standardized format.

    .. deprecated::
        Use :func:`get_log_timestamp` (ISO format) or :func:`get_export_date`
        (``MM.DD.YYYY`` for filenames) instead.

    Returns:
        str: Formatted timestamp
    """
    warnings.warn(
        "get_current_timestamp() is deprecated; use get_log_timestamp() or get_export_date().",
        DeprecationWarning,
        stacklevel=2,
    )
    return get_log_timestamp()

def resource_list_to_dataframe(resource_list: list[dict[str, Any]], columns: Optional[list[str]] = None) -> Any:
    """
    Convert a list of dictionaries to a pandas DataFrame with specific columns.

    Args:
        resource_list: List of resource dictionaries
        columns: Optional list of columns to include

    Returns:
        DataFrame: pandas DataFrame
    """
    import pandas as pd

    if not resource_list:
        return pd.DataFrame()

    df = pd.DataFrame(resource_list)

    if columns:
        # Keep only specified columns that exist in the DataFrame
        existing_columns = [col for col in columns if col in df.columns]
        df = df[existing_columns]

    return df

def get_stratusscan_root() -> Path:
    """
    Get the root directory of the StratusScan package.

    If the script using this function is in the scripts/ directory,
    this will return the parent directory. If the script is in the
    root directory, this will return that directory.

    Returns:
        Path: Path to the StratusScan root directory
    """
    # Anchor to this file (utils.py) rather than sys.argv[0] so the path is
    # correct regardless of how Python was invoked (e.g. pytest, subprocess, etc.)
    calling_script = Path(__file__).absolute()
    script_dir = calling_script.parent

    # Check if we're in a 'scripts' subdirectory
    if script_dir.name.lower() == 'scripts':
        # Return the parent (StratusScan root)
        return script_dir.parent
    else:
        # Assume we're already at the root
        return script_dir

def get_scripts_dir() -> Path:
    """
    Get the path to the scripts directory.

    Returns:
        Path: Path to the scripts directory
    """
    # Get StratusScan root directory
    root_dir = get_stratusscan_root()

    # Define the scripts directory path
    scripts_dir = root_dir / "scripts"

    return scripts_dir


def _custom_output_dir() -> Optional[str]:
    """The operator's chosen output directory, or None for the default ``output/``.

    ``--output-dir`` (via ``parse_script_args``) wins over the
    ``STRATUSSCAN_OUTPUT_DIR`` env var that a parent process exports so its
    children write to the same place (#327).
    """
    if _SCRIPT_ARGS is not None and getattr(_SCRIPT_ARGS, "output_dir", "output") != "output":
        return str(_SCRIPT_ARGS.output_dir)
    env_dir = os.environ.get("STRATUSSCAN_OUTPUT_DIR", "").strip()
    return env_dir or None


def get_output_dir() -> Path:
    """
    Get the path to the output directory and create it if it doesn't exist.

    Resolution order:
      1. ``_SCRIPT_ARGS.output_dir`` set by ``parse_script_args()``, else the
         ``STRATUSSCAN_OUTPUT_DIR`` env var a parent launcher set (#327); an
         absolute path is used as-is, a relative path is resolved from CWD
      2. ``output/`` subdirectory of the StratusScan project root

    Returns:
        Path: Path to the output directory (guaranteed to exist)
    """
    custom_dir = _custom_output_dir()
    custom = custom_dir is not None
    if custom_dir is not None:
        output_dir = Path(custom_dir)
        if not output_dir.is_absolute():
            output_dir = Path.cwd() / output_dir
    else:
        root_dir = get_stratusscan_root()
        output_dir = root_dir / "output"

    existed = output_dir.exists()
    output_dir.mkdir(parents=True, exist_ok=True)
    # Owner-only (#320). A folder the user named with --output-dir that already
    # existed is theirs, so its permissions are left alone.
    if not (custom and existed):
        secure_output_dir(output_dir)
    return output_dir

# Characters that can redirect a path or corrupt a filename: path separators,
# Windows-reserved punctuation, and control characters (including NUL).
_UNSAFE_NAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

def sanitize_filename_component(value: object) -> str:
    """
    Reduce an untrusted value to a safe single filename component (CWE-73).

    Strips — rather than substitutes — path separators, control characters, and
    parent-directory markers, so ordinary names (letters, digits, spaces, dots,
    hyphens, underscores) are returned byte-identical and existing export
    filenames are unaffected.

    Args:
        value: The untrusted value (e.g. an account name from config.json)

    Returns:
        str: The value with path-altering characters removed
    """
    text = _UNSAFE_NAME_CHARS.sub("", str(value))
    # Remove parent-directory markers, repeating until stable so that crafted
    # sequences like '....' cannot reconstitute a '..' after a single pass.
    while ".." in text:
        text = text.replace("..", "")
    # A leading dot would hide the file; a trailing dot/space is stripped by
    # some filesystems and would let two distinct names collide.
    return text.strip(" .")

def contained_path(base_dir: "str | Path", filename: str) -> Path:
    """
    Resolve ``filename`` to a direct child of ``base_dir``, refusing escapes.

    Containment (CWE-73): reduce to a bare filename and confirm it resolves to a
    direct child of the base directory, so a crafted name containing path
    separators or '..' cannot escape it. Ordinary bare filenames pass through
    unchanged.

    Args:
        base_dir: The directory the file must live directly inside
        filename: The candidate filename

    Returns:
        Path: ``base_dir`` joined with the validated bare filename

    Raises:
        ValueError: If the name would resolve outside ``base_dir``.
    """
    base = Path(base_dir).resolve()
    safe_name = os.path.basename(str(filename))
    resolved = (base / safe_name).resolve()
    if safe_name in ("", ".", "..") or resolved.parent != base:
        raise ValueError(f"Refusing path outside {base}: {filename!r}")
    return base / safe_name

def get_output_filepath(filename: str) -> Path:
    """
    Get the full path for a file in the output directory.

    Args:
        filename: The name of the file

    Returns:
        Path: Full path to the file in the output directory

    Raises:
        ValueError: If the name would resolve outside the output directory.
    """
    return contained_path(get_output_dir(), filename)

def create_export_filename(
    account_name: str,
    resource_type: str,
    suffix: str = "",
    current_date: Optional[str] = None,
    fmt: Optional[str] = None
) -> str:
    """
    Create a standardized filename for exported data.

    Args:
        account_name: AWS account name
        resource_type: Type of resource being exported (e.g., "ec2", "vpc")
        suffix: Optional suffix for the filename (e.g., "running", "all")
        current_date: Date to use in the filename (defaults to today)
        fmt: Export format override ('xlsx' or 'csv'). Reads from config if None.

    Returns:
        str: Standardized filename with path
    """
    # Resolve format: explicit arg > config > default
    if fmt is None:
        fmt = config_value("format", default="xlsx", section="output_settings")

    ext = f".{fmt}"

    # Get current date if not provided
    if not current_date:
        current_date = datetime.datetime.now().strftime("%m.%d.%Y")

    # Sanitize caller-supplied components (CWE-73): account_name comes from the
    # account_mappings in config.json, so a crafted entry must not be able to
    # steer the export out of the output directory. Ordinary names are unchanged.
    account_name = sanitize_filename_component(account_name)
    _note_export_account(account_name)
    resource_type = sanitize_filename_component(resource_type)
    suffix = sanitize_filename_component(suffix)

    # Build the base filename
    if suffix:
        base_filename = f"{account_name}-{resource_type}-{suffix}-export-{current_date}{ext}"
    else:
        base_filename = f"{account_name}-{resource_type}-export-{current_date}{ext}"

    # Same-day overwrite protection: append -v2, -v3, etc. until the name is unique
    # A multi-sheet CSV export writes ``<stem>-<sheet>.csv`` files, never
    # ``<stem>.csv``, so for CSV the name is also taken when any sibling of
    # that shape exists (#328). S3 delivery keeps its own same-day guard: the
    # local copy is deleted after upload, so only the bucket knows (see
    # _put_without_overwrite).
    output_dir = get_output_dir()
    stem = base_filename[: -len(ext)]

    def _taken(name_stem: str) -> bool:
        if (output_dir / f"{name_stem}{ext}").exists():
            return True
        return ext == ".csv" and any(
            output_dir.glob(f"{glob.escape(name_stem)}-*{ext}")
        )

    candidate = base_filename
    version = 2
    while _taken(candidate[: -len(ext)]):
        candidate = f"{stem}-v{version}{ext}"
        version += 1

    return candidate

# ---------------------------------------------------------------------------
# Output hardening (Issue #320): formula injection and file permissions
# ---------------------------------------------------------------------------
#
# Any text AWS returns (tag values, names, descriptions) is attacker-controlled
# for anyone who can write that field in a scanned account. openpyxl stores a
# string that starts with "=" as a live formula, and spreadsheet apps evaluate
# CSV cells that start with = + - @ (or tab / CR) as formulas. StratusScan never
# writes a formula on purpose, so every formula cell is stored as text.

_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")
# A plain number ("-1", "+3.5e2") can't carry a formula, so it is left alone.
_PLAIN_NUMBER_RE = re.compile(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?")


def neutralize_formula_cells(worksheet) -> int:
    """
    Store every formula cell in an openpyxl worksheet as plain text.

    The cell value is unchanged; the spreadsheet app shows the literal text and
    never evaluates it. Call before saving any workbook built from AWS data.

    Returns:
        Number of cells changed.
    """
    changed = 0
    for row in worksheet.iter_rows():
        for cell in row:
            if cell.data_type == "f":
                cell.data_type = "s"
                changed += 1
    return changed


def neutralize_csv_value(value: Any) -> Any:
    """
    Prefix a string that a spreadsheet app would treat as a formula with "'".

    Applies the OWASP CSV-injection guard to strings that start with
    ``= + - @``, tab or carriage return. Non-strings, plain numbers written as
    text ("-1") and a lone "+" or "-" are returned unchanged.
    """
    if not isinstance(value, str) or not value.startswith(_CSV_FORMULA_TRIGGERS):
        return value
    if value in ("+", "-") or _PLAIN_NUMBER_RE.fullmatch(value):
        return value
    return "'" + value


def neutralize_csv_frame(df):
    """
    Return a copy of a DataFrame safe to write as CSV: every string cell and
    column name that would be read as a formula gets a leading "'".
    Numeric columns are never touched.
    """
    import pandas as pd

    out = df.copy()
    for col in out.columns:
        series = out[col]
        if pd.api.types.is_object_dtype(series) or pd.api.types.is_string_dtype(series):
            out[col] = series.map(neutralize_csv_value)
    out.columns = [neutralize_csv_value(c) for c in out.columns]
    return out


def restrict_new_file_permissions() -> None:
    """
    Make files and folders this process creates from now on owner-only
    (umask 077). Exports describe a whole account and should not be readable
    by other users on the same machine. Child processes inherit the umask.
    No effect on Windows.
    """
    if os.name == "posix":
        os.umask(0o077)


def secure_output_file(path: Any) -> None:
    """
    Set an output file to owner read/write only (0600), whatever umask it was
    created under. No effect on Windows. Best-effort: never raises.
    """
    _chmod_owner_only(path, 0o600)


def secure_output_dir(path: Any) -> None:
    """
    Set a StratusScan-owned folder (output/, logs/, .checkpoints/) to owner-only
    (0700). This also covers files inside it that were created before the
    umask change, or by an older version. No effect on Windows. Never raises.
    """
    _chmod_owner_only(path, 0o700)


def _chmod_owner_only(path: Any, mode: int) -> None:
    if os.name != "posix":
        return
    try:
        os.chmod(path, mode)
    except Exception as e:  # noqa: BLE001
        # A failed security control must be visible in the normal log.
        logging.getLogger("stratusscan").warning(
            "Could not restrict permissions on %s: %s", path, e
        )


def _remove_failed_output(path: Any) -> None:
    """Delete a workbook a failed save left behind, so no partial or
    un-neutralized file is delivered or archived. Never raises."""
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except Exception as e:  # noqa: BLE001
        logging.getLogger("stratusscan").warning(
            "Could not remove partial export %s: %s", path, e
        )


# ---------------------------------------------------------------------------
# Excel cell limit (#328)
# ---------------------------------------------------------------------------
#
# Excel stores at most 32,767 characters in a cell; openpyxl cuts anything
# longer and only warns. The cut is stated in the workbook so a reader never
# mistakes a clipped policy document or user-data blob for the whole value.

EXCEL_CELL_LIMIT = 32767
TRUNCATION_SHEET_NAME = "Truncated Cells"
# Sheets that describe an export rather than hold exported data. Never counted
# in the run report's Rows figure (#336). COVERAGE_SHEET_NAME is defined later
# in this module, so its literal is repeated here and pinned by a test.
NON_DATA_SHEET_NAMES = ("Coverage Notes", TRUNCATION_SHEET_NAME)


def limit_cell_lengths(df, sheet_name: str = "Data"):
    """
    Return ``(df, notes)``: ``df`` with every string over the Excel cell limit
    cut to fit and ending in a visible "[TRUNCATED: <n> characters in the
    original]" tag, and ``notes`` listing each cell cut (sheet, column, row,
    original length). The input frame is not modified; ``notes`` is empty when
    nothing was long.
    """
    import pandas as pd

    notes: list[dict[str, Any]] = []
    out = df
    for col in df.columns:
        series = df[col]
        if not (pd.api.types.is_object_dtype(series) or pd.api.types.is_string_dtype(series)):
            continue
        lengths = series.map(lambda v: len(v) if isinstance(v, str) else 0)
        too_long = lengths > EXCEL_CELL_LIMIT
        if not too_long.any():
            continue
        if out is df:
            out = df.copy()

        def _cut(value: str) -> str:
            tag = f" ...[TRUNCATED: {len(value)} characters in the original]"
            return value[: EXCEL_CELL_LIMIT - len(tag)] + tag

        out[col] = series.map(
            lambda v: _cut(v) if isinstance(v, str) and len(v) > EXCEL_CELL_LIMIT else v
        )
        for pos in [i for i, flag in enumerate(too_long.tolist()) if flag]:
            notes.append({
                "Sheet": sheet_name,
                "Column": str(col),
                "Row": pos + 2,  # row 1 is the header
                "Original Length": int(lengths.iloc[pos]),
            })
    return out, notes


def _write_truncation_sheet(writer, notes: list[dict[str, Any]]) -> None:
    """Add the "Truncated Cells" sheet to an open ExcelWriter when anything was cut."""
    if not notes:
        return
    import pandas as pd

    pd.DataFrame(notes).to_excel(writer, sheet_name=TRUNCATION_SHEET_NAME, index=False)
    logging.getLogger("stratusscan").warning(
        "%d cell(s) exceeded Excel's %d-character limit and were truncated; "
        "see the '%s' sheet.", len(notes), EXCEL_CELL_LIMIT, TRUNCATION_SHEET_NAME,
    )


def _adjust_column_widths(worksheet, df) -> None:
    """Set Excel column widths to fit content (max 50 chars)."""
    from openpyxl.utils import get_column_letter
    for i, column in enumerate(df.columns):
        # len(str(v)), not astype(str): on pandas 3, astype(str) keeps NaN as a
        # float, and len() of it made the whole save fail.
        longest = df[column].map(lambda v: len(str(v))).max() if len(df) else 0
        column_width = max(int(longest), len(str(column))) + 2
        column_width = min(column_width, 50)
        worksheet.column_dimensions[get_column_letter(i + 1)].width = column_width


def save_dataframe_to_excel(df, filename: str, sheet_name: str = "Data", auto_adjust_columns: bool = True, prepare: bool = False) -> Optional[str]:
    """
    Save a pandas DataFrame to an Excel file (or CSV) in the output directory.

    The output format is determined by the 'format' key in the 'output_settings'
    config section ('xlsx' or 'csv'). Defaults to 'xlsx'.

    Args:
        df: pandas DataFrame to save
        filename: Name of the file to save
        sheet_name: Name of the sheet in Excel (ignored for CSV)
        auto_adjust_columns: Whether to auto-adjust column widths (xlsx only)
        prepare: If True, apply prepare_dataframe_for_export() before saving (default: False)

    Returns:
        str: Full path to the saved file, or None on error
    """
    try:
        # Import pandas here to avoid dependency issues
        import pandas as pd

        # Resolve output format from config
        fmt = config_value("format", default="xlsx", section="output_settings")

        # Prepare DataFrame if requested
        if prepare:
            df = prepare_dataframe_for_export(df)
        # Every export passes through the secret redactor, whether or not the
        # exporter asked for it (C-M10).
        df = redact_frame(df)

        # Empty-export suppression + manifest accounting (applies to both formats)
        rows = int(len(df))
        skipped = _maybe_skip_empty(filename, rows)
        if skipped is not None:
            return skipped

        if fmt == "csv":
            # Normalise filename: strip .xlsx if caller passed it, force .csv
            if filename.endswith(".xlsx"):
                filename = filename[:-5] + ".csv"
            elif not filename.endswith(".csv"):
                filename = filename + ".csv"

            output_path = get_output_filepath(filename)
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            neutralize_csv_frame(df).to_csv(output_path, index=False)
            secure_output_file(output_path)
            logger.info(_scrub_log(f"Data successfully exported to: {output_path}"))
            return _finalize_export(str(output_path), rows)

        # --- xlsx path ---
        df, truncated = limit_cell_lengths(df, sheet_name)
        # Ensure the output directory exists
        output_path = get_output_filepath(filename)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        # Save to Excel. Formula cells are stored as text before the workbook
        # is written (#320). ExcelWriter saves on exit even when the block
        # raises, so a failed save removes what it wrote.
        try:
            with pd.ExcelWriter(output_path, engine='openpyxl') as writer:
                df.to_excel(writer, sheet_name=sheet_name, index=False)
                worksheet = writer.sheets[sheet_name]
                neutralize_formula_cells(worksheet)

                # Auto-adjust column widths (skip if DataFrame is empty)
                if auto_adjust_columns and not df.empty:
                    _adjust_column_widths(worksheet, df)
                _write_truncation_sheet(writer, truncated)
        except Exception:
            _remove_failed_output(output_path)
            raise
        secure_output_file(output_path)

        logger.info(_scrub_log(f"Data successfully exported to: {output_path}"))
        return _finalize_export(str(output_path), rows)

    except Exception as e:
        # Callers mostly ignore the None; the ledger makes the exporter fail (#324).
        record_collection_failure(f"save {os.path.basename(str(filename))}", str(e))
        get_logger().error(f"Error saving file: {e}")
        return None

def save_multiple_dataframes_to_excel(dataframes_dict: dict[str, Any], filename: str, prepare: bool = False) -> Optional[str]:
    """
    Save multiple pandas DataFrames to a single Excel file with multiple sheets,
    or to individual CSV files (one per sheet) when format is 'csv'.

    The output format is determined by the 'format' key in the 'output_settings'
    config section ('xlsx' or 'csv'). Defaults to 'xlsx'.

    For CSV mode, each sheet is written as a separate file:
        <base>-<sheet-slug>.csv
    e.g. account-ec2-export-05.15.2026.xlsx + "EC2 Instances"
         → account-ec2-export-05.15.2026-ec2-instances.csv

    Args:
        dataframes_dict: Dictionary of {sheet_name: dataframe}
        filename: Name of the base file to save
        prepare: If True, apply prepare_dataframe_for_export() to each DataFrame (default: False)

    Returns:
        str: Full path to the saved file (xlsx), or path of the first CSV written, or None on error
    """
    import re as _re

    try:
        # Import pandas here to avoid dependency issues
        import pandas as pd

        # Resolve output format from config
        fmt = config_value("format", default="xlsx", section="output_settings")

        # Prepare DataFrames if requested
        if prepare:
            dataframes_dict = {
                sheet_name: prepare_dataframe_for_export(df)
                for sheet_name, df in dataframes_dict.items()
            }

        dataframes_dict = {name: redact_frame(df) for name, df in dataframes_dict.items()}

        # Per-sheet counts drive empty-suppression (skip only when ALL sheets are
        # empty) and the manifest's asset accounting.
        sheets = {
            name: int(len(df)) for name, df in dataframes_dict.items()
            if name != COVERAGE_SHEET_NAME  # notes are not exported data (#330)
        }
        total_rows = sum(sheets.values())
        skipped = _maybe_skip_empty(filename, total_rows, sheets)
        if skipped is not None:
            return skipped

        output_dir = get_output_dir()
        os.makedirs(output_dir, exist_ok=True)

        if fmt == "csv":
            # Strip any extension from the base filename to get a clean stem
            base_stem = filename
            for ext in (".xlsx", ".csv"):
                if base_stem.endswith(ext):
                    base_stem = base_stem[: -len(ext)]
                    break

            delivered: list[str] = []
            for sheet_name, df in dataframes_dict.items():
                slug = _re.sub(r'[^a-z0-9]+', '-', sheet_name.lower()).strip('-')
                csv_filename = f"{base_stem}-{slug}.csv"
                csv_path = output_dir / csv_filename
                neutralize_csv_frame(df).to_csv(csv_path, index=False)
                secure_output_file(csv_path)
                logger.info(_scrub_log(f"Data successfully exported to: {csv_path}"))
                delivered.append(deliver_output(str(csv_path)))

            first = delivered[0] if delivered else None
            # One manifest line for the whole multi-sheet export (first CSV as the
            # representative file), with per-sheet counts preserved.
            _record_run_manifest(
                filename, total_rows, "written", first, sheets, files=delivered
            )
            return first

        # --- xlsx path ---
        output_path = get_output_filepath(filename)

        # Sanitize sheet names for Excel (max 31 chars, no invalid chars, unique)
        sanitized_dict: dict[str, Any] = {}
        for raw_name, df in dataframes_dict.items():
            safe = raw_name
            for ch in ('\\', '/', '*', '?', ':', '[', ']'):
                safe = safe.replace(ch, '')
            safe = safe[:31].strip()
            if safe in sanitized_dict:
                base = safe[:27]
                n = 2
                while f"{base} ({n})" in sanitized_dict:
                    n += 1
                safe = f"{base} ({n})"
            sanitized_dict[safe] = df
        dataframes_dict = sanitized_dict
        truncated: list[dict[str, Any]] = []
        for sheet_name in list(dataframes_dict):
            dataframes_dict[sheet_name], sheet_notes = limit_cell_lengths(
                dataframes_dict[sheet_name], sheet_name
            )
            truncated.extend(sheet_notes)

        # Create Excel writer using context manager to ensure proper close/save.
        # ExcelWriter saves on exit even when the block raises, so a failed save
        # removes what it wrote (#320).
        try:
            with pd.ExcelWriter(output_path, engine='openpyxl') as writer:
                # Write each DataFrame to a separate sheet
                for sheet_name, df in dataframes_dict.items():
                    df.to_excel(writer, sheet_name=sheet_name, index=False)
                    neutralize_formula_cells(writer.sheets[sheet_name])

                    # Auto-adjust column widths (skip if DataFrame is empty)
                    if not df.empty:
                        _adjust_column_widths(writer.sheets[sheet_name], df)
                _write_truncation_sheet(writer, truncated)
        except Exception:
            _remove_failed_output(output_path)
            raise
        secure_output_file(output_path)

        logger.info(_scrub_log(f"Data successfully exported to: {output_path}"))
        return _finalize_export(str(output_path), total_rows, sheets)

    except Exception as e:
        # Callers mostly ignore the None; the ledger makes the exporter fail (#324).
        record_collection_failure(f"save {os.path.basename(str(filename))}", str(e))
        get_logger().error(f"Error saving file: {e}")
        return None


# ---------------------------------------------------------------------------
# Output delivery — S3 upload (Issue #175)
# ---------------------------------------------------------------------------
#
# Two delivery destinations are supported via the ``output_settings`` config
# block (or the ``STRATUSSCAN_S3_BUCKET`` env var for headless/CI runs):
#
#   * ``local`` (default) — files stay in ``output/`` exactly as before.
#   * ``s3``            — files are written to ``output/`` first, uploaded to
#                          the configured bucket, then the local copy is deleted
#                          on a successful upload. On failure the local file is
#                          retained as a fallback and the local path is returned.
#
# Scanning stays read-only everywhere; the only write any of this performs is a
# write-only ``PutObject`` to the one designated bucket.


def resolve_s3_destination() -> dict[str, Any]:
    """
    Resolve the effective output destination from config + environment.

    Resolution priority for the destination:
      1. ``STRATUSSCAN_OUTPUT_DESTINATION`` env (``local``/``s3``) — authoritative;
         this is how the ``--output`` flag forces a destination for the headless
         orchestrator and every exporter subprocess it launches. ``local`` here
         wins even if a bucket is configured.
      2. ``STRATUSSCAN_S3_BUCKET`` env set — implies S3 (CI hook; no config.json
         needed). ``STRATUSSCAN_S3_PREFIX`` optionally overrides the prefix.
      3. config ``output_settings.destination``.

    Returns:
        dict: ``{"enabled": bool, "bucket": str, "prefix": str}``.
              ``enabled`` is True only when S3 delivery is active AND a bucket
              is known.
    """
    settings = config_value("s3", default={}, section="output_settings") or {}
    config_destination = str(config_value("destination", default="local", section="output_settings")).lower()

    env_dest = os.environ.get("STRATUSSCAN_OUTPUT_DESTINATION", "").strip().lower()
    env_bucket = os.environ.get("STRATUSSCAN_S3_BUCKET", "").strip()
    env_prefix = os.environ.get("STRATUSSCAN_S3_PREFIX", "").strip()

    bucket = env_bucket or (settings.get("bucket", "") or "").strip()
    prefix = env_prefix or settings.get("prefix", "stratusscan/")

    if env_dest in ("local", "s3"):
        # Explicit flag override wins over everything (including a set bucket).
        selected = env_dest == "s3"
    else:
        # Otherwise a set bucket env, or config, selects S3.
        selected = bool(env_bucket) or config_destination == "s3"

    return {
        "enabled": bool(selected and bucket),
        "bucket": bucket,
        "prefix": prefix,
    }


def _s3_bootstrap_region() -> str:
    """
    Pick a region for the initial bucket-location lookup and as the upload
    fallback. Order: STRATUSSCAN_REGIONS → config default_regions → us-east-1.

    Using an operating region (rather than hardcoding us-east-1) keeps the
    partition correct so GovCloud buckets resolve against a GovCloud endpoint.
    """
    env_regions = os.environ.get("STRATUSSCAN_REGIONS", "").strip()
    if env_regions:
        first = env_regions.split(",")[0].strip()
        if first:
            return first

    defaults = config_value("default_regions", default=[]) or []
    if defaults:
        return defaults[0]

    return "us-east-1"


def _resolve_bucket_region(bucket: str, bootstrap_region: str) -> Optional[str]:
    """
    Return the region a bucket lives in via ``GetBucketLocation``.

    ``LocationConstraint`` is ``None``/empty for us-east-1 (AWS quirk); map that
    back to ``us-east-1``. Returns None if the lookup fails (caller falls back
    to the bootstrap region).
    """
    try:
        client = get_boto3_client("s3", bootstrap_region)
        # A probe with a fallback: its failure is not a collection gap. If the
        # fallback region is wrong, the upload itself fails and is recorded.
        with suppress_failure_ledger():
            loc = client.get_bucket_location(Bucket=bucket).get("LocationConstraint")
        return loc or "us-east-1"
    except Exception as e:
        logging.getLogger("stratusscan").debug(
            "GetBucketLocation failed for bucket '%s' from %s: %s", bucket, bootstrap_region, e
        )
        return None


def _build_s3_key(prefix: str, local_path: str) -> str:
    """Join a prefix and a file's basename into an S3 key (single '/' separators)."""
    name = os.path.basename(local_path)
    prefix = (prefix or "").lstrip("/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    return f"{prefix}{name}"


_S3_KEY_VERSION_RE = re.compile(r"^(?P<root>.*?)(?:-v(?P<n>\d+))?(?P<ext>\.[^./]+)?$")
_s3_conditional_local = threading.local()
_S3_MAX_KEY_VERSIONS = 1000
_S3_CONFLICT_RETRIES = 3


def _next_s3_key(key: str) -> str:
    """``x.xlsx`` -> ``x-v2.xlsx``; ``x-v2.xlsx`` -> ``x-v3.xlsx`` (same scheme as local names)."""
    m = _S3_KEY_VERSION_RE.match(key)
    assert m is not None  # every string matches: both groups are optional
    n = int(m.group("n")) + 1 if m.group("n") else 2
    return f"{m.group('root')}-v{n}{m.group('ext') or ''}"


def _add_if_none_match(request: Any, **_kwargs: Any) -> None:
    """botocore ``before-sign`` handler: make the PutObject in flight conditional."""
    if getattr(_s3_conditional_local, "active", False):
        request.headers["If-None-Match"] = "*"


def _put_without_overwrite(client: BaseClient, local_path: str, bucket: str, key: str) -> str:
    """
    Upload a file to S3 under ``key``, or under the next free ``-vN`` key.

    Uses a conditional PutObject (``If-None-Match: *``): S3 refuses with
    ``412 Precondition Failed`` when the key already exists, so two runs on the
    same day keep both objects (#328). It needs only ``s3:PutObject``, so the
    write-only grant is enough. ``409 Conflict`` (a concurrent delete) is
    retried on the same key. The header is injected with a botocore event
    rather than the ``IfNoneMatch`` parameter so it also works on a botocore
    that predates that parameter. A 412 is an expected answer, so it is kept
    out of the failure ledger. PutObject, not upload_file, so the conditional
    covers the whole object (no multipart path); limit 5 GiB per object.

    Returns:
        The key that was written.
    """
    client.meta.events.register(
        "before-sign.s3.PutObject", _add_if_none_match, unique_id="stratusscan-if-none-match"
    )
    candidate = key
    conflicts = 0
    for _ in range(_S3_MAX_KEY_VERSIONS):
        try:
            _s3_conditional_local.active = True
            try:
                with suppress_failure_ledger(), open(local_path, "rb") as fh:
                    client.put_object(Bucket=bucket, Key=candidate, Body=fh)
            finally:
                _s3_conditional_local.active = False
            return candidate
        except botocore.exceptions.ClientError as e:
            status = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            code = e.response.get("Error", {}).get("Code")
            if status == 412 or code == "PreconditionFailed":
                candidate = _next_s3_key(candidate)
                continue
            if (status == 409 or code == "ConditionalRequestConflict") and (
                conflicts < _S3_CONFLICT_RETRIES
            ):
                conflicts += 1
                continue
            raise
    raise RuntimeError(f"no free S3 key after {_S3_MAX_KEY_VERSIONS} versions of {key}")


def upload_to_s3(
    local_path: str,
    bucket: str,
    prefix: str = "stratusscan/",
    region: Optional[str] = None,
) -> Optional[str]:
    """
    Upload a local file to S3 and delete the local copy on success.

    Uses :func:`get_boto3_client` so the upload inherits retry/FIPS behaviour
    (GovCloud buckets get a FIPS endpoint automatically). The local file is
    removed only after a successful upload; on any failure it is left in place
    as a fallback.

    Args:
        local_path: Path to the file to upload.
        bucket: Destination S3 bucket name.
        prefix: Key prefix within the bucket.
        region: Bucket region. If None, resolved via GetBucketLocation with a
                bootstrap-region fallback.

    Returns:
        str: The ``s3://bucket/key`` URI on success, or None on failure.
    """
    log = logging.getLogger("stratusscan")

    upload_scope = f"upload {os.path.basename(str(local_path))}"
    if not os.path.exists(local_path):
        log.error("upload_to_s3: local file does not exist: %s", local_path)
        record_collection_failure(upload_scope, "local file does not exist")
        return None
    if not bucket:
        log.error("upload_to_s3: no bucket configured; cannot upload %s", local_path)
        record_collection_failure(upload_scope, "no S3 bucket configured")
        return None

    bootstrap = _s3_bootstrap_region()
    if region is None:
        region = _resolve_bucket_region(bucket, bootstrap) or bootstrap

    key = _build_s3_key(prefix, local_path)
    try:
        client = get_boto3_client("s3", region)
        key = _put_without_overwrite(client, local_path, bucket, key)
    except Exception as e:
        log.error("S3 upload failed for %s -> s3://%s/%s: %s", local_path, bucket, key, e)
        log.error("Local file retained at: %s", local_path)
        # The file is still on local disk, but it was not delivered (#324).
        record_collection_failure(upload_scope, f"s3://{bucket}/{key}: {e}")
        return None

    uri = f"s3://{bucket}/{key}"
    log.info("Uploaded to %s", uri)

    try:
        os.remove(local_path)
    except OSError as e:
        # Upload succeeded — a stranded local copy is non-fatal, just noisy.
        log.warning("Uploaded to S3 but could not delete local copy %s: %s", local_path, e)

    return uri


def deliver_output(local_path: str) -> str:
    """
    Post-save delivery hook: route a freshly-saved file to its destination.

    Called by the ``save_*`` helpers after a file is written locally. If S3
    delivery is active and an upload succeeds, returns the ``s3://`` URI (the
    local copy is gone). Otherwise — local destination, no bucket, or a failed
    upload — returns the original local path unchanged.

    Args:
        local_path: Path to the file just written to ``output/``.

    Returns:
        str: The S3 URI when uploaded, else the local path.
    """
    dest = resolve_s3_destination()
    if not dest["enabled"]:
        return local_path

    uri = upload_to_s3(local_path, dest["bucket"], dest["prefix"])
    return uri if uri else local_path


def _put_object_if_absent(client: BaseClient, bucket: str, key: str, body: bytes) -> None:
    """
    PutObject that S3 refuses with 412 when ``key`` already exists.

    Same ``If-None-Match: *`` mechanism as :func:`_put_without_overwrite`; a
    412 raises ``ClientError`` and nothing is written over the existing object.
    """
    client.meta.events.register(
        "before-sign.s3.PutObject", _add_if_none_match, unique_id="stratusscan-if-none-match"
    )
    _s3_conditional_local.active = True
    try:
        client.put_object(Bucket=bucket, Key=key, Body=body)
    finally:
        _s3_conditional_local.active = False


def test_s3_connectivity(
    bucket: str,
    prefix: str = "stratusscan/",
    region: Optional[str] = None,
    allow_write: bool = False,
) -> dict[str, Any]:
    """
    Run a write roundtrip against a bucket and report which step failed.

    This WRITES to the bucket, so it runs only when the caller passes
    ``allow_write=True`` after the operator has agreed (North Star: no writes
    without consent; X-H24). Steps: ``HeadBucket`` -> ``PutObject`` (probe
    object) -> ``DeleteObject`` (cleanup). The probe key carries a random UUID
    and the put is conditional (``If-None-Match: *``), so the probe can never
    replace an existing object (X-H25); DeleteObject removes only the key this
    call created. A failed probe is recorded in the failure ledger, and a probe
    object that could not be removed is reported under ``leftover_key``. This
    is library code: it returns a structured result and never prints.

    Args:
        bucket: Bucket to test.
        prefix: Key prefix the probe object is written under.
        region: Bucket region (resolved via GetBucketLocation if None).
        allow_write: Must be True or no request is made.

    Returns:
        dict: ``{"ok": bool, "bucket": str, "region": str|None, "key": str,
                 "steps": [{"step", "ok", "error"}], "failed_step": str|None,
                 "leftover_key": str|None}``
    """
    result: dict[str, Any] = {
        "ok": False,
        "bucket": bucket,
        "region": region,
        "key": None,
        "steps": [],
        "failed_step": None,
        "leftover_key": None,
    }

    def _fail(step: str, error: str) -> dict[str, Any]:
        result["steps"].append({"step": step, "ok": False, "error": error})
        result["failed_step"] = step
        record_collection_failure(f"s3 connectivity probe ({bucket}) {step}", error)
        return result

    if not bucket:
        return _fail("config", "No bucket configured.")
    if not allow_write:
        return _fail("consent", "The probe writes a temporary object; it was not authorized.")

    bootstrap = _s3_bootstrap_region()
    if region is None:
        region = _resolve_bucket_region(bucket, bootstrap) or bootstrap
    result["region"] = region

    key = _build_s3_key(prefix, f"stratusscan-connectivity-test-{uuid.uuid4().hex}.txt")
    result["key"] = key

    def _run(step_name, fn) -> bool:
        try:
            fn()
            result["steps"].append({"step": step_name, "ok": True, "error": None})
            return True
        except Exception as e:
            _fail(step_name, str(e))
            return False

    try:
        client = get_boto3_client("s3", region)
    except Exception as e:
        return _fail("client", str(e))

    if not _run("HeadBucket", lambda: client.head_bucket(Bucket=bucket)):
        return result
    if not _run(
        "PutObject",
        lambda: _put_object_if_absent(client, bucket, key, b"stratusscan connectivity test"),
    ):
        return result
    if not _run("DeleteObject", lambda: client.delete_object(Bucket=bucket, Key=key)):
        result["leftover_key"] = key
        return result

    result["ok"] = True
    return result


# ---------------------------------------------------------------------------
# Empty-export suppression + per-run manifest (audit run report)
# ---------------------------------------------------------------------------
#
# Two coupled behaviours that make an unattended --run-all audit trustworthy:
#
#   * skip-empty — when an exporter produces no rows, no spreadsheet is written.
#     This removes the noise of dozens of 0-row workbooks and, crucially, kills
#     the "empty file looks like a broken exporter" false positive.
#
#   * run manifest — every save records what ran and how many assets it found
#     (including the empties). The manifest is the authoritative answer to
#     "EC2 was expected but no EC2 file exists — did it run?": yes, it ran and
#     found 0. Suppression removes the file; the manifest removes the ambiguity.
#
# The manifest is written only when STRATUSSCAN_RUN_MANIFEST points at a file
# (set by the --run-all orchestrator per exporter subprocess). Interactive
# single exports get suppression but no manifest — their console message
# ("No data found — export skipped") is the human-facing equivalent.

# Returned by save_* when an empty export is intentionally suppressed. Truthy
# so the universal exporter idiom `if output_path: log_success` does NOT fall
# through to a misleading "save failed" error across the 100+ exporters.
EMPTY_EXPORT_SENTINEL = "(no data found — export skipped)"


def skip_empty_exports_enabled() -> bool:
    """True when empty results should not produce a spreadsheet (default: on)."""
    return bool(config_value("skip_empty_exports", default=True, section="output_settings"))


def _record_run_manifest(
    filename: str,
    rows: int,
    status: str,
    file_location: Optional[str],
    sheets: Optional[dict[str, int]] = None,
    denied_regions: Optional[list[str]] = None,
    failures: Optional[list[str]] = None,
    files: Optional[list[str]] = None,
) -> None:
    """
    Append one record to the per-run manifest if STRATUSSCAN_RUN_MANIFEST is set.

    Best-effort: any failure here is logged at debug and swallowed — recording
    a manifest line must never break an export. Account/exporter/region context
    is read from env vars the orchestrator injects into each subprocess.

    Args:
        filename: The export filename (basename used as the resource hint).
        rows: Total asset/row count across all sheets.
        status: "written", "empty", "policy_denied", "failed" or "marker".
        file_location: Final delivered location (local path or s3:// URI), or None.
        sheets: Optional per-sheet row counts.
        denied_regions: Regions skipped because an SCP explicitly denied them
            (status "policy_denied" records only; see :func:`is_scp_denied_error`).
        failures: Failed AWS calls or steps, one line each (status "failed"
            records only; written by the failure ledger, #324).
        files: Every file this record delivered (a multi-sheet CSV export is
            one file per sheet). Archives and bundles read the list from the
            manifest instead of globbing the output folder (#328).
    """
    manifest_path = os.environ.get("STRATUSSCAN_RUN_MANIFEST", "").strip()
    if not manifest_path:
        return

    try:
        # Notes sheets describe the export, they are not exported data (#336).
        if sheets:
            for note_sheet in NON_DATA_SHEET_NAMES:
                rows -= int(sheets.get(note_sheet, 0) or 0)
            sheets = {k: v for k, v in sheets.items() if k not in NON_DATA_SHEET_NAMES}
            rows = max(rows, 0)
        record = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "exporter": os.environ.get("STRATUSSCAN_CURRENT_EXPORTER", "").strip() or None,
            "resource": os.path.basename(filename),
            "account_id": os.environ.get("STRATUSSCAN_ACCOUNT_ID", "").strip() or None,
            "account_name": os.environ.get("STRATUSSCAN_ACCOUNT_NAME", "").strip() or None,
            "regions": os.environ.get("STRATUSSCAN_REGIONS", "").strip() or None,
            "rows": rows,
            "status": status,
            "file": file_location,
            "sheets": sheets or None,
        }
        if denied_regions:
            record["denied_regions"] = sorted(set(denied_regions))
        if failures:
            record["failures"] = list(failures)
        if files:
            record["files"] = list(files)
        # Append-only JSONL; concurrent appends are avoided because exporters
        # run sequentially, but a single write() of one line is atomic enough.
        with open(manifest_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except Exception as e:  # noqa: BLE001
        logging.getLogger("stratusscan").debug("Run-manifest record failed: %s", e)


def _maybe_skip_empty(
    filename: str, rows: int, sheets: Optional[dict[str, int]] = None
) -> Optional[str]:
    """
    Decide whether an export with ``rows`` total rows should be suppressed.

    Returns the EMPTY_EXPORT_SENTINEL (and records an "empty" manifest line) when
    there is no data and suppression is enabled; otherwise None (caller proceeds
    to write). Centralises the empty-handling so every save path behaves alike.
    """
    if rows == 0 and skip_empty_exports_enabled():
        logger.info("No data for %s — empty export skipped", os.path.basename(filename))
        _record_run_manifest(filename, 0, "empty", None, sheets)
        return EMPTY_EXPORT_SENTINEL
    return None


def _finalize_export(
    local_path: str, rows: int, sheets: Optional[dict[str, int]] = None
) -> str:
    """
    Common tail for every successful save: deliver the file (local or S3) and
    record a "written" manifest line. Returns the final location (local path or
    ``s3://`` URI).
    """
    final = deliver_output(local_path)
    _record_run_manifest(local_path, rows, "written", final, sheets, files=[final])
    return final


def finalize_custom_export(
    local_path: str,
    rows: int,
    sheets: Optional[dict[str, int]] = None,
    marker: bool = False,
) -> str:
    """
    Deliver and record a file an exporter saved itself (not through
    ``save_dataframe_to_excel``), so it reaches S3 and the run manifest like
    every other export (#328). The caller must have neutralized formulas and
    restricted permissions already. ``marker=True`` records a skip or failure
    marker (kept in archives, never counted as data). Returns the final
    location (local path or ``s3://`` URI).
    """
    if marker:
        final = deliver_output(local_path)
        _record_run_manifest(local_path, 0, "marker", final, files=[final])
        return final
    return _finalize_export(local_path, rows, sheets)


def read_run_manifest(manifest_path: str, offset: int = 0) -> list[dict[str, Any]]:
    """
    Read a per-run manifest (JSONL) into a list of records.

    ``offset`` is a byte position (see :func:`manifest_size`): only records
    appended after it are returned, which is how one exporter's records are
    separated from earlier ones in a shared manifest.

    Malformed lines are skipped. Returns an empty list if the file is missing.
    """
    records: list[dict[str, Any]] = []
    if not manifest_path or not os.path.exists(manifest_path):
        return records
    try:
        with open(manifest_path, "rb") as raw:
            raw.seek(max(0, offset))
            text = raw.read().decode("utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except OSError as e:
        logging.getLogger("stratusscan").warning("Could not read run manifest %s: %s", manifest_path, e)
    return records


def manifest_size(manifest_path: str) -> int:
    """Current size in bytes of a manifest file (0 if missing); an ``offset`` for
    :func:`read_run_manifest` that selects what is appended after this call."""
    try:
        return os.path.getsize(manifest_path)
    except OSError:
        return 0


def manifest_output_files(
    records: list[dict[str, Any]], exporter: Optional[str] = None
) -> list[str]:
    """
    Every file the manifest records say were delivered, in order, without
    duplicates: the workbook or CSVs of each ``written`` record and the FAILED
    marker of each ``marker`` record. Includes partial output from an exporter
    that later failed. ``exporter`` limits the list to one exporter script.
    Entries may be ``s3://`` URIs; callers that archive local files filter them.
    """
    seen: set[str] = set()
    out: list[str] = []
    for rec in records:
        if rec.get("status") not in ("written", "marker"):
            continue
        if exporter and rec.get("exporter") != exporter:
            continue
        for loc in rec.get("files") or ([rec["file"]] if rec.get("file") else []):
            if loc and loc not in seen:
                seen.add(loc)
                out.append(loc)
    return out


def unique_output_path(directory: Any, filename: str) -> Path:
    """
    Return ``directory/filename``, or the same name with ``-v2``, ``-v3`` ...
    before the extension when that file already exists, so a second run on the
    same day never overwrites an archive. ``filename`` is contained to
    ``directory`` (see :func:`contained_path`).
    """
    base = contained_path(Path(directory), filename)
    root, ext = base.stem, base.suffix
    candidate = base
    version = 2
    while candidate.exists():
        candidate = base.with_name(f"{root}-v{version}{ext}")
        version += 1
    return candidate


# Run-report status vocabulary (one per exporter attempted in a --run-all run).
RUN_STATUS_OK = "OK"                # exited clean, wrote at least one populated export
RUN_STATUS_EMPTY = "EMPTY"          # exited clean, ran, found 0 assets (no file written)
RUN_STATUS_NO_OUTPUT = "NO OUTPUT"  # exited clean but saved nothing (e.g. service N/A in partition)
RUN_STATUS_FAILED = "FAILED"        # non-zero exit / crash / timeout / failed calls (#324)
# Regions an SCP explicitly denied are not a status. The status reflects only
# the regions the scan could reach; denied regions are listed in their own
# column (RUN_REPORT_DENIED_COLUMN) so the coverage gap stays visible (#312).
RUN_REPORT_DENIED_COLUMN = "Regions Denied by SCP"

# Exit codes for headless runs (--run-all, --org-scan, resource bundles; #324).
EXIT_OK = 0        # nothing failed (every exporter OK, EMPTY or NO OUTPUT)
EXIT_FATAL = 1     # could not run, or nothing succeeded
EXIT_NO_BUCKET = 2  # --output s3 with no bucket configured
EXIT_PARTIAL = 3   # some exporters or accounts failed, the rest succeeded


def headless_exit_code(attempted: int, failed: int) -> int:
    """
    Exit code for a headless run of ``attempted`` units (exporters or
    accounts) of which ``failed`` failed: 0 when none failed, 3 when some did,
    1 when all did or nothing was attempted. A run where every exporter is
    legitimately EMPTY exits 0.
    """
    if attempted <= 0 or failed >= attempted:
        return EXIT_FATAL
    return EXIT_PARTIAL if failed > 0 else EXIT_OK


def _format_sheets(sheets: Optional[dict[str, int]]) -> str:
    """Render per-sheet counts as 'Sheet:rows, ...' for the report."""
    if not sheets:
        return ""
    return ", ".join(f"{name}:{count}" for name, count in sheets.items())


def build_run_report_dataframe(
    executor_results: list[dict[str, Any]],
    manifest_records: list[dict[str, Any]],
):
    """
    Merge per-script execution results with per-save manifest records into a
    single run-report DataFrame — the authoritative "what ran / what was found"
    artifact for an unattended audit.

    Each row is one exporter attempted, with a status that distinguishes the
    outcomes auditors care about: OK (data found), EMPTY (ran, 0 assets),
    NO OUTPUT (ran clean but nothing to export — e.g. service not in partition)
    and FAILED. The Rows figure is the row count across every data sheet of the
    exporter's output (primary and child-resource sheets alike); it is a count of
    rows, not of distinct assets, and never includes Coverage Notes or Truncated
    Cells (#336). Regions an SCP explicitly denied do not change the status: it
    is judged on the regions the scan could reach, and the denied regions are
    listed in the ``Regions Denied by SCP`` column. The asset count is recorded
    even when no spreadsheet exists, which is precisely what kills the "no EC2
    file, did it run?" false positive.

    Args:
        executor_results: list of dicts with at least ``script``, ``success``,
            ``return_code``, ``duration_seconds`` (ExecutionResult flattened).
        manifest_records: records from :func:`read_run_manifest`.

    Returns:
        pandas.DataFrame sorted by exporter name.
    """
    import pandas as pd

    # Index manifest records by exporter filename.
    by_exporter: dict[str, list[dict[str, Any]]] = {}
    for rec in manifest_records:
        key = rec.get("exporter") or rec.get("resource") or ""
        by_exporter.setdefault(key, []).append(rec)

    rows: list[dict[str, Any]] = []
    for res in executor_results:
        exporter = res.get("script", "")
        recs = by_exporter.get(exporter, [])
        # Policy-denial records carry no data; keep them out of the OK/EMPTY logic.
        denied = sorted({
            region
            for r in recs if r.get("status") == "policy_denied"
            for region in (r.get("denied_regions") or [])
        })
        recs = [r for r in recs if r.get("status") not in ("policy_denied", "marker")]
        # Failed AWS calls, saves or uploads recorded by the exporter's failure
        # ledger (#324). They fail the exporter even if it exited 0.
        failed_steps = [
            line
            for r in recs if r.get("status") == "failed"
            for line in (r.get("failures") or ["collection failed"])
        ]
        recs = [r for r in recs if r.get("status") != "failed"]
        written = [r for r in recs if r.get("status") == "written"]
        rows_total = sum(int(r.get("rows") or 0) for r in recs)

        if not res.get("success", False) or failed_steps:
            status = RUN_STATUS_FAILED
        elif written:
            status = RUN_STATUS_OK
        elif recs or denied:
            # Only empty records, or nothing saved but the allowed regions were
            # scanned (a denial record proves the region scan ran).
            status = RUN_STATUS_EMPTY
        else:
            status = RUN_STATUS_NO_OUTPUT

        file_loc = ""
        if written:
            file_loc = written[0].get("file") or ""

        sheets_str = ""
        for r in recs:
            if r.get("sheets"):
                sheets_str = _format_sheets(r.get("sheets"))
                break

        regions = ""
        if recs and recs[0].get("regions"):
            regions = recs[0]["regions"]

        detail = ""
        if failed_steps:
            shown = "; ".join(failed_steps[:5])
            more = f" (+{len(failed_steps) - 5} more)" if len(failed_steps) > 5 else ""
            detail = f"{len(failed_steps)} failed call(s) or step(s): {shown}{more}"
        elif status == RUN_STATUS_FAILED:
            detail = (res.get("error_message") or f"exit code {res.get('return_code')}").strip()

        rows.append({
            "Exporter": exporter,
            "Status": status,
            "Rows": rows_total,
            "Output File": file_loc,
            "Sheets": sheets_str,
            "Regions": regions,
            RUN_REPORT_DENIED_COLUMN: ", ".join(denied),
            "Duration (s)": round(float(res.get("duration_seconds") or 0), 1),
            "Detail": detail,
        })

    columns = ["Exporter", "Status", "Rows", "Output File", "Sheets", "Regions",
               RUN_REPORT_DENIED_COLUMN, "Duration (s)", "Detail"]
    df = pd.DataFrame(rows, columns=columns)
    if not df.empty:
        df = df.sort_values("Exporter").reset_index(drop=True)
    return df


# ---------------------------------------------------------------------------
# Organization-wide scanning (--org-scan): account enumeration + roll-up
# ---------------------------------------------------------------------------
#
# The headless org audit runs from one account (the Audit account), enumerates
# every active account in the AWS Organization, assumes a uniformly-named
# read-only scan role in each, and runs the full exporter set per account. This
# matches the StackSet model where one role name exists org-wide.

# Org-account scan outcomes for the roll-up summary.
ACCOUNT_STATUS_SCANNED = "SCANNED"        # role assumed, exporters ran
ACCOUNT_STATUS_ROLE_FAILED = "ROLE FAILED"  # could not assume the scan role — skipped


def organization_account_state(account: dict[str, Any]) -> str:
    """
    Return an Organizations account's lifecycle state.

    ``State`` is the current field; ``Status`` is retired on 12.09.2027, so it is
    only a fallback for responses that carry no ``State``. Returns ``""`` when
    neither is present.
    """
    return account.get("State") or account.get("Status") or ""


def list_organization_accounts(active_only: bool = True) -> list[dict[str, str]]:
    """
    Enumerate accounts in the AWS Organization via ``organizations:ListAccounts``.

    Runs from the management or a delegated-admin account. Library code: returns
    structured data and never prints.

    Args:
        active_only: When True (default), only ``ACTIVE`` accounts are returned
            (SUSPENDED / PENDING_CLOSURE accounts are skipped).

    Returns:
        list of ``{"id", "name", "email", "status"}`` dicts.

    Raises:
        Propagates botocore errors (e.g. AccessDenied when the caller lacks
        Organizations read access) so the caller can report them verbatim.
    """
    client = get_boto3_client("organizations")
    accounts: list[dict[str, str]] = []
    paginator = client.get_paginator("list_accounts")
    for page in paginator.paginate():
        for a in page.get("Accounts", []):
            status = organization_account_state(a)
            if active_only and status != "ACTIVE":
                continue
            accounts.append({
                "id": a.get("Id", ""),
                "name": a.get("Name", ""),
                "email": a.get("Email", ""),
                "status": status,
            })
    return accounts


def verify_assume_role(role_arn: str, region_name: Optional[str] = None) -> tuple[bool, Optional[str]]:
    """
    Pre-flight an STS AssumeRole so a non-assumable account can be skipped before
    launching 100+ doomed exporter subprocesses.

    Args:
        role_arn: The scan role ARN to assume.
        region_name: Optional region (drives FIPS endpoint selection in GovCloud).

    Returns:
        ``(True, None)`` if the role is assumable, else ``(False, error_string)``
        with the verbatim error for the run report.
    """
    try:
        sts = get_boto3_client("sts", region_name, role_arn=role_arn)
        sts.get_caller_identity()
        return True, None
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def build_org_summary_dataframe(account_summaries: list[dict[str, Any]]):
    """
    Roll up per-account audit outcomes into one org-level summary DataFrame —
    one row per account, the top-level index over the per-account run reports.

    Args:
        account_summaries: list of dicts with keys ``account_id``,
            ``account_name``, ``status`` (ACCOUNT_STATUS_*), ``exporters``,
            ``ok``, ``empty``, ``no_output``, ``scp_denied`` (optional: exporters
            that skipped one or more SCP-denied regions), ``failed``,
            ``total_assets``,
            ``report`` (delivered location or ""), and optional ``detail``.

    Returns:
        pandas.DataFrame sorted by account name.
    """
    import pandas as pd

    rows = []
    for s in account_summaries:
        rows.append({
            "Account ID": s.get("account_id", ""),
            "Account": s.get("account_name", ""),
            "Status": s.get("status", ""),
            "Exporters": s.get("exporters", 0),
            "With Data": s.get("ok", 0),
            "Empty": s.get("empty", 0),
            "No Output": s.get("no_output", 0),
            "Failed": s.get("failed", 0),
            "SCP-Denied": s.get("scp_denied", 0),
            "Total Rows": s.get("total_assets", 0),
            "Report": s.get("report", ""),
            "Detail": s.get("detail", ""),
        })

    columns = ["Account ID", "Account", "Status", "Exporters", "With Data",
               "Empty", "No Output", "Failed", "SCP-Denied", "Total Rows", "Report", "Detail"]
    df = pd.DataFrame(rows, columns=columns)
    if not df.empty:
        df = df.sort_values("Account").reset_index(drop=True)
    return df


def detect_default_format() -> str:
    """
    Detect the default export format based on available dependencies.

    Returns 'xlsx' when openpyxl is importable, 'csv' otherwise. Intended
    for use by configure.py at wizard time to pre-populate a sensible default.
    The actual runtime format is always read from config by save functions.

    Returns:
        str: 'xlsx' or 'csv'
    """
    try:
        import openpyxl  # noqa: F401
        return "xlsx"
    except ImportError:
        return "csv"


def create_aws_arn(service: str, resource: str, region: Optional[str] = None, account_id: Optional[str] = None) -> str:
    """
    Create a properly formatted AWS ARN.

    DEPRECATED: Use build_arn() instead for partition-aware ARN construction.

    Args:
        service: AWS service name
        resource: Resource identifier
        region: AWS region (optional)
        account_id: AWS account ID (optional)

    Returns:
        str: Properly formatted AWS ARN
    """
    warnings.warn(
        "create_aws_arn() is deprecated; use build_arn() for partition-aware ARN construction.",
        DeprecationWarning,
        stacklevel=2,
    )
    # Delegate to the new partition-aware function
    return build_arn(service, resource, region=region, account_id=account_id)

def parse_aws_arn(arn: str) -> Optional[dict[str, str]]:
    """
    Parse an AWS ARN into its components (partition-aware).

    Args:
        arn: AWS ARN string

    Returns:
        dict: Dictionary with ARN components or None if invalid
    """
    try:
        parts = arn.split(':')
        # Accept both 'aws' and 'aws-us-gov' partitions
        if len(parts) >= 6 and parts[0] == 'arn' and parts[1] in ['aws', 'aws-us-gov']:
            return {
                'partition': parts[1],
                'service': parts[2],
                'region': parts[3],
                'account_id': parts[4],
                'resource': ':'.join(parts[5:])
            }
    except Exception as e:
        logger.warning(f"Error parsing ARN '{arn}': {e}")

    return None


# =============================================================================
# STANDARDIZED ERROR HANDLING
# =============================================================================

# TypeVar for generic return types
T = TypeVar('T')


def aws_error_handler(
    operation_name: str,
    default_return: Any = None,
    reraise: bool = False
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """
    Decorator for standardized AWS error handling.

    This decorator provides consistent error handling for AWS operations,
    including specific handling for NoCredentialsError, ClientError, and
    generic exceptions. All errors are logged using the existing logging
    infrastructure.

    Args:
        operation_name: Human-readable operation description for logging
        default_return: Value to return on error (if not reraising)
        reraise: Whether to re-raise the exception after logging

    Returns:
        Decorator function that wraps the target function

    Example:
        @aws_error_handler("Collecting IAM users", default_return=[])
        def collect_iam_users() -> list[dict[str, Any]]:
            iam = get_boto3_client('iam')
            users = []
            for user in iam.list_users()['Users']:
                users.append(user)
            return users

        @aws_error_handler("Creating EC2 instance", reraise=True)
        def create_instance(instance_type: str) -> str:
            ec2 = get_boto3_client('ec2', region_name='us-east-1')
            response = ec2.run_instances(
                ImageId='ami-12345',
                InstanceType=instance_type,
                MinCount=1,
                MaxCount=1
            )
            return response['Instances'][0]['InstanceId']
    """
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @wraps(func)
        def wrapper(*args, **kwargs) -> T:
            try:
                return func(*args, **kwargs)
            except Exception as e:
                # Import here to avoid circular imports
                try:
                    from botocore.exceptions import ClientError, NoCredentialsError

                    # Handle NoCredentialsError specifically
                    if isinstance(e, NoCredentialsError):
                        log_error(
                            f"{operation_name}: No AWS credentials found. "
                            "Please configure credentials using 'aws configure' or environment variables."
                        )
                        if reraise:
                            raise
                        return default_return

                    # Handle ClientError with error code extraction
                    elif isinstance(e, ClientError):
                        error_code = e.response.get('Error', {}).get('Code', 'Unknown')
                        error_msg = e.response.get('Error', {}).get('Message', str(e))
                        log_error(f"{operation_name}: AWS error [{error_code}]: {error_msg}")
                        if reraise:
                            raise
                        return default_return

                    # Handle all other exceptions
                    else:
                        log_error(f"{operation_name}: Unexpected error", e)
                        if reraise:
                            raise
                        # The client hook records failed requests (#324); it
                        # never sees a bad parameter or a bug in the collector,
                        # which would otherwise become default_return silently.
                        if not getattr(e, "_stratusscan_ledger_seen", False):
                            record_collection_failure(
                                operation_name, f"{type(e).__name__}: {e}", type(e).__name__
                            )
                        return default_return

                except ImportError:
                    # Fallback if botocore is not available
                    log_error(f"{operation_name}: Error occurred", e)
                    if reraise:
                        raise
                    return default_return

        return wrapper
    return decorator


@contextmanager
def handle_aws_operation(
    operation_name: str,
    default_return: Any = None,
    suppress_errors: bool = False
):
    """
    Context manager for AWS operations with standardized error handling.

    This context manager provides flexible error handling for AWS operations
    when more control is needed than the decorator provides. It allows for
    custom logic within the try block while maintaining consistent error logging.

    Args:
        operation_name: Human-readable operation description for logging
        default_return: Value to return on error (if suppress_errors=True)
        suppress_errors: Whether to suppress exceptions (False = reraise)

    Yields:
        None - allows execution of the with block

    Raises:
        Exception: Re-raises the caught exception if suppress_errors=False

    Example:
        # Suppress errors and return default value
        with handle_aws_operation("Fetching EC2 pricing", default_return={}, suppress_errors=True):
            pricing_client = get_boto3_client('pricing', region_name='us-east-1')
            response = pricing_client.get_products(ServiceCode='AmazonEC2')
            pricing_data = response['PriceList']

        # Re-raise errors after logging
        with handle_aws_operation("Creating S3 bucket", suppress_errors=False):
            s3 = get_boto3_client('s3')
            s3.create_bucket(Bucket='my-bucket')
            log_success("Bucket created successfully")

        # Multiple operations in one block
        with handle_aws_operation("Multi-step deployment", suppress_errors=False):
            ec2 = get_boto3_client('ec2', region_name='us-east-1')

            # Step 1: Create VPC
            vpc_response = ec2.create_vpc(CidrBlock='10.0.0.0/16')
            vpc_id = vpc_response['Vpc']['VpcId']
            log_info(f"Created VPC: {vpc_id}")

            # Step 2: Create subnet
            subnet_response = ec2.create_subnet(
                VpcId=vpc_id,
                CidrBlock='10.0.1.0/24'
            )
            subnet_id = subnet_response['Subnet']['SubnetId']
            log_info(f"Created subnet: {subnet_id}")
    """
    try:
        yield
    except Exception as e:
        # Import here to avoid circular imports
        try:
            from botocore.exceptions import ClientError, NoCredentialsError

            # Handle NoCredentialsError specifically
            if isinstance(e, NoCredentialsError):
                log_error(
                    f"{operation_name}: No AWS credentials found. "
                    "Please configure credentials using 'aws configure' or environment variables."
                )
                if not suppress_errors:
                    raise
                return default_return

            # Handle ClientError with error code extraction
            elif isinstance(e, ClientError):
                error_code = e.response.get('Error', {}).get('Code', 'Unknown')
                error_msg = e.response.get('Error', {}).get('Message', str(e))
                log_error(f"{operation_name}: AWS error [{error_code}]: {error_msg}")
                if not suppress_errors:
                    raise
                return default_return

            # Handle all other exceptions
            else:
                log_error(f"{operation_name}: Unexpected error", e)
                if not suppress_errors:
                    raise
                return default_return

        except ImportError:
            # Fallback if botocore is not available
            log_error(f"{operation_name}: Error occurred", e)
            if not suppress_errors:
                raise
            return default_return


# =============================================================================
# SHARED UTILITY FUNCTIONS FOR SCRIPTS
# =============================================================================


#: Seconds an exporter child may run before it is killed (#331).
CHILD_TIMEOUT_SECONDS = 1800

#: ``ChildResult.returncode`` for a child killed at its deadline. Non-zero on
#: purpose: a timed-out exporter is a failure, never a success (#324, #331).
CHILD_TIMEOUT_RETURNCODE = -1


@dataclass
class ChildResult:
    """Outcome of ``run_child_process``. Never raises for a child failure."""

    returncode: int
    timed_out: bool
    duration_seconds: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def _kill_process_tree(proc: "subprocess.Popen") -> None:
    """Kill a child and everything it spawned. Never raises."""
    try:
        if os.name == "nt":
            # CREATE_NEW_PROCESS_GROUP does not make a killable group on Windows;
            # taskkill /T walks the process tree instead.
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=15,
            )
        else:
            import signal

            os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        pass
    with contextlib.suppress(OSError):
        proc.kill()


def run_child_process(
    cmd: list,
    env: Optional[dict] = None,
    timeout: Optional[float] = CHILD_TIMEOUT_SECONDS,
    *,
    stdout_handler: Optional[Callable[[str], None]] = None,
    stderr_handler: Optional[Callable[[str], None]] = None,
    merge_stderr: bool = False,
    stdin: Any = None,
    new_session: bool = True,
) -> ChildResult:
    """
    Run a child process with a real wall-clock deadline (#331).

    The deadline is enforced by ``Popen.wait(timeout)``, independent of the
    child's output pipes, so a child that hangs while holding stdout open, or
    that spawned a grandchild, is still killed on time. The child starts in its
    own session (POSIX) or process group (Windows) so the whole tree is killed,
    not just the direct child.

    Output: with no handler the child inherits this process's stdio (menu use).
    ``stdout_handler`` / ``stderr_handler`` receive each line (newline
    included) on a reader thread; ``merge_stderr=True`` sends stderr into the
    stdout stream.

    ``new_session=True`` (headless and captured launches): Ctrl-C is not
    delivered to the child, so a KeyboardInterrupt here kills the child tree
    and then re-raises.

    ``new_session=False`` (interactive menu runs): the child stays in this
    process's session and process group, so Ctrl-C reaches it directly and
    questionary / prompt_toolkit keep their controlling terminal. A timeout
    kills only the direct child. A KeyboardInterrupt waits (bounded) for the
    child to exit on its own SIGINT, then re-raises.

    Returns a ``ChildResult``; ``timed_out`` children get
    ``CHILD_TIMEOUT_RETURNCODE``. Raises only OSError if the child cannot start.
    """
    popen_kwargs: dict = {}
    if new_session:
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

    capture_out = stdout_handler is not None
    capture_err = stderr_handler is not None and not merge_stderr
    if merge_stderr and not capture_out:
        capture_out = True
        stdout_handler = lambda _line: None  # noqa: E731
    if stdin is not None:
        popen_kwargs["stdin"] = stdin

    started = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.PIPE if capture_out else None,
        stderr=(
            subprocess.STDOUT if merge_stderr else (subprocess.PIPE if capture_err else None)
        ),
        text=True,
        errors="replace",
        **popen_kwargs,
    )

    def _pump(stream: Any, handler: Callable[[str], None]) -> None:
        try:
            for line in stream:
                try:
                    handler(line)
                except Exception:  # noqa: BLE001 - a bad handler must not stall the drain
                    logging.getLogger("stratusscan.utils").exception("child output handler failed")
        except (OSError, ValueError):
            pass  # pipe closed under us after a kill

    readers: list = []
    if capture_out and proc.stdout is not None:
        readers.append((proc.stdout, threading.Thread(
            target=_pump, args=(proc.stdout, stdout_handler), daemon=True)))
    if capture_err and proc.stderr is not None:
        readers.append((proc.stderr, threading.Thread(
            target=_pump, args=(proc.stderr, stderr_handler), daemon=True)))
    for _, t in readers:
        t.start()

    timed_out = False
    try:
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            if new_session:
                _kill_process_tree(proc)
            else:
                proc.kill()
            proc.wait()
        except BaseException:
            if new_session:
                _kill_process_tree(proc)
            else:
                # The child got the same SIGINT; give it a moment to exit itself.
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            proc.wait()
            raise
    finally:
        # A grandchild that outlived the child can keep a pipe open; bound the
        # drain, then kill the group and close the pipes ourselves.
        for _, t in readers:
            t.join(timeout=5)
        if any(t.is_alive() for _, t in readers):
            if new_session:
                _kill_process_tree(proc)
            for stream, t in readers:
                with contextlib.suppress(OSError):
                    stream.close()
                t.join(timeout=2)

    return ChildResult(
        returncode=CHILD_TIMEOUT_RETURNCODE if timed_out else proc.returncode,
        timed_out=timed_out,
        duration_seconds=time.monotonic() - started,
    )


def run_subprocess_with_progress(
    cmd: list,
    env: dict,
    timeout: int,
    start_time: float,
) -> ChildResult:
    """
    Run a child script, relaying its stdout+stderr to the terminal and showing
    a spinner when no output has been received for more than one second.

    Used by the all-in-one orchestrators so the user sees activity feedback
    during long AWS API calls instead of silence. The deadline and process-tree
    kill come from ``run_child_process`` (#331).

    Args:
        cmd:        Command list (e.g. [sys.executable, path]).
        env:        Environment dict for the child process.
        timeout:    Seconds before the child tree is force-killed.
        start_time: time.time() value from when the script slot started,
                    used for the elapsed-time display.

    Returns:
        ChildResult; callers check ``.returncode`` / ``.timed_out``.

    Raises:
        subprocess.TimeoutExpired: after the child tree has been killed.
    """
    SPINNER = "|/-\\"
    SPINNER_INTERVAL = 0.25   # seconds between spinner frames
    IDLE_THRESHOLD   = 1.0    # seconds of silence before spinner appears
    CLEAR            = "\r" + " " * 30 + "\r"

    spin_idx        = [0]
    last_output_at  = [start_time]
    spinner_showing = [False]
    stop_event      = threading.Event()

    def _spin() -> None:
        while not stop_event.is_set():
            idle = time.time() - last_output_at[0]
            if idle >= IDLE_THRESHOLD:
                elapsed = time.time() - start_time
                c = SPINNER[spin_idx[0] % 4]
                print(f"\r  {c} {elapsed:.0f}s", end="", flush=True)
                spin_idx[0] += 1
                spinner_showing[0] = True
            stop_event.wait(SPINNER_INTERVAL)

    def _relay(line: str) -> None:
        if spinner_showing[0]:
            print(CLEAR, end="", flush=True)
            spinner_showing[0] = False
        print(line, end="", flush=True)
        last_output_at[0] = time.time()

    spinner_thread = threading.Thread(target=_spin, daemon=True)
    spinner_thread.start()
    try:
        result = run_child_process(
            cmd, env=env, timeout=timeout, stdout_handler=_relay, merge_stderr=True
        )
    finally:
        stop_event.set()
        spinner_thread.join(timeout=1)
        if spinner_showing[0]:
            print(CLEAR, end="", flush=True)

    if result.timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout)
    return result


# ---------------------------------------------------------------------------
# AWS SDK floor (Issue #213)
# ---------------------------------------------------------------------------

#: Minimum boto3 every exporter needs. MUST equal the ``boto3>=`` pin in
#: pyproject.toml (tests/test_sdk_floor.py enforces it). Measured, not guessed:
#: the lowest release whose bundled service models contain every client
#: service, operation, paginator and request parameter the code uses. The
#: symbol that sets it is ec2 DescribeVpcBlockPublicAccessOptions (botocore
#: 1.35.65); runners-up are controlcatalog GetControl (1.34.152), bedrock
#: ListGuardrails (1.34.90) and the controlcatalog service (1.34.80).
BOTO3_MIN_VERSION = "1.35.65"

#: boto3 1.35.65's wheel metadata pins ``botocore>=1.35.65,<1.36.0``. Checked
#: separately because botocore holds the service models, and a stale botocore
#: can shadow a newer boto3 when user and system site-packages are mixed.
BOTOCORE_MIN_VERSION = "1.35.65"

#: Set once the floor has been reported/offered in this process tree, so
#: exporter subprocesses launched from the menu warn instead of re-prompting.
_SDK_FLOOR_HANDLED_ENV = "STRATUSSCAN_SDK_FLOOR_HANDLED"


def _version_tuple(version: str) -> tuple[int, ...]:
    """Numeric release tuple for a dotted version ('1.35.65' -> (1, 35, 65)).

    boto3/botocore publish plain X.Y.Z releases; any non-numeric suffix is
    ignored so a local build tag never crashes the comparison.
    """
    match = re.match(r"\d+(?:\.\d+)*", str(version).strip())
    if not match:
        return (0,)
    return tuple(int(part) for part in match.group(0).split("."))


def sdk_upgrade_command() -> list[str]:
    """argv that upgrades boto3 (and with it botocore) to at least the floor.

    ``--user`` outside a virtualenv so the upgrade lands in ``~/.local``: in
    CloudShell only ``$HOME`` persists between sessions, and the system
    site-packages are not the user's to modify.
    """
    cmd = [sys.executable, "-m", "pip", "install", "--upgrade"]
    if sys.prefix == sys.base_prefix:
        cmd.append("--user")
    cmd.append(f"boto3>={BOTO3_MIN_VERSION}")
    return cmd


def sdk_upgrade_command_str() -> str:
    """Shell-pasteable form of :func:`sdk_upgrade_command`."""
    return " ".join(
        f'"{part}"' if ">" in part else part for part in sdk_upgrade_command()
    )


def check_sdk_floor() -> dict[str, Any]:
    """Compare the *imported* boto3/botocore against the declared floor.

    Reads the running modules' ``__version__`` rather than package metadata:
    what matters is the SDK this interpreter actually loaded.

    Returns:
        dict with keys ``ok`` (bool), ``installed`` ({pkg: version}),
        ``required`` ({pkg: version}), ``below`` (list of
        ``(pkg, installed, required)`` tuples), ``upgrade_command`` (str).
    """
    installed = {"boto3": boto3.__version__, "botocore": botocore.__version__}
    required = {"boto3": BOTO3_MIN_VERSION, "botocore": BOTOCORE_MIN_VERSION}
    below = [
        (pkg, installed[pkg], required[pkg])
        for pkg in ("boto3", "botocore")
        if _version_tuple(installed[pkg]) < _version_tuple(required[pkg])
    ]
    return {
        "ok": not below,
        "installed": installed,
        "required": required,
        "below": below,
        "upgrade_command": sdk_upgrade_command_str(),
    }


def upgrade_sdk() -> dict[str, Any]:
    """Run pip to bring boto3/botocore up to the floor. Does not print.

    The running interpreter keeps the old modules loaded; only processes
    started after this call see the upgraded SDK.

    Returns:
        dict with ``ok`` (bool), ``returncode`` (int or None), ``command`` (str),
        ``error`` (str, empty on success).
    """
    command = sdk_upgrade_command_str()
    try:
        completed = subprocess.run(sdk_upgrade_command(), check=False)
    except OSError as e:
        return {"ok": False, "returncode": None, "command": command, "error": str(e)}
    importlib.invalidate_caches()
    if completed.returncode != 0:
        return {
            "ok": False,
            "returncode": completed.returncode,
            "command": command,
            "error": f"pip exited {completed.returncode}",
        }
    return {"ok": True, "returncode": 0, "command": command, "error": ""}


def ensure_sdk_floor(*, continue_after_upgrade: bool = False, allow_prompt: bool = True) -> bool:
    """Warn about, and interactively offer to fix, a boto3/botocore below the floor.

    Below the floor, some exporters fail or degrade (a service or operation
    the SDK does not know yet). Behavior:

    * at/above the floor: silent, returns True.
    * auto-run, ``allow_prompt=False`` (headless callers), non-TTY stdin, or
      already handled earlier in this process tree: logs a warning with the exact upgrade command, returns True.
    * interactive: asks via :func:`prompt_for_confirmation`. Declined ->
      warning, returns True. Accepted -> runs pip. On success, returns
      ``continue_after_upgrade`` (a launcher whose children start fresh can
      continue; a single exporter has the old SDK loaded and must be re-run).
      On pip failure logs the manual command and returns True (the run
      proceeds on the old SDK, as it would have without the offer).

    Returns:
        bool: True if the caller should proceed.
    """
    status = check_sdk_floor()
    if status["ok"]:
        return True

    detail = ", ".join(f"{pkg} {have} < {need}" for pkg, have, need in status["below"])
    command = status["upgrade_command"]
    log_warning(
        f"AWS SDK below the StratusScan floor ({detail}). Some exporters will fail "
        f"or report 'unavailable'. Upgrade with: {command}"
    )

    already_handled = os.environ.get(_SDK_FLOOR_HANDLED_ENV) == "1"
    os.environ[_SDK_FLOOR_HANDLED_ENV] = "1"
    try:
        interactive = allow_prompt and sys.stdin is not None and sys.stdin.isatty()
    except (AttributeError, ValueError):
        interactive = False
    if is_auto_run() or already_handled or not interactive:
        return True

    if not prompt_for_confirmation(
        f"Upgrade boto3 to >= {BOTO3_MIN_VERSION} now (pip, user install)?", default=True
    ):
        log_warning(f"Continuing on the older SDK. Upgrade later with: {command}")
        return True

    result = upgrade_sdk()
    if not result["ok"]:
        log_error(f"SDK upgrade failed ({result['error']}). Run manually: {command}")
        return True
    if continue_after_upgrade:
        log_success(f"boto3 upgraded to >= {BOTO3_MIN_VERSION}; scripts launched from here will use it.")
        return True
    log_success(f"boto3 upgraded to >= {BOTO3_MIN_VERSION}. Re-run this script to use it.")
    return False


def ensure_dependencies(*packages: str) -> bool:
    """
    Check and optionally install required dependencies.

    Also checks boto3/botocore against the declared floor via
    :func:`ensure_sdk_floor` (Issue #213).

    This function checks if the specified packages are installed and offers to
    install any missing packages via pip. It's designed to eliminate duplicate
    dependency checking code across StratusScan scripts.

    Args:
        *packages: Variable number of package names to check/install

    Returns:
        bool: True if all dependencies are satisfied, False otherwise

    Examples:
        >>> # Check single package
        >>> if not ensure_dependencies('pandas'):
        ...     sys.exit(1)

        >>> # Check multiple packages
        >>> if not ensure_dependencies('pandas', 'openpyxl', 'boto3'):
        ...     sys.exit(1)

        >>> # Typical usage in scripts
        >>> def main():
        ...     if not utils.ensure_dependencies('pandas', 'openpyxl'):
        ...         return
        ...     import pandas as pd
        ...     # Continue with script logic
    """
    if not ensure_sdk_floor():
        return False

    missing = []

    # Check each package
    for package in packages:
        try:
            __import__(package)
            log_info(f"[OK] {package} is already installed")
        except ImportError:
            missing.append(package)
            log_warning(f"[MISSING] {package} is not installed")

    # All dependencies satisfied
    if not missing:
        log_success("All required dependencies are installed")
        return True

    # Prompt user to install missing packages
    log_warning(f"Missing packages: {', '.join(missing)}")

    # In automation mode, never block on interactive prompts
    if is_auto_run():
        log_error(
            f"Cannot install missing packages in auto-run mode: {', '.join(missing)}. "
            "Run 'pip install " + " ".join(missing) + "' manually, then retry."
        )
        return False

    # --yes / -y approves the install (owner decision, 09.24.2026)
    if not prompt_for_confirmation(
        f"Required packages are not installed: {', '.join(missing)}. Install them now?",
        default=False,
    ):
        log_error(f"Cannot continue without required packages. Run manually: pip install {' '.join(missing)}")
        return False

    # Install missing packages
    log_warning(f"Installing: {' '.join(missing)}")
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install"] + missing
        )
    except subprocess.CalledProcessError as e:
        log_error(f"pip install failed (exit {e.returncode}). Run manually: pip install {' '.join(missing)}")
        return False
    except Exception as e:
        log_error("Unexpected error running pip", e)
        return False

    # Refresh Python's import cache so newly installed packages are visible
    importlib.invalidate_caches()

    # Verify each package is now importable
    still_missing = []
    for package in missing:
        try:
            __import__(package)
        except ImportError:
            still_missing.append(package)

    if still_missing:
        log_error(
            f"pip reported success but {', '.join(still_missing)} still not importable. "
            "Try opening a new shell and re-running the script."
        )
        return False

    log_success("All dependencies installed successfully")
    return True


def mask_account_id(account_id: str) -> str:
    """
    Mask an AWS account ID for safe inclusion in INFO-level log output.

    Returns the last 4 digits prefixed with '...' so log consumers can identify
    the account without the full 12-digit ID being indexed by log aggregators.
    Full account IDs should be logged at DEBUG level for troubleshooting.

    Examples:
        >>> mask_account_id('123456789012')
        '...9012'
        >>> mask_account_id('')
        ''
    """
    if not account_id or len(account_id) < 4:
        return account_id
    return f"...{account_id[-4:]}"


def get_account_info() -> tuple[str, str]:
    """
    Get AWS account ID and name with caching.

    This function retrieves the current AWS account ID using STS and maps it to
    a friendly name using the account mappings from config.json. Results are
    cached to avoid repeated STS API calls.

    Returns:
        tuple: (account_id, account_name) where account_id is the 12-digit AWS
               account ID and account_name is the friendly name from config.json
               or a default value if not found. Returns ("UNKNOWN", "UNKNOWN-ACCOUNT")
               if unable to retrieve account information.

    Examples:
        >>> # Get account info
        >>> account_id, account_name = utils.get_account_info()
        >>> print(f"Account: {account_name} ({account_id})")
        Account: PROD-ACCOUNT (123456789012)

        >>> # Use in filename generation
        >>> account_id, account_name = utils.get_account_info()
        >>> filename = utils.create_export_filename(
        ...     account_name,
        ...     "ec2",
        ...     "running"
        ... )

        >>> # Typical usage pattern in scripts
        >>> def main():
        ...     account_id, account_name = utils.get_account_info()
        ...     utils.log_info(f"Scanning account: {account_name}")

    Note:
        - Delegates to get_cached_account_info() to avoid duplicate STS calls
        - Uses get_boto3_client() which includes automatic retry logic
        - Falls back to UNKNOWN values on error rather than raising exceptions
    """
    account_id, account_name, _ = get_cached_account_info()
    return account_id, account_name


def print_script_banner(subtitle: str) -> tuple[str, str]:
    """
    Print a standardized export script banner and return AWS account information.

    Prints a consistent 60-character banner using the provided subtitle, then
    retrieves and returns the current AWS account ID and name. Replaces the
    per-script print_title() / print_header() functions that previously
    duplicated this logic across every exporter.

    Args:
        subtitle: The script-specific title line displayed in the banner,
                  e.g. "AWS EC2 INSTANCE EXPORT". Should be ALL CAPS with
                  no trailing "TOOL", "SCRIPT", or "EXPORT TOOL" suffix.

    Returns:
        tuple: (account_id, account_name) as returned by get_account_info().

    Example:
        >>> account_id, account_name = utils.print_script_banner("AWS EC2 INSTANCE EXPORT")
        >>> # Prints:
        >>> # ============================================================
        >>> # AWS EC2 INSTANCE EXPORT
        >>> # ============================================================
    """
    print("\n" + "=" * 60)
    print(subtitle)
    print("=" * 60)
    return get_account_info()


# =============================================================================
# DATAFRAME PREPARATION & EXPORT UTILITIES
# =============================================================================


def prepare_dataframe_for_export(
    df,
    remove_timezone: bool = True,
    fill_na: str = 'N/A',
    truncate_strings: Optional[int] = None,
    max_column_width: int = 50
):
    """
    Prepare a pandas DataFrame for Excel export by standardizing data types and values.

    This function handles common issues that prevent clean Excel exports:
    - Removes timezone information from datetime columns (Excel doesn't support timezone-aware datetimes)
    - Standardizes NaN/None values to a consistent string
    - Truncates excessively long strings to prevent Excel cell overflow
    - Ensures all data types are Excel-compatible

    Args:
        df: Input pandas DataFrame to prepare
        remove_timezone: If True, remove timezone info from datetime columns (default: True)
        fill_na: String to replace NaN/None values (default: 'N/A')
        truncate_strings: Max string length before truncation, None to disable (default: 1000)
        max_column_width: Used for documentation, doesn't affect processing (default: 50)

    Returns:
        Cleaned DataFrame ready for Excel export

    Example:
        >>> df = collect_ec2_instances()
        >>> df = utils.prepare_dataframe_for_export(df)
        >>> utils.save_dataframe_to_excel(df, filename)

    Note:
        - This function creates a copy of the input DataFrame to avoid modifying the original
        - Empty DataFrames are returned unchanged
        - The max_column_width parameter is for reference only (used by save functions)
    """
    # Import pandas here to avoid requiring it at module load time
    import pandas as pd

    # Handle empty DataFrame
    if df is None or df.empty:
        log_debug("Empty DataFrame provided to prepare_dataframe_for_export, returning as-is")
        return df if df is not None else pd.DataFrame()

    # Make a copy to avoid modifying the original
    df_clean = df.copy()

    # Remove timezone information from datetime columns
    if remove_timezone:
        try:
            # Find datetime columns with timezone information
            datetime_cols = df_clean.select_dtypes(include=['datetime64[ns, UTC]', 'datetimetz']).columns

            # Also check for object columns that might contain datetime objects
            for col in df_clean.columns:
                if df_clean[col].dtype == 'object':
                    # Sample first non-null value to check if it's a datetime
                    sample = df_clean[col].dropna().head(1)
                    if not sample.empty and hasattr(sample.iloc[0], 'tzinfo') and sample.iloc[0].tzinfo is not None:
                        datetime_cols = datetime_cols.union(pd.Index([col]))

            # Remove timezone from identified columns
            for col in datetime_cols:
                try:
                    # Try pandas datetime conversion first
                    df_clean[col] = pd.to_datetime(df_clean[col]).dt.tz_localize(None)
                    log_debug(f"Removed timezone from column: {col}")
                except Exception as e:
                    log_debug(f"Could not remove timezone from {col}: {e}")
                    # Try alternative approach for object columns
                    try:
                        df_clean[col] = df_clean[col].apply(
                            lambda x: x.replace(tzinfo=None) if hasattr(x, 'replace') and hasattr(x, 'tzinfo') else x
                        )
                    except Exception as e2:
                        log_warning(f"Failed to remove timezone from column {col}: {e2}")
        except Exception as e:
            log_warning(f"Error processing datetime columns for timezone removal: {e}")

    # Fill NaN values with standard placeholder
    try:
        df_clean = df_clean.fillna(fill_na)
        log_debug(f"Filled NaN values with '{fill_na}'")
    except Exception as e:
        log_warning(f"Error filling NaN values: {e}")

    # Truncate excessively long strings
    if truncate_strings and truncate_strings > 0:
        try:
            # Get object (string) columns
            object_cols = df_clean.select_dtypes(include=['object']).columns

            for col in object_cols:
                try:
                    # Apply truncation only to strings longer than the limit
                    df_clean[col] = df_clean[col].apply(
                        lambda x: (str(x)[:truncate_strings] + '...' if isinstance(x, str) and len(x) > truncate_strings else x)
                    )
                except Exception as e:
                    log_debug(f"Could not truncate strings in column {col}: {e}")

            log_debug(f"Truncated strings longer than {truncate_strings} characters")
        except Exception as e:
            log_warning(f"Error truncating string columns: {e}")

    log_debug(f"DataFrame preparation complete: {len(df_clean)} rows, {len(df_clean.columns)} columns")
    return df_clean


REDACTION_MASK = "***REDACTED***"

# Key names whose value is a secret. A key matches when it ENDS in one of these
# words (DBPassword, client_secret, ApiKey) so that SecretArn, TokenCount and
# PasswordPolicy are left alone.
_SENSITIVE_WORDS = (
    r"password|passwd|pwd|passphrase|secret|token|credentials?|authorization|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key"
)
_SENSITIVE_KEY_RE = re.compile(rf"[\w.\-]*(?:{_SENSITIVE_WORDS})", re.IGNORECASE)
# key (optional closing quote) separator value. The key must start at a word
# boundary that is not preceded by ':' or '/', so ARN segments such as
# ``arn:aws:secretsmanager:...:secret:name`` are never read as ``secret: name``.
# The value is a quoted string (JSON) or a run up to whitespace, comma,
# semicolon, ampersand, quote or closing bracket.
_SENSITIVE_PAIR_RE = re.compile(
    r"(?<![\w:/.\-])"
    rf"(?P<key>[\w.\-]*?(?:{_SENSITIVE_WORDS}))"
    r"(?P<q1>[\"']?)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?:(?P<qv>[\"'])(?P<v1>(?:\\.|(?!(?P=qv))[^\\])*)(?P=qv)"
    r"|(?P<v2>[^\s,;&\"'}\])]+))",
    re.IGNORECASE,
)
_REDACTION_PREFILTER = ("pass", "pwd", "secret", "token", "cred", "key", "authorization")
_NON_SECRET_VALUES = frozenset({"", "null", "none", "true", "false", "n/a", REDACTION_MASK.lower()})


def is_sensitive_key(name: object) -> bool:
    """True when a key or parameter name ends in a secret-bearing word (X-H27, C-M10)."""
    return isinstance(name, str) and _SENSITIVE_KEY_RE.fullmatch(name.strip()) is not None


def redact_sensitive_text(value: str, mask: str = REDACTION_MASK) -> str:
    """
    Mask the value of every ``key=value``, ``key: value`` and JSON
    ``"key": "value"`` pair whose key names a secret (C-M10).

    Only the value is replaced; the key, separator and quoting stay, so JSON
    remains valid JSON. ARNs, resource IDs and names are not touched because a
    key must end in a secret word and be followed by a separator.
    """
    if not isinstance(value, str) or len(value) < 5:
        return value
    low = value.lower()
    if not any(token in low for token in _REDACTION_PREFILTER):
        return value

    def _sub(m: "re.Match[str]") -> str:
        raw = m.group("v1") if m.group("qv") else m.group("v2")
        if raw.strip().lower() in _NON_SECRET_VALUES:
            return m.group(0)
        quote = m.group("qv") or ""
        return f"{m.group('key')}{m.group('q1')}{m.group('sep')}{quote}{mask}{quote}"

    return _SENSITIVE_PAIR_RE.sub(_sub, value)


def redact_frame(df, mask: str = REDACTION_MASK):
    """
    Return a copy of ``df`` with secret values masked in every text cell.

    Applied centrally by the ``save_*`` helpers so every export is covered,
    whether or not the exporter called ``sanitize_for_export`` (C-M10).
    """
    if df is None or getattr(df, "empty", True):
        return df
    import pandas as pd

    out = df.copy()
    for col in out.columns:
        series = out[col]
        if pd.api.types.is_object_dtype(series) or pd.api.types.is_string_dtype(series):
            out[col] = series.map(lambda v: redact_sensitive_text(v, mask) if isinstance(v, str) else v)
    return out


def redact_worksheet(worksheet, mask: str = REDACTION_MASK) -> int:
    """
    Mask secret values in every text cell of an openpyxl worksheet (#337).

    The worksheet counterpart of :func:`redact_frame`, for exporters that build
    a workbook by hand instead of going through the ``save_*`` helpers. Call it
    before saving, next to ``neutralize_formula_cells``.

    Returns:
        Number of cells changed.
    """
    changed = 0
    for row in worksheet.iter_rows():
        for cell in row:
            value = cell.value
            if isinstance(value, str):
                redacted = redact_sensitive_text(value, mask)
                if redacted != value:
                    cell.value = redacted
                    changed += 1
    return changed


def sanitize_for_export(
    df,
    sensitive_patterns: Optional[list[str]] = None,
    mask_string: str = '***REDACTED***'
):
    """
    Sanitize potentially sensitive data in DataFrame before export.

    This function searches for sensitive data patterns (passwords, API keys, tokens, credentials)
    in DataFrame values and masks them. Particularly useful for tag columns that may contain
    sensitive configuration data.

    Args:
        df: Input pandas DataFrame to sanitize
        sensitive_patterns: List of regex patterns to search for (default: common sensitive patterns)
        mask_string: String to replace sensitive data with (default: '***REDACTED***')

    Returns:
        Sanitized DataFrame with sensitive data masked

    Example:
        >>> df = collect_resources_with_tags()
        >>> df = utils.sanitize_for_export(df)
        >>> utils.save_dataframe_to_excel(df, filename)

    Note:
        - This function creates a copy of the input DataFrame to avoid modifying the original
        - Default patterns catch common secret formats in tags and environment variables
        - Case-insensitive pattern matching
        - Processes only string (object) columns
    """
    # Import pandas here to avoid requiring it at module load time
    import pandas as pd

    # Handle empty DataFrame
    if df is None or df.empty:
        log_debug("Empty DataFrame provided to sanitize_for_export, returning as-is")
        return df if df is not None else pd.DataFrame()

    # Make a copy to avoid modifying the original
    df_sanitized = df.copy()

    # Default: the shared key/value redactor (JSON, key=value, key: value).
    # Caller-supplied patterns keep the legacy regex behavior below.
    if sensitive_patterns is None:
        before = df_sanitized.copy()
        df_sanitized = redact_frame(df_sanitized, mask_string)
        changed = int((before != df_sanitized).to_numpy().sum()) if not before.empty else 0
        if changed:
            log_info(f"Sanitized {changed} cell(s) containing sensitive values")
        return df_sanitized

    # Compile regex patterns for efficiency
    try:
        compiled_patterns = [re.compile(pattern) for pattern in sensitive_patterns]
        log_debug(f"Compiled {len(compiled_patterns)} sensitive data patterns")
    except Exception as e:
        log_error(f"Error compiling regex patterns: {e}")
        return df_sanitized

    # Track sanitization statistics
    total_masked = 0
    columns_affected = []

    # Get object (string) columns only
    try:
        object_cols = df_sanitized.select_dtypes(include=['object']).columns

        for col in object_cols:
            col_masked = 0
            try:
                # Apply sanitization to each cell in the column
                def mask_sensitive(cell_value):
                    nonlocal col_masked
                    if not isinstance(cell_value, str):
                        return cell_value

                    # Check each pattern
                    modified = cell_value
                    for pattern in compiled_patterns:
                        matches = pattern.findall(modified)
                        if matches:
                            col_masked += len(matches)
                            # Replace sensitive data while preserving the key name
                            modified = pattern.sub(lambda m: m.group(1) + mask_string, modified)

                    return modified

                # Apply the masking function
                df_sanitized[col] = df_sanitized[col].apply(mask_sensitive)

                if col_masked > 0:
                    total_masked += col_masked
                    columns_affected.append(col)
                    log_debug(f"Masked {col_masked} sensitive values in column: {col}")

            except Exception as e:
                log_warning(f"Error sanitizing column {col}: {e}")

        # Log summary
        if total_masked > 0:
            log_info(f"Sanitized {total_masked} sensitive values across {len(columns_affected)} columns")
            log_debug(f"Affected columns: {', '.join(columns_affected)}")
        else:
            log_debug("No sensitive data patterns found in DataFrame")

    except Exception as e:
        log_error(f"Error during DataFrame sanitization: {e}")

    return df_sanitized


# =============================================================================
# PROGRESS CHECKPOINTING & RESUME CAPABILITY
# =============================================================================


class ProgressCheckpoint:
    """
    Progress checkpointing system for long-running AWS operations.

    This class allows scripts to save their progress periodically and resume
    from the last checkpoint if interrupted. Useful for large-scale exports
    across multiple regions or accounts.

    Example:
        >>> checkpoint = ProgressCheckpoint('ec2-export', total_items=100)
        >>>
        >>> for i, instance in enumerate(instances):
        >>>     # Process instance
        >>>     process_instance(instance)
        >>>
        >>>     # Save checkpoint every 10 items
        >>>     checkpoint.save(current_index=i, data={'last_instance_id': instance['InstanceId']})
        >>>
        >>> checkpoint.mark_complete()
        >>> checkpoint.cleanup()
    """

    def __init__(self, operation_name: str, total_items: Optional[int] = None, checkpoint_dir: Optional[Path] = None):
        """
        Initialize progress checkpoint.

        Args:
            operation_name: Unique name for this operation
            total_items: Total number of items to process (optional)
            checkpoint_dir: Directory to store checkpoints (default: .checkpoints/)
        """
        self.operation_name = operation_name
        self.total_items = total_items

        # Set up checkpoint directory
        if checkpoint_dir is None:
            root_dir = get_stratusscan_root()
            checkpoint_dir = root_dir / '.checkpoints'

        self.checkpoint_dir = Path(checkpoint_dir)
        self.checkpoint_dir.mkdir(exist_ok=True)
        secure_output_dir(self.checkpoint_dir)

        # Checkpoint file path — operation_name is caller-supplied, so sanitize
        # the component and confirm containment in checkpoint_dir (CWE-73).
        timestamp = datetime.datetime.now().strftime("%Y%m%d")
        safe_operation = sanitize_filename_component(operation_name)
        self.checkpoint_file = contained_path(
            self.checkpoint_dir, f"{safe_operation}_{timestamp}.json"
        )

        # Load existing checkpoint if available
        self.checkpoint_data = self._load()

        log_debug(f"Initialized checkpoint for {operation_name}")

    def _load(self) -> dict[str, Any]:
        """Load checkpoint data from file if it exists."""
        if self.checkpoint_file.exists():
            try:
                with open(self.checkpoint_file, encoding='utf-8') as f:
                    data = json.load(f)
                log_info(f"Loaded checkpoint from {self.checkpoint_file}")
                log_info(f"Previous progress: {data.get('current_index', 0)}/{self.total_items or '?'}")
                return data
            except Exception as e:
                log_warning(f"Failed to load checkpoint: {e}")
                return {}
        return {}

    def save(self, current_index: int, data: Optional[dict[str, Any]] = None):
        """
        Save current progress to checkpoint file.

        Args:
            current_index: Current position in the operation
            data: Additional data to save with checkpoint
        """
        try:
            checkpoint_data = {
                'operation_name': self.operation_name,
                'current_index': current_index,
                'total_items': self.total_items,
                'timestamp': datetime.datetime.now().isoformat(),
                'data': data or {}
            }

            with open(self.checkpoint_file, 'w', encoding='utf-8') as f:
                json.dump(checkpoint_data, f)

            # Log progress percentage if total known
            if self.total_items:
                progress_pct = (current_index / self.total_items) * 100
                log_debug(f"Checkpoint saved: {current_index}/{self.total_items} ({progress_pct:.1f}%)")
            else:
                log_debug(f"Checkpoint saved: {current_index} items processed")

        except Exception as e:
            log_warning(f"Failed to save checkpoint: {e}")

    def is_complete(self) -> bool:
        """Check if operation was previously completed."""
        return self.checkpoint_data.get('completed', False)

    def mark_complete(self):
        """Mark operation as complete."""
        try:
            self.checkpoint_data['completed'] = True
            self.checkpoint_data['completion_time'] = datetime.datetime.now().isoformat()

            with open(self.checkpoint_file, 'w', encoding='utf-8') as f:
                json.dump(self.checkpoint_data, f)

            log_success(f"Operation {self.operation_name} marked as complete")
        except Exception as e:
            log_warning(f"Failed to mark checkpoint as complete: {e}")

    def get_data(self, key: str, default: Any = None) -> Any:
        """Get value from checkpoint data."""
        return self.checkpoint_data.get('data', {}).get(key, default)

    def get_completed_count(self) -> int:
        """Get number of items already processed."""
        return self.checkpoint_data.get('current_index', 0)

    def cleanup(self):
        """Remove checkpoint file after successful completion."""
        try:
            if self.checkpoint_file.exists():
                self.checkpoint_file.unlink()
                log_info(f"Cleaned up checkpoint file: {self.checkpoint_file}")
        except Exception as e:
            log_warning(f"Failed to cleanup checkpoint: {e}")


# =============================================================================
# DRY-RUN MODE & VALIDATION
# =============================================================================


def validate_export(
    df,
    resource_type: str,
    required_columns: Optional[list[str]] = None,
    dry_run: bool = False
) -> tuple[bool, str]:
    """
    Validate DataFrame before export (supports dry-run mode).

    This function validates that a DataFrame is ready for export by checking:
    - DataFrame is not empty
    - Required columns are present
    - Estimated file size is reasonable

    Args:
        df: DataFrame to validate
        resource_type: Type of resource being exported (for logging)
        required_columns: List of columns that must be present
        dry_run: If True, only validate without actually exporting

    Returns:
        tuple: (is_valid, error_message)

    Example:
        >>> df = collect_ec2_instances(region)
        >>> is_valid, error = utils.validate_export(df, 'EC2', required_columns=['InstanceId'])
        >>> if not is_valid:
        >>>     utils.log_error(f"Validation failed: {error}")
        >>>     return
    """

    # Check if DataFrame is None or empty
    if df is None or df.empty:
        error_msg = f"No {resource_type} resources found to export"
        log_warning(error_msg)
        return False, error_msg

    # Check required columns
    if required_columns:
        missing_cols = [col for col in required_columns if col not in df.columns]
        if missing_cols:
            error_msg = f"Missing required columns: {', '.join(missing_cols)}"
            log_error(error_msg)
            return False, error_msg

    # Estimate file size
    estimated_size = _estimate_excel_size(df)
    log_info(f"Estimated export size: {format_bytes(estimated_size)}")

    # Warn if file is very large
    if estimated_size > 100 * 1024 * 1024:  # 100 MB
        log_warning(f"Large export detected ({format_bytes(estimated_size)}). Consider filtering data.")

    # Log summary
    log_info(f"Validation summary for {resource_type}:")
    log_info(f"  Rows: {len(df)}")
    log_info(f"  Columns: {len(df.columns)}")
    log_info(f"  Estimated size: {format_bytes(estimated_size)}")

    if dry_run:
        log_info("DRY-RUN MODE: Validation complete, skipping actual export")
        log_info(f"Would export {len(df)} {resource_type} resources")
        return True, "Dry-run validation passed"

    return True, "Validation passed"

# =============================================================================
# CONFIG — Configuration singleton and account-mapping utilities
# =============================================================================

# ---------------------------------------------------------------------------
# Module-level state (config singleton)
# ---------------------------------------------------------------------------

ACCOUNT_MAPPINGS: dict[str, str] = {}
CONFIG_DATA: dict[str, Any] = {}
_CONFIG_LOADED: bool = False
_CONFIG_LOCK: threading.Lock = threading.Lock()

# ---------------------------------------------------------------------------
# STS credential cache — keyed by (role_arn, region), stores (creds_dict, expiry)
# ---------------------------------------------------------------------------

_STS_CACHE: dict[tuple[str, Optional[str], Optional[str]], tuple[dict[str, str], datetime.datetime]] = {}
_STS_CACHE_LOCK: threading.Lock = threading.Lock()
_STS_CACHE_REFRESH_MARGIN: datetime.timedelta = datetime.timedelta(minutes=5)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _config_path() -> Path:
    """Return the absolute path to config.json (sibling of utils.py)."""
    return Path(__file__).parent / "config.json"


# ---------------------------------------------------------------------------
# Account ID validation
# ---------------------------------------------------------------------------


def is_valid_aws_account_id(account_id: Union[str, int]) -> bool:
    """
    Check if a string is a valid AWS account ID (12 digits).

    Args:
        account_id: The account ID to check

    Returns:
        bool: True if valid, False otherwise
    """
    pattern = re.compile(r"^\d{12}$")
    return bool(pattern.match(str(account_id)))


# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------


def load_config() -> tuple[dict[str, str], dict[str, Any]]:
    """
    Load configuration from config.json file.

    Returns:
        tuple: (ACCOUNT_MAPPINGS, CONFIG_DATA)
    """
    global ACCOUNT_MAPPINGS, CONFIG_DATA

    try:
        config_file = _config_path()

        if config_file.exists():
            with open(config_file, encoding="utf-8") as f:
                CONFIG_DATA = json.load(f)

            if "account_mappings" in CONFIG_DATA:
                ACCOUNT_MAPPINGS = CONFIG_DATA["account_mappings"]
                logging.getLogger("stratusscan.utils").debug(
                    "Loaded %d account mappings from config.json", len(ACCOUNT_MAPPINGS)
                )

            logging.getLogger("stratusscan.utils").debug("Configuration loaded successfully")
        else:
            logging.getLogger("stratusscan.utils").warning(
                "config.json not found. Using default AWS configuration."
            )

            default_config = {
                "__comment": "StratusScan Configuration - Customize this file for your environment",
                "account_mappings": {},
                "organization_name": "YOUR-ORGANIZATION",
                "default_regions": ["us-east-1", "us-west-2", "us-west-1", "eu-west-1"],
                "aws_environment": "production",
                "resource_preferences": {
                    "ec2": {
                        "default_filter": "all",
                        "include_stopped": True,
                        "default_region": "us-east-1",
                    },
                    "vpc": {
                        "default_export_type": "all",
                        "default_region": "us-east-1",
                    },
                    "compute_optimizer": {
                        "enabled": True,
                        "note": "Available in commercial AWS",
                    },
                },
                "enabled_services": {
                    "trusted_advisor": {
                        "enabled": True,
                        "note": "Available in commercial AWS",
                    },
                    "cost_explorer": {
                        "enabled": True,
                        "note": "Available in commercial AWS",
                    },
                },
            }

            try:
                with open(config_file, "w", encoding="utf-8") as f:
                    json.dump(default_config, f, indent=2)
                secure_output_file(config_file)

                msg = (
                    f"Created default config.json at {config_file}. "
                    "Please run 'python configure.py' to set your account mappings and preferences."
                )
                logging.getLogger("stratusscan.utils").info("[StratusScan] %s", msg)

                CONFIG_DATA = default_config
                ACCOUNT_MAPPINGS = {}
            except Exception as e:
                logging.getLogger("stratusscan.utils").error("Failed to create default config.json: %s", e)

    except Exception as e:
        logging.getLogger("stratusscan.utils").error("Error loading configuration: %s", e)

    return ACCOUNT_MAPPINGS, CONFIG_DATA


def check_config_file() -> list[str]:
    """
    Strictly validate ``config.json`` and return a list of problems (empty = valid).

    ``load_config()`` swallows a malformed file and carries on with empty
    settings, which is right for an interactive run but wrong for ``--dry-run``,
    whose job is to say a real run would misbehave (#327). This reads the file
    without creating or modifying it. A missing file is not a problem: a real
    run creates the default.
    """
    problems: list[str] = []
    config_file = _config_path()
    if not config_file.exists():
        return problems
    try:
        with open(config_file, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        return [f"{config_file.name} cannot be read as JSON: {e}"]
    if not isinstance(data, dict):
        return [f"{config_file.name} must contain a JSON object at the top level"]

    mappings = data.get("account_mappings", {})
    if not isinstance(mappings, dict):
        problems.append("account_mappings must be an object of account ID to name")
    regions = data.get("default_regions", [])
    if not isinstance(regions, list) or not all(isinstance(r, str) for r in regions):
        problems.append("default_regions must be a list of region names")
    else:
        bad = [r for r in regions if not is_aws_region(r)]
        if bad:
            problems.append(f"default_regions has invalid region name(s): {', '.join(bad)}")
    return problems


def get_config() -> tuple[dict[str, str], dict[str, Any]]:
    """
    Lazy-load configuration. First call loads from disk; subsequent calls return cached values.
    Thread-safe: uses _CONFIG_LOCK to prevent concurrent initialization.

    Returns:
        tuple: (ACCOUNT_MAPPINGS, CONFIG_DATA)
    """
    global _CONFIG_LOADED, ACCOUNT_MAPPINGS, CONFIG_DATA
    with _CONFIG_LOCK:
        if not _CONFIG_LOADED:
            ACCOUNT_MAPPINGS, CONFIG_DATA = load_config()
            _CONFIG_LOADED = True
    return ACCOUNT_MAPPINGS, CONFIG_DATA


# ---------------------------------------------------------------------------
# Config value accessors
# ---------------------------------------------------------------------------


def config_value(key: str, default: Any = None, section: Optional[str] = None) -> Any:
    """
    Get a value from the configuration.

    Args:
        key: Configuration key
        default: Default value if key is not found
        section: Optional section in the configuration

    Returns:
        The configuration value or default
    """
    _, cfg = get_config()
    if not cfg:
        return default

    try:
        if section:
            if section in cfg and key in cfg[section]:
                return cfg[section][key]
        else:
            if key in cfg:
                return cfg[key]
    except Exception as e:
        logging.getLogger("stratusscan.utils").warning("Error reading config value '%s': %s", key, e)

    return default


def get_resource_preference(resource_type: str, preference: str, default: Any = None) -> Any:
    """
    Get a resource-specific preference from the configuration.

    Args:
        resource_type: Type of resource (e.g., 'ec2', 'vpc')
        preference: Preference name
        default: Default value if preference is not found

    Returns:
        The preference value or default
    """
    _, cfg = get_config()
    if "resource_preferences" in cfg:
        resource_prefs = cfg["resource_preferences"]
        if resource_type in resource_prefs and preference in resource_prefs[resource_type]:
            return resource_prefs[resource_type][preference]

    return default


# ---------------------------------------------------------------------------
# Account mapping management
# ---------------------------------------------------------------------------


def add_account_mapping(account_id: str, account_name: str) -> bool:
    """
    Add a new account mapping to the configuration.

    Args:
        account_id: AWS account ID
        account_name: Account name

    Returns:
        bool: True if successful, False otherwise
    """
    if not is_valid_aws_account_id(account_id):
        logging.getLogger("stratusscan.utils").error("Invalid AWS account ID: %s", account_id)
        return False

    try:
        # Trigger lazy load outside the lock to avoid re-entrant lock deadlock
        get_config()

        config_file = _config_path()

        # Acquire lock only around file I/O to avoid deadlock with get_config()
        with _CONFIG_LOCK:
            if config_file.exists():
                with open(config_file, encoding="utf-8") as f:
                    config = json.load(f)

                if "account_mappings" not in config:
                    config["account_mappings"] = {}

                config["account_mappings"][account_id] = account_name

                # Atomic write: serialize to .tmp then os.replace for crash safety
                tmp_path = config_file.with_suffix(".json.tmp")
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(config, f, indent=2)
                os.replace(tmp_path, config_file)
                secure_output_file(config_file)

                # Update in-memory cache only after successful file write
                ACCOUNT_MAPPINGS[account_id] = account_name

                logging.getLogger("stratusscan.utils").info(
                    "Added account mapping: %s → %s", account_id, account_name
                )
                return True
            else:
                logging.getLogger("stratusscan.utils").error("config.json not found")
                return False

    except Exception as e:
        logging.getLogger("stratusscan.utils").error("Failed to add account mapping: %s", e)
        return False


def get_account_name(account_id: str, default: str = "UNKNOWN-ACCOUNT") -> str:
    """
    Get account name from account ID using configured mappings.

    Args:
        account_id: The AWS account ID
        default: Default value to return if account_id is not found in mappings

    Returns:
        str: The account name or default value
    """
    mappings, _ = get_config()
    return mappings.get(account_id, default)


def get_account_name_formatted(owner_id: str) -> str:
    """
    Get the formatted account name with ID from the owner ID.

    Args:
        owner_id: The AWS account owner ID

    Returns:
        str: Formatted as "ACCOUNT-NAME (ID)" if mapping exists, otherwise just the ID
    """
    mappings, _ = get_config()
    if owner_id in mappings:
        return f"{mappings[owner_id]} ({owner_id})"
    return owner_id


# ---------------------------------------------------------------------------
# Cross-account role management
# ---------------------------------------------------------------------------

_ROLE_ARN_RE = re.compile(
    r"^arn:(aws|aws-us-gov):iam::\d{12}:role/.+$"
)


def role_arn_matches_account(account_id: str, role_arn: str) -> bool:
    """
    True when ``role_arn`` is a well-formed role ARN naming ``account_id`` (X-H32).

    A mapping whose ARN names a different account would scan one account while
    labeling the data as another, so every mapping is checked here.
    """
    if not isinstance(role_arn, str) or not _ROLE_ARN_RE.match(role_arn):
        return False
    return role_arn.split(":")[4] == account_id


def get_cross_account_roles() -> dict[str, str]:
    """
    Return the cross_account_roles map from config (account_id → role_arn).

    Entries whose role ARN names a different account than the key are dropped
    with a warning (X-H32): a hand-edited config must not scan account B under
    account A's name.

    Returns:
        Dict[str, str]: Mapping of account_id to role ARN. Empty dict if not configured.
    """
    _, cfg = get_config()
    roles = cfg.get("cross_account_roles", {})
    result: dict[str, str] = {}
    # Filter comment keys — only return valid 12-digit account IDs
    for k, v in roles.items():
        if not is_valid_aws_account_id(k):
            continue
        if not role_arn_matches_account(k, v):
            log_warning(
                f"Ignoring cross-account role for {k}: the role ARN is malformed or "
                "names a different account"
            )
            continue
        result[k] = v
    return result


def add_cross_account_role(account_id: str, role_arn: str) -> bool:
    """
    Add or update a cross-account role mapping in config.json.

    Mirrors add_account_mapping() — atomic write (tmp + os.replace) with
    in-memory cache update after successful file write.

    Args:
        account_id: 12-digit AWS account ID of the target account.
        role_arn: IAM role ARN to assume (must match arn:(aws|aws-us-gov):iam::...).

    Returns:
        bool: True on success, False on validation failure or I/O error.
    """
    log = logging.getLogger("stratusscan.utils")

    if not is_valid_aws_account_id(account_id):
        log.error("Invalid AWS account ID: %s", _scrub_log(account_id))
        return False

    if not _ROLE_ARN_RE.match(role_arn):
        log.error(
            "Invalid role ARN format: %s — expected arn:(aws|aws-us-gov):iam::<12-digit-id>:role/<name>",
            _scrub_log(role_arn),
        )
        return False

    if not role_arn_matches_account(account_id, role_arn):
        log.error(
            "Role ARN account does not match target account %s — refusing the mapping",
            _scrub_log(account_id),
        )
        return False

    try:
        # Ensure config is loaded before acquiring lock
        get_config()

        config_file = _config_path()

        with _CONFIG_LOCK:
            if not config_file.exists():
                log.error("config.json not found — cannot add cross-account role")
                return False

            with open(config_file, encoding="utf-8") as f:
                config = json.load(f)

            if "cross_account_roles" not in config:
                config["cross_account_roles"] = {}

            config["cross_account_roles"][account_id] = role_arn

            tmp_path = config_file.with_suffix(".json.tmp")
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            os.replace(tmp_path, config_file)
            secure_output_file(config_file)

            # Update in-memory cache after successful write
            CONFIG_DATA.setdefault("cross_account_roles", {})[account_id] = role_arn

        log.info("Added cross-account role: %s → %s", _scrub_log(account_id), _scrub_log(role_arn))
        return True

    except Exception as e:
        log.error("Failed to add cross-account role: %s", e)
        return False


def remove_cross_account_role(account_id: str) -> bool:
    """
    Remove a cross-account role mapping from config.json.

    Atomic write (tmp + os.replace) with in-memory cache update.

    Args:
        account_id: 12-digit AWS account ID whose role mapping to remove.

    Returns:
        bool: True on success, False if not found or on I/O error.
    """
    log = logging.getLogger("stratusscan.utils")

    if not is_valid_aws_account_id(account_id):
        log.error("Invalid AWS account ID: %s", _scrub_log(account_id))
        return False

    try:
        get_config()

        config_file = _config_path()

        with _CONFIG_LOCK:
            if not config_file.exists():
                log.error("config.json not found — cannot remove cross-account role")
                return False

            with open(config_file, encoding="utf-8") as f:
                config = json.load(f)

            roles = config.get("cross_account_roles", {})
            if account_id not in roles:
                log.warning("No cross-account role found for account %s", _scrub_log(account_id))
                return False

            del roles[account_id]
            config["cross_account_roles"] = roles

            tmp_path = config_file.with_suffix(".json.tmp")
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            os.replace(tmp_path, config_file)
            secure_output_file(config_file)

            # Update in-memory cache
            CONFIG_DATA.get("cross_account_roles", {}).pop(account_id, None)

        log.info("Removed cross-account role for account %s", _scrub_log(account_id))
        return True

    except Exception as e:
        log.error("Failed to remove cross-account role: %s", e)
        return False


# =============================================================================
# CONCURRENCY — Concurrent region scanning and pagination utilities
# =============================================================================

# ---------------------------------------------------------------------------
# Exception
# ---------------------------------------------------------------------------


class ConcurrentScanningError(Exception):
    """Raised when concurrent scanning encounters too many errors."""
    pass


# ---------------------------------------------------------------------------
# Multi-region scanning
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Policy-denied regions (SCP explicit deny)
# ---------------------------------------------------------------------------
#
# A Control Tower region-deny SCP makes every call into a governed region fail.
# That is an org-policy boundary, not a collection fault, so the scanner keeps
# it apart from real failures. Only an EXPLICIT SCP deny qualifies: AWS words it
# "... is not authorized to perform: <action> with an explicit deny in a service
# control policy[: <policy ARN>]"
# (https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html).
# A plain AccessDenied (IAM gap, permissions boundary, resource policy, implicit
# SCP deny, ...) never carries that phrase and stays a real failure.

_SCP_EXPLICIT_DENY_PHRASE = "explicit deny in a service control policy"
# Lower-cased error codes under which services report an authorization denial.
_AUTHZ_DENIED_CODES = frozenset({
    "accessdenied",
    "accessdeniedexception",
    "unauthorizedoperation",
    "client.unauthorizedoperation",
})


def is_scp_denied_error(exc: BaseException) -> bool:
    """
    True only when ``exc`` is an authorization denial whose message states an
    explicit deny in a service control policy.

    Walks ``__cause__`` / ``__context__`` so an exporter that wraps the
    ClientError in its own exception is still classified correctly. Anything
    ambiguous (no phrase, no response, encoded EC2 authorization message) is
    NOT a policy denial and remains a real failure.
    """
    seen: set[int] = set()
    cur: Optional[BaseException] = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        response = getattr(cur, "response", None)
        if isinstance(response, dict):
            error = response.get("Error") or {}
            code = str(error.get("Code", "")).strip().lower()
            message = " ".join(str(error.get("Message", "")).lower().split())
            if code in _AUTHZ_DENIED_CODES and _SCP_EXPLICIT_DENY_PHRASE in message:
                return True
        cur = cur.__cause__ or cur.__context__
    return False


def _resolve_policy_denials(
    results: list,
    failed: list[tuple[str, str]],
    denied: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """
    Decide what to do with SCP-denied regions after a scan pass.

    If at least one region was scanned successfully, the denied regions are
    recorded in the run manifest (so the run report can list them) and
    dropped from the failure list. If NO region succeeded, nothing was actually
    inspected, so the denials are returned as ordinary failures: an exporter
    must not report a clean result for an account it could not read at all.

    Returns the failure list the caller should act on.
    """
    if not denied:
        return failed
    if not results:
        return failed + [
            (r, f"denied by SCP (no region could be scanned): {m}") for r, m in denied
        ]
    names = sorted({r for r, _ in denied})
    logging.getLogger("stratusscan.utils").warning(
        "Skipped %d region(s) denied by service control policy: %s", len(names), ", ".join(names)
    )
    _record_run_manifest("", 0, "policy_denied", None, denied_regions=names)
    return failed


def scan_regions_concurrent(
    regions: list[str],
    scan_function: Callable[[str], Any],
    max_workers: Optional[int] = None,
    show_progress: Optional[bool] = True,
    fallback_on_error: Optional[bool] = None,
    collect_failures: bool = False,
) -> Any:
    """
    Scan multiple AWS regions concurrently with automatic fallback to sequential.

    This function dramatically improves performance for multi-region exports by
    scanning regions in parallel instead of sequentially. It includes intelligent
    error handling with automatic fallback to sequential scanning if too many errors
    occur (typically due to API rate limiting).

    Args:
        regions: List of AWS regions to scan
        scan_function: Function that takes a region and returns data.
                      Function should handle its own AWS client creation.
        max_workers: Maximum concurrent workers (default: from config or 4)
        show_progress: Show progress as regions complete (default: True)
        fallback_on_error: Fallback to sequential on errors (default: from config or True)
        collect_failures: When True, also return the list of regions whose
                      scan_function raised. **Requires scan_function to raise on
                      failure** rather than swallow-and-return-empty — otherwise a
                      failed region is silently indistinguishable from an empty one
                      (the silent-data-loss bug; see Issue #233). Default False
                      preserves the legacy return type for existing callers.

    Returns:
        - When ``collect_failures`` is False (default): ``list`` of results from
          all regions (legacy behavior, unchanged).
        - When ``collect_failures`` is True: a ``(results, failed_regions)`` tuple,
          where ``failed_regions`` is a list of ``(region, error_message)`` tuples
          for regions whose scan raised. ``results`` holds only the regions that
          succeeded. Regions that raised an explicit SCP deny
          (:func:`is_scp_denied_error`) are NOT in ``failed_regions`` as long as
          at least one other region succeeded: they are logged and recorded in
          the run manifest, and the run report lists them. If no region
          succeeded they are returned as failures.

    Example:
        >>> def collect_region_instances(region):
        ...     ec2 = get_boto3_client('ec2', region_name=region)
        ...     return ec2.describe_instances()['Reservations']
        >>> results = scan_regions_concurrent(regions, collect_region_instances)
        >>> # Failure-aware form (scan_function must raise on error):
        >>> results, failed = scan_regions_concurrent(
        ...     regions, collect_region_instances, collect_failures=True)
        >>> if failed:
        ...     utils.report_collection_failures(account, "ec2", failed)

    Note:
        - Automatically loads settings from config.json (advanced_settings)
        - Falls back to sequential scanning if concurrent scanning fails
        - Each thread gets its own boto3 client (thread-safe)
    """
    # Load settings from config
    _, config = get_config()
    advanced = config.get("advanced_settings", {})
    concurrent_config = advanced.get("concurrent_scanning", {})

    if max_workers is None:
        max_workers = concurrent_config.get("max_workers", 4)

    if fallback_on_error is None:
        fallback_on_error = concurrent_config.get("fallback_on_error", True)

    if not concurrent_config.get("enabled", True):
        logging.getLogger("stratusscan.utils").info(
            "Concurrent scanning disabled in config, using sequential scanning"
        )
        return _scan_regions_sequential(
            regions, scan_function, show_progress, collect_failures=collect_failures
        )

    try:
        logging.getLogger("stratusscan.utils").info(
            "Scanning %d region(s) concurrently (max_workers=%d)", len(regions), max_workers
        )

        results = []
        failed: list[tuple[str, str]] = []
        denied: list[tuple[str, str]] = []
        completed = 0
        total = len(regions)
        error_count = 0

        if show_progress:
            logging.getLogger("stratusscan.utils").info("Scanning %d region(s) concurrently...", total)

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_region = {
                executor.submit(scan_function, region): region for region in regions
            }

            for future in as_completed(future_to_region):
                region = future_to_region[future]
                try:
                    result = future.result()
                    results.append(result)
                    completed += 1

                    if show_progress:
                        logging.getLogger("stratusscan.utils").info(
                            "[%d/%d] %s done", completed, total, region
                        )

                except Exception as e:
                    if is_scp_denied_error(e):
                        # Org policy, not a fault: no retry pressure, no failure.
                        denied.append((region, str(e)))
                        completed += 1
                        continue
                    error_count += 1
                    failed.append((region, str(e)))
                    logging.getLogger("stratusscan.utils").error("Error scanning region %s: %s", region, e)

                    if fallback_on_error and error_count >= max(2, total // 2):
                        logging.getLogger("stratusscan.utils").warning(
                            "Multiple concurrent scanning errors detected (%d errors)", error_count
                        )
                        raise ConcurrentScanningError(
                            f"Too many concurrent errors: {error_count}"
                        ) from e

                    completed += 1

        failed = _resolve_policy_denials(results, failed, denied)
        return (results, failed) if collect_failures else results

    except ConcurrentScanningError:
        if fallback_on_error:
            logging.getLogger("stratusscan.utils").warning(
                "Falling back to sequential scanning due to concurrent errors"
            )
            logging.getLogger("stratusscan.utils").warning(
                "This may indicate API rate limiting or network issues"
            )
            logging.getLogger("stratusscan.utils").warning(
                "To disable concurrent scanning, run: python advanced_settings.py"
            )
            # The sequential retry re-runs every region, so its (results, failed)
            # supersede the partial concurrent tallies above.
            return _scan_regions_sequential(
                regions, scan_function, show_progress, collect_failures=collect_failures
            )
        else:
            raise

    except Exception as e:
        if fallback_on_error:
            logging.getLogger("stratusscan.utils").error(
                "Unexpected error in concurrent scanning, falling back to sequential: %s", e
            )
            logging.getLogger("stratusscan.utils").warning(
                "To disable concurrent scanning, run: python advanced_settings.py"
            )
            return _scan_regions_sequential(
                regions, scan_function, show_progress, collect_failures=collect_failures
            )
        else:
            raise


def _scan_regions_sequential(
    regions: list[str],
    scan_function: Callable[[str], Any],
    show_progress: bool = True,
    collect_failures: bool = False,
) -> Any:
    """
    Fallback: Scan regions sequentially (one at a time).

    This is the traditional method used in all scripts.
    Used as fallback when concurrent scanning fails.

    Args:
        regions: List of AWS regions to scan
        scan_function: Function that takes a region and returns data
        show_progress: Show progress as regions complete
        collect_failures: When True, return ``(results, failed_regions)`` instead
            of just ``results``; see :func:`scan_regions_concurrent`.

    Returns:
        list, or ``(results, failed_regions)`` when ``collect_failures`` is True.
    """
    logging.getLogger("stratusscan.utils").info("Scanning %d region(s) sequentially", len(regions))

    results = []
    failed: list[tuple[str, str]] = []
    denied: list[tuple[str, str]] = []
    total = len(regions)

    for i, region in enumerate(regions, 1):
        try:
            if show_progress:
                logging.getLogger("stratusscan.utils").info("[%d/%d] Scanning %s...", i, total, region)

            result = scan_function(region)
            results.append(result)

        except Exception as e:
            if is_scp_denied_error(e):
                denied.append((region, str(e)))
                continue
            failed.append((region, str(e)))
            logging.getLogger("stratusscan.utils").error("Error scanning region %s: %s", region, e)

    failed = _resolve_policy_denials(results, failed, denied)
    return (results, failed) if collect_failures else results


def write_failure_marker(
    account_name: str,
    resource_type: str,
    failed_scopes: list,
) -> Optional[str]:
    """
    Write a ``{ACCOUNT}-{resource_type}-FAILED-{date}.txt`` marker into the output
    directory recording which scopes (regions or account-level steps) failed to
    collect.

    This is the visible signal a downstream consumer needs to tell a *failed*
    export apart from a *genuinely empty* account. Without it, a scope that errors
    is indistinguishable from a scope that legitimately has no resources — the
    silent-data-loss bug (Issue #231 / #233).

    Args:
        account_name: AWS account name (used in the filename).
        resource_type: Resource slug matching the export filename (e.g.
            ``"rds-instances"``, ``"ec2"``, ``"vpc"``).
        failed_scopes: List of ``(scope, error_message)`` tuples, where ``scope``
            is a region name or a logical collection step.

    Returns:
        Path to the marker file as a string, or ``None`` if it could not be
        written (marker-writing never masks the underlying failure).
    """
    try:
        today = get_export_date()
        marker_name = f"{account_name}-{resource_type}-FAILED-{today}.txt"
        # A second marker on the same day is kept next to the first (-v2), not
        # written over it (#328).
        base_path = get_output_filepath(marker_name)
        marker_path = unique_output_path(base_path.parent, base_path.name)
        lines = [
            f"{resource_type.upper()} EXPORT FAILED FOR ONE OR MORE SCOPES",
            f"Account: {account_name}",
            f"Timestamp: {get_log_timestamp()}",
            "",
            "The scopes below raised an error during collection. Their data is "
            "MISSING or INCOMPLETE in any exported spreadsheet. Do NOT treat a "
            "missing file/rows for these scopes as 'no resources' — re-run the export.",
            "",
        ]
        for scope, error in failed_scopes:
            lines.append(f"  - {scope}: {error}")
        marker_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        secure_output_file(marker_path)
        log_error(f"Wrote failure marker: {marker_path}")
        with _ledger_lock:
            _ledger_markers.append(str(marker_path))
        return str(marker_path)
    except Exception as e:
        # Never let marker-writing itself mask the underlying failure.
        log_error("Could not write failure marker", e)
        return None


def report_collection_failures(
    account_name: str,
    resource_type: str,
    failed_scopes: list,
) -> Optional[str]:
    """
    Log a failure summary and write a failure marker for a partially-failed export.

    Shared by exporters so a *failed* collection is never silently collapsed into
    "no resources." Does NOT ``sys.exit`` or ``print`` — deciding the process exit
    code and any user-facing message is the caller's (CLI-layer) responsibility.

    Args:
        account_name: AWS account name.
        resource_type: Resource slug matching the export filename.
        failed_scopes: List of ``(scope, error_message)`` tuples.

    Returns:
        The marker path (str) if failures were reported, else ``None`` when
        ``failed_scopes`` is empty.
    """
    if not failed_scopes:
        return None
    scopes = ", ".join(str(scope) for scope, _ in failed_scopes)
    log_error(
        f"{resource_type}: collection FAILED for {len(failed_scopes)} scope(s): "
        f"{scopes}. Exported data is INCOMPLETE."
    )
    return write_failure_marker(account_name, resource_type, failed_scopes)


# ---------------------------------------------------------------------------
# Failure ledger (#324): no failed AWS call, save or upload goes unseen
# ---------------------------------------------------------------------------
#
# Exporters catch errors in many places: @aws_error_handler(default_return=[]),
# inner ``except: log_warning`` blocks, region scans without collect_failures.
# Each of those can turn a denied call into a missing sheet with exit 0. The
# ledger is the shared safety net: every client from get_boto3_client() records
# its failed calls through botocore's ``after-call`` / ``after-call-error``
# events, whatever the exporter then does with the exception.
#
# In an exporter process (scripts/*_export.py run as the main script) the ledger
# is enforced at exit: the failed calls go into the FAILED marker and the run
# manifest, and the process exits 1. Everywhere else (tests, configure.py
# permission probes, the stratusscan.py parent) it only records.
#
# A response that means "nothing is configured here" is not a failure. Those are
# listed explicitly below, keyed as narrowly as the meaning allows. Anything not
# listed counts as a failure: a false FAILED is visible and can be tuned; a
# false OK is the outcome the North Star rules out.

# (boto3 service name, operation name) -> error codes meaning "not configured".
_LEDGER_EXPECTED_BY_OPERATION: dict[tuple[str, str], frozenset[str]] = {
    ("s3", "GetBucketPolicy"): frozenset({"NoSuchBucketPolicy"}),
    ("s3", "GetBucketPolicyStatus"): frozenset({"NoSuchBucketPolicy"}),
    ("s3", "GetBucketEncryption"): frozenset({"ServerSideEncryptionConfigurationNotFoundError"}),
    ("s3", "GetBucketLifecycleConfiguration"): frozenset({"NoSuchLifecycleConfiguration"}),
    ("s3", "GetBucketLifecycle"): frozenset({"NoSuchLifecycleConfiguration"}),
    ("s3", "GetBucketTagging"): frozenset({"NoSuchTagSet"}),
    ("s3", "GetBucketWebsite"): frozenset({"NoSuchWebsiteConfiguration"}),
    ("s3", "GetBucketCors"): frozenset({"NoSuchCORSConfiguration"}),
    ("s3", "GetBucketReplication"): frozenset({"ReplicationConfigurationNotFoundError"}),
    ("s3", "GetObjectLockConfiguration"): frozenset({"ObjectLockConfigurationNotFoundError"}),
    ("s3", "GetPublicAccessBlock"): frozenset({"NoSuchPublicAccessBlockConfiguration"}),
    ("s3", "GetBucketOwnershipControls"): frozenset({"OwnershipControlsNotFoundError"}),
    ("s3control", "GetPublicAccessBlock"): frozenset({"NoSuchPublicAccessBlockConfiguration"}),
    ("s3control", "GetAccessPointPolicy"): frozenset({"NoSuchAccessPointPolicy"}),
    ("s3control", "GetAccessPointPolicyStatus"): frozenset({"NoSuchAccessPointPolicy"}),
    # An instance launched from an AMI that was since deregistered.
    ("ec2", "DescribeImages"): frozenset({"InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"}),
    ("iam", "GetLoginProfile"): frozenset({"NoSuchEntity"}),
    ("lambda", "GetPolicy"): frozenset({"ResourceNotFoundException"}),
    ("lambda", "GetFunctionUrlConfig"): frozenset({"ResourceNotFoundException"}),
    ("ecr", "GetRepositoryPolicy"): frozenset({"RepositoryPolicyNotFoundException"}),
    ("ecr", "GetLifecyclePolicy"): frozenset({"LifecyclePolicyNotFoundException"}),
    ("efs", "DescribeFileSystemPolicy"): frozenset({"PolicyNotFound"}),
    ("efs", "DescribeBackupPolicy"): frozenset({"PolicyNotFound"}),
    ("kms", "GetKeyRotationStatus"): frozenset({"UnsupportedOperationException"}),
    ("backup", "GetBackupVaultAccessPolicy"): frozenset({"ResourceNotFoundException"}),
    ("backup", "GetBackupVaultNotifications"): frozenset({"ResourceNotFoundException"}),
    ("glacier", "GetVaultAccessPolicy"): frozenset({"ResourceNotFoundException"}),
    ("glacier", "GetVaultLock"): frozenset({"ResourceNotFoundException"}),
    ("glacier", "GetVaultNotifications"): frozenset({"ResourceNotFoundException"}),
    ("wafv2", "GetLoggingConfiguration"): frozenset({"WAFNonexistentItemException"}),
    ("cloudtrail", "GetInsightSelectors"): frozenset({"InsightNotEnabledException"}),
    ("shield", "DescribeSubscription"): frozenset({"ResourceNotFoundException"}),
    ("shield", "DescribeEmergencyContactSettings"): frozenset({"ResourceNotFoundException"}),
    ("config", "DescribeConfigurationRecorderStatus"): frozenset(
        {"NoSuchConfigurationRecorderException"}
    ),
    # Macie off in a region: the exporter's own "Not Enabled" signal (modeled error).
    ("macie2", "GetMacieSession"): frozenset({"ResourceNotFoundException"}),
    # Security Hub off in a region: the exporter's gate. Scoped to DescribeHub so
    # a real InvalidAccessException on a data call stays a failure (aws-py review).
    ("securityhub", "DescribeHub"): frozenset(
        {"InvalidAccessException", "SubscriptionRequiredException"}
    ),
    # Permission set with no inline policy / no permissions boundary.
    ("sso-admin", "GetInlinePolicyForPermissionSet"): frozenset({"ResourceNotFoundException"}),
    ("sso-admin", "GetPermissionsBoundaryForPermissionSet"): frozenset(
        {"ResourceNotFoundException"}
    ),
}

# boto3 service name -> error codes meaning "service not enabled or subscribed".
_LEDGER_EXPECTED_BY_SERVICE: dict[str, frozenset[str]] = {
    "health": frozenset({"SubscriptionRequiredException"}),
    "support": frozenset({"SubscriptionRequiredException"}),
    "compute-optimizer": frozenset({"OptInRequiredException"}),
    "organizations": frozenset({"AWSOrganizationsNotInUseException"}),
}

# (boto3 service name, error code, lower-case message phrase): a generic code
# whose message says the service is simply not turned on.
_LEDGER_EXPECTED_MESSAGES: tuple[tuple[str, str, str], ...] = (
    ("macie2", "AccessDeniedException", "macie is not enabled"),
)

_ledger_lock = threading.Lock()
_ledger_local = threading.local()
# Keyed by (scope, code) so a call that fails on every page or every resource
# is listed once, with a count.
_ledger_failures: dict[tuple[str, str], dict[str, Any]] = {}
_ledger_denied_regions: set[str] = set()
# SCP-denied calls, held until flush: (scope, region, error).
_ledger_denied_calls: list[tuple[str, str, str]] = []
# (service, region) pairs where at least one call succeeded. An SCP deny in a
# region where other calls worked is an action-level deny: data is missing, so
# it is a failure. Only a region where nothing worked is a denied region (#312).
_ledger_ok_regions: set[tuple[str, str]] = set()
_ledger_markers: list[str] = []
# The code the exporter asked to exit with, captured by the sys.exit shim.
_ledger_requested_exit: Optional[Any] = None
_ledger_account_name: Optional[str] = None
_ledger_enforced = False


@contextmanager
def suppress_failure_ledger():
    """
    Do not record AWS call failures raised inside this block (this thread only).

    For deliberate probes whose failure is an answer, not a gap (for example a
    region lookup with a fallback). Never wrap a call whose result goes into an
    export with this.
    """
    previous = getattr(_ledger_local, "suppressed", False)
    _ledger_local.suppressed = True
    try:
        yield
    finally:
        _ledger_local.suppressed = previous


def record_collection_failure(scope: str, error: str, code: str = "") -> None:
    """
    Add one failure to the ledger.

    ``scope`` names what failed (``"guardduty:ListFindings (us-east-1)"``,
    ``"save account-ec2-export.xlsx"``); ``error`` is the reason. Repeats of the
    same scope and code are counted, not listed again. Library code: records
    only, never prints or exits.
    """
    if getattr(_ledger_local, "suppressed", False):
        return
    key = (scope, code)
    with _ledger_lock:
        entry = _ledger_failures.get(key)
        if entry is None:
            _ledger_failures[key] = {"scope": scope, "code": code, "error": error, "count": 1}
        else:
            entry["count"] += 1


def get_recorded_failures() -> list[dict[str, Any]]:
    """Return a snapshot of the ledger: ``{"scope", "code", "error", "count"}`` dicts."""
    with _ledger_lock:
        return [dict(entry) for entry in _ledger_failures.values()]


def reset_failure_ledger() -> None:
    """Clear the ledger (failures, SCP-denied regions, written markers)."""
    global _ledger_account_name
    with _ledger_lock:
        _ledger_failures.clear()
        _ledger_denied_regions.clear()
        _ledger_denied_calls.clear()
        _ledger_ok_regions.clear()
        _ledger_markers.clear()
        _ledger_account_name = None


def classify_api_error(
    service: str, operation: str, code: str, message: str, alt_code: str = ""
) -> str:
    """
    Classify one failed AWS call for the ledger.

    Returns ``"denied"`` for an explicit SCP deny (listed in the run report's
    ``Regions Denied by SCP`` column, #312), ``"expected"`` for a response that
    means "not configured" or "not enabled", and ``"failure"`` for everything
    else. ``alt_code`` is the second code a query-compatible JSON service
    returns (``QueryErrorCode``); either code can match.
    """
    message_l = " ".join(str(message or "").lower().split())
    codes = [c for c in (code, alt_code) if c]
    if any(c.lower() in _AUTHZ_DENIED_CODES for c in codes) and _SCP_EXPLICIT_DENY_PHRASE in message_l:
        return "denied"
    by_op = _LEDGER_EXPECTED_BY_OPERATION.get((service, operation), frozenset())
    by_service = _LEDGER_EXPECTED_BY_SERVICE.get(service, frozenset())
    if any(c in by_op or c in by_service for c in codes):
        return "expected"
    for svc, expected_code, phrase in _LEDGER_EXPECTED_MESSAGES:
        if service == svc and expected_code in codes and phrase in message_l:
            return "expected"
    return "failure"


# A real region name ("us-east-1", "us-gov-west-1"), as opposed to an endpoint
# key such as "aws-global".
_REGION_NAME_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")


def _ledger_scope(service: str, operation: str, region: Optional[str]) -> str:
    return f"{service}:{operation} ({region or 'global'})"


@functools.lru_cache(maxsize=512)
def _service_offered_in_region(service: str, region: Optional[str]) -> bool:
    """
    True unless botocore's bundled endpoint data says ``service`` has no
    endpoint in ``region``. A service with a global (non-regional) endpoint is
    offered everywhere in its partition; Health, for example, lists only one
    region but serves every region through ``global.health``. Unknown cases
    count as offered, so a connection failure there stays a failure.
    """
    if not region:
        return True
    try:
        session = boto3.session.Session()
        partition = session.get_partition_for_region(region)
        regions = session.get_available_regions(
            service, partition_name=partition, allow_non_regional=True
        )
    except Exception:  # noqa: BLE001
        return True
    if not regions or region in regions:
        return True
    # Non-regional keys ("aws-global", "aws-us-gov-global", ...) mean one
    # endpoint for the whole partition.
    return any(not _REGION_NAME_RE.match(r) for r in regions)


def _attach_failure_ledger(client: BaseClient, service: str) -> None:
    """Register the ledger's botocore handlers on one client."""
    region = getattr(client.meta, "region_name", None)

    def _after_call(http_response=None, parsed=None, model=None, **kwargs):
        status = getattr(http_response, "status_code", 200)
        if status is None or status < 300:
            with _ledger_lock:
                _ledger_ok_regions.add((service, region or "global"))
            return
        error = (parsed or {}).get("Error", {}) if isinstance(parsed, dict) else {}
        # Classify on Code, the value ClientError and is_scp_denied_error see;
        # QueryErrorCode (query-compatible JSON services) can match too.
        code = str(error.get("Code") or status)
        alt_code = str(error.get("QueryErrorCode") or "")
        message = str(error.get("Message") or "")
        operation = getattr(model, "name", "") or str(kwargs.get("event_name", "")).split(".")[-1]
        _ledger_record_api_error(service, operation, region, code, message, alt_code)

    def _after_call_error(exception=None, **kwargs):
        operation = str(kwargs.get("event_name", "")).split(".")[-1]
        if exception is not None:
            # aws_error_handler must not record this a second time.
            with contextlib.suppress(AttributeError):
                exception._stratusscan_ledger_seen = True
        # Only a failed connection (DNS, refused) to a service with no endpoint
        # in this region is "not offered". A timeout means the host exists.
        if isinstance(exception, EndpointConnectionError) and not isinstance(
            exception, ConnectTimeoutError
        ) and not _service_offered_in_region(service, region):
            return
        code = type(exception).__name__ if exception is not None else "Error"
        _ledger_record_api_error(service, operation, region, code, str(exception))

    client.meta.events.register("after-call", _after_call)
    client.meta.events.register("after-call-error", _after_call_error)


def _ledger_record_api_error(
    service: str,
    operation: str,
    region: Optional[str],
    code: str,
    message: str,
    alt_code: str = "",
) -> None:
    if getattr(_ledger_local, "suppressed", False):
        return
    kind = classify_api_error(service, operation, code, message, alt_code)
    if kind == "expected":
        return
    scope = _ledger_scope(service, operation, region)
    error = f"{code}: {message}".strip()
    if kind == "denied":
        # Decided at flush: denied region, or action-level deny (a failure).
        with _ledger_lock:
            _ledger_denied_calls.append((scope, f"{service}|{region or 'global'}", error))
        return
    record_collection_failure(scope, error, code)


def _note_export_account(account_name: str) -> None:
    """Remember the account name of the current export, for the exit-time marker."""
    global _ledger_account_name
    if account_name:
        _ledger_account_name = account_name


def _is_exporter_process() -> bool:
    """True when the main script is ``scripts/<name>_export.py`` of this checkout."""
    try:
        main = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0] else None
    except (OSError, ValueError):
        return False
    if main is None or not main.name.endswith("_export.py"):
        return False
    return main.parent == Path(__file__).resolve().parent / "scripts"


def enable_failure_ledger_enforcement() -> None:
    """
    Enforce the ledger at process exit. Called by :func:`setup_logging` in
    exporter processes; registers the exit hook once.
    """
    global _ledger_enforced
    if _ledger_enforced:
        return
    _ledger_enforced = True
    import atexit

    # Record the code the exporter exits with, so the exit hook keeps a
    # non-zero one (10/11 are menu navigation) instead of replacing it with 1.
    original_exit = sys.exit

    def _exit_shim(code: Any = None) -> None:
        global _ledger_requested_exit
        _ledger_requested_exit = code
        original_exit(code)

    sys.exit = _exit_shim
    atexit.register(_enforce_failure_ledger)


def _ledger_marker_account() -> str:
    account = os.environ.get("STRATUSSCAN_ACCOUNT_NAME", "").strip() or _ledger_account_name
    if not account and _account_info_cache is not None:
        account = _account_info_cache[1]
    return sanitize_filename_component(account or "UNKNOWN-ACCOUNT")


def _ledger_resource_slug() -> str:
    stem = Path(sys.argv[0]).stem if sys.argv and sys.argv[0] else "export"
    if stem.endswith("_export"):
        stem = stem[: -len("_export")]
    return stem.replace("_", "-") or "export"


def _deliver_failure_markers() -> None:
    """
    Deliver every FAILED marker this process wrote (to S3 with ``--output s3``,
    else left in ``output/``) and list it in the run manifest, so a failed
    exporter's marker reaches the same place as its workbook (#328). Runs after
    the ledger has finished extending the marker. Never raises.
    """
    with _ledger_lock:
        markers = list(_ledger_markers)
        _ledger_markers.clear()
    for path in markers:
        try:
            if not os.path.exists(path):
                continue
            final = deliver_output(path)
            _record_run_manifest(path, 0, "marker", final, files=[final])
        except Exception as e:  # noqa: BLE001
            log_error(f"Could not deliver failure marker {path}", e)


def flush_failure_ledger() -> bool:
    """
    Write what the ledger holds: a ``policy_denied`` manifest record for
    SCP-denied regions, and, when any failure was recorded, the FAILED marker
    (extending one this process already wrote) plus a ``failed`` manifest
    record. Clears what it wrote. Returns True when failures were written.
    """
    with _ledger_lock:
        denied_calls = list(_ledger_denied_calls)
        ok_regions = {f"{svc}|{reg}" for svc, reg in _ledger_ok_regions}
        _ledger_denied_calls.clear()
    # An SCP deny where other calls on that service and region worked denied
    # one action, not the region: that sheet is missing, so it is a failure.
    for scope, key, error in denied_calls:
        if key in ok_regions:
            record_collection_failure(scope, f"{error} (action denied by SCP)", "SCPDenied")
        else:
            with _ledger_lock:
                _ledger_denied_regions.add(key.split("|", 1)[1])
    with _ledger_lock:
        failures = [dict(entry) for entry in _ledger_failures.values()]
        denied = sorted(_ledger_denied_regions)
        markers = list(_ledger_markers)
        _ledger_failures.clear()
        _ledger_denied_regions.clear()

    resource = _ledger_resource_slug()
    if denied:
        _record_run_manifest(resource, 0, "policy_denied", None, denied_regions=denied)
    if not failures:
        _deliver_failure_markers()
        return False

    scopes = []
    for entry in failures:
        suffix = f" (x{entry['count']})" if entry["count"] > 1 else ""
        scopes.append((entry["scope"], f"{entry['error']}{suffix}"))

    log_error(
        f"{resource}: {len(failures)} AWS call(s) or step(s) FAILED. "
        "Exported data is INCOMPLETE."
    )
    appended = False
    if markers:
        try:
            lines = ["", "AWS CALLS AND STEPS THAT FAILED IN THIS RUN:"]
            lines += [f"  - {scope}: {error}" for scope, error in scopes]
            with open(markers[-1], "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            appended = True
        except OSError as e:
            log_error("Could not extend failure marker", e)
    if not appended:
        write_failure_marker(_ledger_marker_account(), resource, scopes)
    # Markers first, so the "failed" record stays the last line of the manifest.
    _deliver_failure_markers()
    _record_run_manifest(
        resource, 0, "failed", None,
        failures=[f"{scope}: {error}" for scope, error in scopes],
    )
    return True


def _enforce_failure_ledger() -> None:
    """
    Exit hook for exporter processes: flush the ledger and, if anything failed,
    end the process with exit code 1.

    ``atexit`` handlers cannot change the exit status with ``sys.exit``, so this
    flushes logging and stdio and calls ``os._exit(1)``. When the exporter
    itself asked for a non-zero code (``sys.exit(1)``, or 10/11 for menu
    navigation), the marker and manifest are still written and that code is
    kept.
    """
    try:
        failed = flush_failure_ledger()
    except Exception as e:  # noqa: BLE001
        logging.getLogger("stratusscan").error("Failure ledger flush failed: %s", e)
        failed = True
    if not failed:
        return
    requested = _ledger_requested_exit
    if requested not in (None, 0):
        return
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass
    logging.shutdown()
    os._exit(1)


# ---------------------------------------------------------------------------
# Pagination helpers
# ---------------------------------------------------------------------------


def paginate_with_progress(
    client,
    operation: str,
    operation_label: str = "resources",
    **kwargs,
):
    """
    Paginate AWS API calls with progress tracking (Phase 4B optimization).

    This generator function provides visibility into pagination progress for
    large datasets. Particularly useful for accounts with 1000+ resources.

    Args:
        client: Boto3 client
        operation: API operation name (e.g., 'describe_instances')
        operation_label: User-friendly label for logging (e.g., 'EC2 instances')
        **kwargs: Arguments to pass to paginate()

    Yields:
        Pages from the paginator

    Example:
        >>> ec2 = get_boto3_client('ec2', region_name='us-east-1')
        >>> for page in paginate_with_progress(ec2, 'describe_instances', 'EC2 instances'):
        ...     process(page['Reservations'])
    """
    _, config = get_config()
    advanced = config.get("advanced_settings", {})
    progress_config = advanced.get("progress_display", {})
    show_pagination = progress_config.get("show_pagination_progress", False)

    paginator = client.get_paginator(operation)
    logging.getLogger("stratusscan.utils").debug("Streaming %s pages...", operation_label)

    page_num = 0
    for page in paginator.paginate(**kwargs):
        page_num += 1
        if show_pagination:
            logging.getLogger("stratusscan.utils").debug(
                "Processing page %d of %s", page_num, operation_label
            )
        yield page

    logging.getLogger("stratusscan.utils").info("Processed %d page(s) of %s", page_num, operation_label)


# Continuation-token member names, lower-cased, as botocore models spell them.
_PAGE_TOKEN_NAMES = frozenset({
    "nexttoken", "marker", "nextmarker", "continuationtoken", "nextcontinuationtoken",
    "paginationtoken", "nextpagetoken", "nextrecordname", "nextpagemarker",
})


def iter_pages(client, operation: str, **kwargs):
    """
    Yield every response page of a list/describe operation (#330).

    Uses botocore's paginator when one exists (``client.can_paginate``).
    Otherwise follows the operation's own continuation token, with the token
    member names read from the botocore service model, so an operation with no
    shipped paginator is still read to the end rather than stopping at page one.
    Errors propagate to the caller; nothing is swallowed here.

    Example:
        >>> for page in iter_pages(client, 'list_trails'):
        ...     rows.extend(page.get('Trails', []))
    """
    if client.can_paginate(operation):
        yield from client.get_paginator(operation).paginate(**kwargs)
        return

    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[operation])
    in_names = {m.lower(): m for m in (model.input_shape.members if model.input_shape else {})}
    out_names = {m.lower(): m for m in (model.output_shape.members if model.output_shape else {})}
    in_token = next((in_names[n] for n in in_names if n in _PAGE_TOKEN_NAMES), None)
    out_candidates = [out_names[n] for n in out_names if n in _PAGE_TOKEN_NAMES]
    # Prefer the "Next..." member over an echoed request token (e.g. Marker).
    out_token = next((m for m in out_candidates if m.lower().startswith("next")), None) or (
        out_candidates[0] if out_candidates else None
    )
    method = getattr(client, operation)
    if not in_token or not out_token:
        # No continuation token in the model: the single call is the whole result.
        yield method(**kwargs)
        return

    params = dict(kwargs)
    while True:
        page = method(**params)
        yield page
        token = page.get(out_token)
        if "IsTruncated" in out_names and not page.get("IsTruncated"):
            return
        if not token or token == params.get(in_token):
            return
        params[in_token] = token


COVERAGE_SHEET_NAME = "Coverage Notes"


def coverage_notes_frame(notes: list[tuple[str, str]]):
    """
    Build the "Coverage Notes" sheet: one row per deliberate cap, filter or
    sampling rule, stated whether or not it was reached (#330). Each note is
    ``(item, what was and was not collected)``.
    """
    import pandas as pd

    return pd.DataFrame(
        [{"Item": item, "Coverage": text} for item, text in notes],
        columns=["Item", "Coverage"],
    )


def with_coverage_notes(sheets: dict[str, Any], notes: list[tuple[str, str]]) -> dict[str, Any]:
    """
    Return ``sheets`` plus the "Coverage Notes" sheet, for
    ``save_multiple_dataframes_to_excel``. Every exporter that keeps a cap,
    filter or sample calls this on every run, so the workbook always says what
    it covers. The save helper does not count this sheet as exported data.
    """
    out = dict(sheets)
    out[COVERAGE_SHEET_NAME] = coverage_notes_frame(notes)
    return out


def build_dataframe_in_batches(
    data: list[dict],
    batch_size: int = 1000,
):
    """
    Build DataFrame from large data lists in batches for memory efficiency (Phase 4B).

    For datasets with 10,000+ resources, building DataFrames in batches reduces
    memory spikes and improves performance.

    Args:
        data: List of dictionaries (resource data)
        batch_size: Number of rows per batch (default: 1000)

    Returns:
        DataFrame with all data

    Example:
        >>> resources = [{'id': i, 'name': f'resource-{i}'} for i in range(10000)]
        >>> df = build_dataframe_in_batches(resources, batch_size=1000)

    Note:
        - Small datasets (<= batch_size) are processed normally
        - Large datasets are split into batches, converted separately, then concatenated
        - Reduces peak memory usage by 20-30% for large exports
    """
    import pandas as pd
    if len(data) <= batch_size:
        return pd.DataFrame(data)

    batches = []
    for i in range(0, len(data), batch_size):
        batch = data[i : i + batch_size]
        batches.append(pd.DataFrame(batch))
        logging.getLogger("stratusscan.utils").debug(
            "Created batch %d (%d rows)", i // batch_size + 1, len(batch)
        )

    logging.getLogger("stratusscan.utils").debug("Concatenating %d batches...", len(batches))
    return pd.concat(batches, ignore_index=True)


# =============================================================================
# AWS_CLIENT — FIPS-aware boto3 client factory and partition/region utilities
# =============================================================================

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_REGIONS = ["us-east-1", "us-west-2", "us-west-1", "eu-west-1"]
_GOVCLOUD_DEFAULT_REGIONS = ["us-gov-west-1", "us-gov-east-1"]
_AWS_PARTITION = "aws"

# ---------------------------------------------------------------------------
# Account info cache (session-level, thread-safe)
# ---------------------------------------------------------------------------

_account_info_cache: Optional[tuple[str, str, str]] = None
_account_info_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Environment / automation helpers
# ---------------------------------------------------------------------------


def is_auto_run() -> bool:
    """
    Check if StratusScan is running in non-interactive automation mode.

    Returns:
        bool: True if STRATUSSCAN_AUTO_RUN environment variable is set to 1/true/yes
    """
    return os.environ.get("STRATUSSCAN_AUTO_RUN", "").lower() in ("1", "true", "yes")


def get_auto_regions() -> Optional[list[str]]:
    """
    Get the list of regions from the STRATUSSCAN_REGIONS environment variable.

    Returns:
        Optional[List[str]]: List of region strings, or None if not set
    """
    val = os.environ.get("STRATUSSCAN_REGIONS", "")
    return [r.strip() for r in val.split(",") if r.strip()] if val else None


def parse_script_args(
    script_description: str,
    extra_arguments: Optional[Callable[["argparse.ArgumentParser"], None]] = None,
) -> "argparse.Namespace":
    """
    Parse standard CLI arguments for an exporter script.

    Must be called at the top of each exporter script (after ``import utils``)
    to populate the module-level ``_SCRIPT_ARGS`` store.  Subsequent calls to
    ``prompt_region_selection()``, ``prompt_for_confirmation()``,
    ``get_aws_session()``, and ``create_export_filename()`` read from this
    store automatically — no per-script wiring required.

    Uses ``parse_known_args()`` so that pytest's own argv does not cause
    errors when test files import exporter modules.

    Args:
        script_description: One-line description shown in ``--help`` output.
        extra_arguments: Optional callback that adds the exporter's own flags
            to the same parser, so one parse accepts shared and private flags
            together. An exporter must not run a second ``parse_args()``: that
            rejects the shared flags with exit 2 (#327).

    Returns:
        argparse.Namespace with attributes:
            region, regions, all_regions, profile, output_dir, yes (plus any
            flags ``extra_arguments`` added)
    """
    import argparse  # lazy import — keeps argparse out of the global namespace

    global _SCRIPT_ARGS

    parser = argparse.ArgumentParser(description=script_description)

    region_group = parser.add_mutually_exclusive_group()
    region_group.add_argument(
        "--region",
        help="Single AWS region to scan (e.g. us-east-1)",
    )
    region_group.add_argument(
        "--regions",
        help="Comma-separated list of AWS regions to scan (e.g. us-east-1,us-west-2)",
    )
    region_group.add_argument(
        "--all-regions",
        action="store_true",
        dest="all_regions",
        help="Scan all available regions for the detected partition",
    )

    parser.add_argument(
        "--profile",
        help="AWS named profile to use for authentication",
    )
    parser.add_argument(
        "--output-dir",
        default="output",
        dest="output_dir",
        help="Output directory for exported files (default: output/)",
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Skip confirmation prompts (non-interactive mode)",
    )

    if extra_arguments is not None:
        extra_arguments(parser)

    args, _ = parser.parse_known_args()
    _SCRIPT_ARGS = args
    return args


# ---------------------------------------------------------------------------
# Region validation
# ---------------------------------------------------------------------------


def is_aws_region(region: str) -> bool:
    """
    Check if a region is a valid AWS region.

    Args:
        region: AWS region name

    Returns:
        bool: True if valid AWS region, False otherwise
    """
    # Pattern supports: us-east-1, us-gov-west-1, ap-southeast-2, etc.
    # Digit is limited to [1-9] (no AWS region uses 0 or multi-digit numbers).
    pattern = r"^[a-z]{2}(-gov)?-[a-z]+-[1-9]$"
    return bool(re.match(pattern, region)) or region in _DEFAULT_REGIONS


def validate_aws_region(region: str) -> bool:
    """
    Validate that a region is a valid AWS region and provide helpful error if not.

    .. deprecated::
        Use :func:`is_aws_region` for pure validation.  ``validate_aws_region``
        couples validation with error logging; prefer calling ``is_aws_region``
        and logging at the call site instead.

    Args:
        region: AWS region name

    Returns:
        bool: True if valid, False otherwise
    """
    warnings.warn(
        "validate_aws_region() is deprecated; use is_aws_region() instead.",
        DeprecationWarning,
        stacklevel=2,
    )
    if region == "all":
        return True

    if not is_aws_region(region):
        logging.getLogger("stratusscan.utils").error("Invalid AWS region: %s", region)
        logging.getLogger("stratusscan.utils").error(
            "Valid AWS regions include: us-east-1, us-west-1, us-west-2, eu-west-1, ap-southeast-1"
        )
        return False

    return True


def get_aws_regions() -> list[str]:
    """
    Get list of default AWS regions for the current partition.
    Partition-aware: Returns GovCloud regions when in GovCloud, Commercial otherwise.

    Returns:
        list: List of AWS region names
    """
    partition = detect_partition()
    return get_partition_regions(partition)


# ---------------------------------------------------------------------------
# Partition detection
# ---------------------------------------------------------------------------


def _selected_profile(profile_name: Optional[str] = None) -> Optional[str]:
    """Resolve the named profile: explicit arg, ``--profile``, then env (#327).

    ``STRATUSSCAN_PROFILE`` is how ``stratusscan.py --profile X`` reaches every
    exporter subprocess and every client built in-process. It is passed to
    ``boto3.Session(profile_name=...)``, which sets the session's ``profile``
    config variable explicitly (boto3 docs: Session constructor).
    """
    if profile_name:
        return profile_name
    if _SCRIPT_ARGS is not None and getattr(_SCRIPT_ARGS, "profile", None):
        return _SCRIPT_ARGS.profile
    return os.environ.get("STRATUSSCAN_PROFILE", "").strip() or None


def _base_session(
    region_name: Optional[str] = None, profile_name: Optional[str] = None
) -> boto3.Session:
    """The one place a credential-carrying session is built from the profile.

    ``detect_partition()``, the STS caller session and ``get_aws_session()`` all
    come through here, so the partition decision and the clients that follow it
    can never read different credentials (#327). It never assumes a role.
    """
    return boto3.Session(region_name=region_name, profile_name=_selected_profile(profile_name))


def child_env_with_selection(env: Optional[dict] = None) -> dict:
    """Return ``env`` (default: a copy of ``os.environ``) carrying the profile and
    output directory this process was started with, for a child to inherit (#327).

    Every child launch (menu, Smart Scan, bundles, headless runs, org-scan) goes
    through this so ``--profile`` / ``--output-dir`` are never silently dropped.
    """
    out = dict(os.environ) if env is None else env
    profile = _selected_profile()
    if profile:
        out["STRATUSSCAN_PROFILE"] = profile
    custom_dir = _custom_output_dir()
    if custom_dir:
        # Absolute: the child may run from a different CWD.
        out["STRATUSSCAN_OUTPUT_DIR"] = str(Path(custom_dir).resolve())
    return out


def detect_partition(region_name: Optional[str] = None) -> str:
    """
    Detect AWS partition from region or credentials.

    Args:
        region_name: Optional region to check

    Returns:
        str: 'aws' or 'aws-us-gov'
    """
    if region_name:
        if region_name.startswith(("us-gov-", "us-gov")):
            return "aws-us-gov"
        return "aws"

    try:
        # Same profile source as every client (#327); never assumes a role, so
        # this cannot recurse into _assume_role_cached.
        session = _base_session()

        region = session.region_name or "us-east-1"
        if region.startswith("us-gov"):
            return "aws-us-gov"

        # Only reached for a non-GovCloud region, where FIPS is not forced.
        sts = session.client("sts")
        arn = sts.get_caller_identity()["Arn"]
        if "aws-us-gov" in arn:
            return "aws-us-gov"

        return "aws"
    except Exception as e:
        logging.getLogger("stratusscan.utils").warning(
            "Could not detect partition: %s, assuming commercial AWS", e
        )
        return "aws"


# ---------------------------------------------------------------------------
# Session and client factory
# ---------------------------------------------------------------------------


def _assume_role_cached(
    role_arn: str,
    region_name: Optional[str] = None,
    profile_name: Optional[str] = None,
) -> dict[str, str]:
    """
    Assume an IAM role via STS and return temporary credentials, using an
    in-memory cache keyed by (role_arn, region_name, profile).  Credentials are
    refreshed automatically when within 5 minutes of expiry.

    Args:
        role_arn: Full IAM role ARN to assume.
        region_name: AWS region for the STS call (None = default).
        profile_name: Named profile for the caller session.

    Returns:
        Dict with keys: AccessKeyId, SecretAccessKey, SessionToken.

    Raises:
        ValueError: If the role ARN partition mismatches the detected partition.
        botocore.exceptions.ClientError: On STS API errors (after retries).
    """
    log = logging.getLogger("stratusscan.utils")
    # Profile is part of the key: the same role assumed from two caller
    # profiles must not share cached credentials.
    profile = _selected_profile(profile_name)
    cache_key: tuple[str, Optional[str], Optional[str]] = (role_arn, region_name, profile)

    # Validate partition alignment before any STS call
    arn_partition = role_arn.split(":")[1] if role_arn.startswith("arn:") else ""
    caller_partition = detect_partition(region_name)
    if arn_partition and arn_partition != caller_partition:
        raise ValueError(
            f"Role ARN partition '{arn_partition}' does not match detected partition "
            f"'{caller_partition}' for region '{region_name}'. Use a "
            f"{'arn:aws-us-gov:' if caller_partition == 'aws-us-gov' else 'arn:aws:'} "
            f"role ARN for this environment."
        )

    now = datetime.datetime.now(tz=datetime.timezone.utc)

    with _STS_CACHE_LOCK:
        if cache_key in _STS_CACHE:
            creds, expiry = _STS_CACHE[cache_key]
            if now < expiry - _STS_CACHE_REFRESH_MARGIN:
                log.debug("STS cache hit for role %s", role_arn)
                return creds

        # Extract account_id from ARN for session name
        try:
            account_id = role_arn.split(":")[4]
        except IndexError:
            account_id = "unknown"

        session_name = f"stratusscan-{account_id}"[:64]

        # Build caller session (uses profile / env creds, not the assumed role)
        caller_session = _base_session(region_name, profile)

        # FIPS for GovCloud STS — must be set on the botocore Config, not as a
        # client() kwarg (boto3 rejects it there). The effective region falls
        # back to the profile's, exactly as get_boto3_client() does, so STS
        # enforcement matches every other client (#327).
        sts_region = region_name or caller_session.region_name
        sts_config = None
        if isinstance(sts_region, str) and sts_region.startswith("us-gov-"):
            sts_config = Config(use_fips_endpoint=True)

        sts_client = caller_session.client("sts", config=sts_config)

        # Assume role with exponential backoff for ThrottlingException
        max_attempts = 5
        for attempt in range(max_attempts):
            try:
                response = sts_client.assume_role(
                    RoleArn=role_arn,
                    RoleSessionName=session_name,
                    DurationSeconds=3600,
                )
                break
            except botocore.exceptions.ClientError as exc:
                error_code = exc.response.get("Error", {}).get("Code", "")
                if error_code in ("Throttling", "ThrottlingException") and attempt < max_attempts - 1:
                    backoff = (2 ** attempt) * 0.5
                    log.warning(
                        "STS assume_role throttled (attempt %d/%d); retrying in %.1fs",
                        attempt + 1,
                        max_attempts,
                        backoff,
                    )
                    time.sleep(backoff)
                else:
                    raise

        raw = response["Credentials"]
        creds = {
            "AccessKeyId": raw["AccessKeyId"],
            "SecretAccessKey": raw["SecretAccessKey"],
            "SessionToken": raw["SessionToken"],
        }
        expiry = raw["Expiration"]
        # Expiration may already be timezone-aware
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=datetime.timezone.utc)

        _STS_CACHE[cache_key] = (creds, expiry)
        log.info("Assumed role %s (expires %s)", role_arn, expiry.isoformat())
        return creds


def get_aws_session(
    region_name: Optional[str] = None,
    profile_name: Optional[str] = None,
    role_arn: Optional[str] = None,
) -> boto3.Session:
    """
    Create a boto3 session for the specified region.

    When ``role_arn`` is provided the caller's default session is used to call
    STS ``AssumeRole`` and a new session is built from the resulting temporary
    credentials.  A thread-safe cache avoids redundant STS calls; credentials
    are refreshed automatically within 5 minutes of expiry.

    Partition validation: raises ``ValueError`` if the role ARN partition does
    not match the partition implied by ``region_name`` (e.g., passing an
    ``arn:aws-us-gov:`` ARN in a commercial region or vice versa).

    Profile resolution order (when role_arn is None):
      1. ``profile_name`` argument (explicit caller override)
      2. ``_SCRIPT_ARGS.profile`` set by ``parse_script_args()``
      2b. ``STRATUSSCAN_PROFILE`` env var (set by ``stratusscan.py --profile``)
      3. boto3 default (AWS_PROFILE env var, ~/.aws/config default)

    Args:
        region_name: AWS region (None = default from config)
        profile_name: AWS named profile (None = use CLI arg or boto3 default)
        role_arn: IAM role ARN to assume for cross-account access (optional)

    Returns:
        boto3.Session: Configured session

    Raises:
        ValueError: If role_arn partition mismatches the detected partition.
    """
    # Env var fallback: allows org-scan subprocess launches to inject a role
    # without modifying any exporter script.
    if role_arn is None:
        env_role = os.environ.get("STRATUSSCAN_ROLE_ARN", "").strip()
        if env_role:
            role_arn = env_role
            logging.getLogger("stratusscan.utils").debug(
                "STRATUSSCAN_ROLE_ARN env var active: %s", role_arn
            )

    if role_arn:
        creds = _assume_role_cached(role_arn, region_name=region_name, profile_name=profile_name)
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region_name,
        )

    return _base_session(region_name, profile_name)


def get_boto3_client(
    service: str,
    region_name: Optional[str] = None,
    role_arn: Optional[str] = None,
    **kwargs,
) -> BaseClient:
    """
    Create boto3 client with standard configuration including retries.

    Automatically injects ``use_fips_endpoint=True`` for GovCloud regions
    (``us-gov-west-1``, ``us-gov-east-1``). This is a security-critical property
    that must survive any refactoring.

    When ``role_arn`` is provided, credentials are obtained via STS
    ``AssumeRole`` (with caching) before creating the client.

    Args:
        service: AWS service name (e.g., 'ec2', 'iam', 's3')
        region_name: AWS region name (optional)
        role_arn: IAM role ARN for cross-account access (optional)
        **kwargs: Additional arguments to pass to client creation

    Returns:
        boto3.client: Configured boto3 client with retry logic
    """
    sdk_config = config_value("aws_sdk_config", default={})

    retry_config = sdk_config.get("retries", {"max_attempts": 10, "mode": "adaptive"})
    connect_timeout = sdk_config.get("connect_timeout", 10)
    read_timeout = sdk_config.get("read_timeout", 60)

    config_kwargs: dict[str, Any] = {
        "retries": retry_config,
        "connect_timeout": connect_timeout,
        "read_timeout": read_timeout,
    }

    # FIPS injection — GovCloud requires FIPS endpoints. This belongs on the
    # botocore Config, NOT as a client() kwarg (boto3 rejects it there). A
    # caller may still override via kwargs["use_fips_endpoint"].
    # With no explicit region, fall back to the session's region (profile/env)
    # so a GovCloud default region still gets FIPS.
    session = get_aws_session(region_name, role_arn=role_arn)
    effective_region = region_name or getattr(session, "region_name", None)
    fips_override = kwargs.pop("use_fips_endpoint", None)
    if fips_override is not None:
        config_kwargs["use_fips_endpoint"] = fips_override
    elif isinstance(effective_region, str) and effective_region.startswith("us-gov-"):
        config_kwargs["use_fips_endpoint"] = True

    config = Config(**config_kwargs)

    client = session.client(service, config=config, **kwargs)
    # Every failed call on this client is recorded, whatever the caller does
    # with the exception (#324).
    _attach_failure_ledger(client, service)
    return client


# ---------------------------------------------------------------------------
# ARN utilities
# ---------------------------------------------------------------------------


def build_arn(
    service: str,
    resource: str,
    region: Optional[str] = None,
    account_id: Optional[str] = None,
    partition: Optional[str] = None,
) -> str:
    """
    Build ARN with automatic partition detection.

    Args:
        service: AWS service name
        resource: Resource identifier
        region: AWS region (optional, empty string for global services)
        account_id: AWS account ID (optional, auto-detected if not provided)
        partition: AWS partition (optional, auto-detected if not provided)

    Returns:
        str: Properly formatted AWS ARN
    """
    if not partition:
        partition = detect_partition(region)

    if not account_id:
        try:
            sts = get_boto3_client("sts")
            account_id = sts.get_caller_identity()["Account"]
        except Exception:
            account_id = ""

    if region is None:
        region = ""

    return f"arn:{partition}:{service}:{region}:{account_id}:{resource}"


# ---------------------------------------------------------------------------
# Service availability
# ---------------------------------------------------------------------------


#: Services with no GovCloud (``aws-us-gov``) endpoint. Also read by
#: tools/build_policies.py to leave their actions out of the GovCloud policies.
GOVCLOUD_UNAVAILABLE_SERVICES = frozenset({
    "ce",
    "globalaccelerator",
    "trustedadvisor",
    "cost-optimization-hub",
    "appstream",
    "chime",
    "sumerian",
    "gamelift",
    "robomaker",
    # Not offered in GovCloud per AWS Capabilities by Region (09.2026)
    "apprunner",
    "appsync",
    "cloudfront",
    # Agreement API endpoint exists only in us-east-1
    "marketplace-agreement",
})


def is_service_available_in_partition(service: str, partition: str = "aws") -> bool:
    """
    Check if an AWS service is available in the specified partition.

    Args:
        service: AWS service name (e.g., 'ec2', 'iam', 's3')
        partition: AWS partition ('aws' or 'aws-us-gov')

    Also returns False when config.json disables the service
    (``enabled_services.<service>.enabled = false``), so exporters that gate on
    this call skip it (#331).

    Returns:
        bool: True if service is available in partition, False otherwise
    """
    if not is_service_enabled(service):
        logging.getLogger("stratusscan.utils").warning(
            "Service %s is disabled in config.json (%s); skipping",
            service,
            get_service_disability_reason(service),
        )
        return False

    govcloud_unavailable = GOVCLOUD_UNAVAILABLE_SERVICES

    govcloud_limited = {
        "marketplace",
        "organizations",
    }

    if partition == "aws-us-gov":
        if service.lower() in govcloud_unavailable:
            logging.getLogger("stratusscan.utils").debug(
                "Service %s is not available in AWS GovCloud", service
            )
            return False
        if service.lower() in govcloud_limited:
            logging.getLogger("stratusscan.utils").debug(
                "Service %s has limited functionality in AWS GovCloud", service
            )

    return True


#: Config-key spellings that differ from the service name exporters pass to
#: ``is_service_available_in_partition`` (compared after normalization).
_SERVICE_KEY_ALIASES = {"costexplorer": "ce"}


def _normalize_service_key(name: str) -> str:
    key = str(name).lower().replace("_", "").replace("-", "").replace(" ", "")
    return _SERVICE_KEY_ALIASES.get(key, key)


def _service_config_entry(service_name: str) -> Optional[dict]:
    """Return the config entry for a service, or None.

    ``enabled_services`` is the documented key (config-template.json, README).
    ``disabled_services`` is read for backward compatibility with configs
    written for the earlier, undocumented key; a service listed there is
    disabled unless its entry says ``"enabled": true``.
    """
    _, cfg = get_config()
    wanted = _normalize_service_key(service_name)
    for section, default_enabled in (("enabled_services", True), ("disabled_services", False)):
        entries = cfg.get(section)
        if not isinstance(entries, dict):
            continue
        for key, entry in entries.items():
            if _normalize_service_key(key) != wanted:
                continue
            entry = entry if isinstance(entry, dict) else {}
            return {
                "enabled": bool(entry.get("enabled", default_enabled)),
                "reason": entry.get("reason") or entry.get("note") or "Disabled in config.json",
            }
    return None


def is_service_enabled(service_name: str) -> bool:
    """
    Check if a service is enabled in config.json.

    Reads ``enabled_services`` (documented) and, for backward compatibility,
    ``disabled_services``. A service with no entry is enabled. Key matching
    ignores case, ``_`` and ``-`` (``trusted_advisor`` matches ``trustedadvisor``).

    Args:
        service_name: Name of the AWS service

    Returns:
        bool: True if enabled, False if disabled
    """
    entry = _service_config_entry(service_name)
    return True if entry is None else entry["enabled"]


def get_service_disability_reason(service_name: str) -> Optional[str]:
    """
    Get the reason why a service is disabled in config.json.

    Args:
        service_name: Name of the AWS service

    Returns:
        str: Reason for disability or None if service is enabled
    """
    entry = _service_config_entry(service_name)
    if entry is None or entry["enabled"]:
        return None
    return entry["reason"]


# ---------------------------------------------------------------------------
# Region helpers
# ---------------------------------------------------------------------------


class RegionEnumerationError(RuntimeError):
    """The list of regions to scan could not be read (``ec2:DescribeRegions`` failed)."""


def get_partition_regions(partition: str = "aws", all_regions: bool = False) -> list[str]:
    """
    Get available regions for a specific AWS partition.

    Args:
        partition: AWS partition ('aws' or 'aws-us-gov')
        all_regions: If True, query EC2 for all regions; if False, return default subset

    Returns:
        list: List of region names for the partition

    Raises:
        RegionEnumerationError: ``all_regions`` was requested and
            ``ec2:DescribeRegions`` failed. The failure is recorded in the
            failure ledger (#324, #326). A hard-coded shortlist is never
            substituted: a partial scan must not look like a full one.
    """
    if partition == "aws-us-gov":
        return list(_GOVCLOUD_DEFAULT_REGIONS)
    elif partition == "aws":
        if all_regions:
            try:
                ec2 = get_boto3_client("ec2", region_name="us-east-1")
                # The call is recorded below under a scope that names the
                # consequence, so the client's generic record is suppressed.
                with suppress_failure_ledger():
                    response = ec2.describe_regions(AllRegions=True)
                regions = [
                    r["RegionName"]
                    for r in response["Regions"]
                    if r.get("OptInStatus") != "not-opted-in"
                ]
                return sorted(regions)
            except Exception as e:
                record_collection_failure(
                    "all-regions scan scope (ec2:DescribeRegions, partition aws)",
                    f"could not list regions: {e}",
                    "RegionEnumerationFailed",
                )
                raise RegionEnumerationError(
                    f"Could not list the regions of partition 'aws' (ec2:DescribeRegions failed: {e}). "
                    "Pass explicit regions (--regions or STRATUSSCAN_REGIONS) or fix access."
                ) from e
        else:
            return list(_DEFAULT_REGIONS)
    else:
        logging.getLogger("stratusscan.utils").error(
            "Unknown partition '%s' — cannot determine valid regions; returning commercial defaults",
            partition,
        )
        return list(_DEFAULT_REGIONS)


def get_partition_default_region(partition: Optional[str] = None) -> str:
    """
    Get the default region for a specific AWS partition.

    Args:
        partition: AWS partition ('aws' or 'aws-us-gov')
                  If not provided, auto-detects from current credentials

    Returns:
        str: Default region for the partition
    """
    if partition is None:
        partition = detect_partition()

    if partition == "aws-us-gov":
        return "us-gov-west-1"
    else:
        return "us-east-1"


# Endpoint Region for APIs that are global (or have one control-plane endpoint)
# in the Commercial partition. Every other service is reached through its own
# per-Region endpoints and must not appear here. Sources (AWS General Reference
# endpoint pages, read 12.23.2026):
#   ce, budgets, cost-optimization-hub, savingsplans
#       .../general/latest/gr/billing.html
#   support          .../general/latest/gr/awssupport.html
#   route53          .../general/latest/gr/r53.html ("specify us-east-1")
#   shield           .../general/latest/gr/shield.html
#   organizations    .../general/latest/gr/ao.html (global endpoint in us-east-1)
#   globalaccelerator  Global Accelerator API Reference, Welcome ("you must specify
#                      the US West (Oregon) Region")
#   networkmanager   .../general/latest/gr/network_manager.html
#   wafv2-cloudfront WAF CLOUDFRONT scope is served from us-east-1
#   cloudfront       global; SDK signs in us-east-1
# Home-Region services (IAM Identity Center, Control Tower) are NOT here: their
# Region is discovered from AWS, see the exporters. Health is discovered too, see
# get_health_endpoint_region().
_GLOBAL_ENDPOINT_REGION_COMMERCIAL: dict[str, str] = {
    "ce": "us-east-1",
    "budgets": "us-east-1",
    "cost-optimization-hub": "us-east-1",
    "savingsplans": "us-east-1",
    "support": "us-east-1",
    "route53": "us-east-1",
    "shield": "us-east-1",
    "organizations": "us-east-1",
    "cloudfront": "us-east-1",
    "wafv2-cloudfront": "us-east-1",
    "globalaccelerator": "us-west-2",
    "networkmanager": "us-west-2",
}

# GovCloud has one control-plane Region for these. Verified: Organizations
# (organizations/latest/userguide/region-support.html: endpoint in GovCloud
# (US-West)), Route 53 (gr/r53.html: route53.us-gov.amazonaws.com, both GovCloud
# Regions), Network Manager (gr/network_manager.html: routed through
# us-gov-west-1), Health (govcloud-us/.../govcloud-health.html). Not individually
# verified for GovCloud: budgets, savingsplans, shield, support, ce,
# cost-optimization-hub; they keep the partition default Region as before.


def get_global_endpoint_region(service: str, partition: Optional[str] = None) -> str:
    """
    Region to call a global / single-endpoint API through, for the partition.

    The one place these Regions live. An unknown service raises rather than
    defaulting, so a new global service cannot quietly inherit a guess.

    Args:
        service: Key from ``_GLOBAL_ENDPOINT_REGION_COMMERCIAL`` (usually the
            boto3 service name).
        partition: ``'aws'`` or ``'aws-us-gov'``; detected when omitted.

    Raises:
        ValueError: ``service`` has no documented global endpoint Region.
    """
    if service not in _GLOBAL_ENDPOINT_REGION_COMMERCIAL:
        raise ValueError(
            f"No documented global endpoint Region for service '{service}'. "
            "Add it to utils._GLOBAL_ENDPOINT_REGION_COMMERCIAL with its source."
        )
    if partition is None:
        partition = detect_partition()
    if partition == "aws-us-gov":
        return "us-gov-west-1"
    return _GLOBAL_ENDPOINT_REGION_COMMERCIAL[service]


#: The global Health endpoint; its CNAME names the active regional endpoint
#: (Health User Guide, health-api.html "Choosing endpoints").
_HEALTH_GLOBAL_HOST = "global.health.amazonaws.com"
_HEALTH_ACTIVE_RE = re.compile(r"^health\.([a-z0-9-]+)\.amazonaws\.com\.?$")


def get_health_endpoint_region(partition: Optional[str] = None) -> tuple[str, Optional[str]]:
    """
    Region for the AWS Health API, discovered rather than assumed.

    Commercial: Health runs active-passive in us-east-1 / us-east-2 and the
    global endpoint's DNS name resolves to the active one (Health User Guide,
    health-api.html). The canonical name of ``global.health.amazonaws.com`` is
    read and the Region parsed from it. GovCloud: a single regional endpoint in
    us-gov-west-1 (GovCloud User Guide, govcloud-health.html), no lookup.

    Returns:
        ``(region, note)``. ``note`` is None when the Region was discovered
        (or fixed by the partition); otherwise it says why the documented
        default active Region (us-east-1) was used, for the Coverage Notes sheet.
    """
    if partition is None:
        partition = detect_partition()
    if partition == "aws-us-gov":
        return "us-gov-west-1", None
    try:
        infos = socket.getaddrinfo(
            _HEALTH_GLOBAL_HOST, 443, proto=socket.IPPROTO_TCP, flags=socket.AI_CANONNAME
        )
        canon = infos[0][3] if infos else ""
        match = _HEALTH_ACTIVE_RE.match(canon)
        if match:
            return match.group(1), None
        reason = f"DNS name '{canon or 'none'}' did not name a Health regional endpoint"
    except OSError as exc:
        reason = f"DNS lookup of {_HEALTH_GLOBAL_HOST} failed: {exc}"
    return "us-east-1", (
        f"Active Health endpoint Region could not be discovered ({reason}); "
        "used us-east-1, the documented default active endpoint. Data from the "
        "passive endpoint (us-east-2) can lag the active one."
    )


def get_default_regions(partition: Optional[str] = None) -> list[str]:
    """
    Get the default AWS regions, always inside one partition.

    The configured ``default_regions`` are filtered to the caller's partition
    (the ``partition`` argument, else the detected one). When none of them
    belong to it, for example the commercial template config used in
    GovCloud, the partition's own defaults are returned instead (#326).

    Args:
        partition: Optional partition ('aws' or 'aws-us-gov'); detected when omitted

    Returns:
        list: List of default AWS region names
    """
    if not partition:
        partition = detect_partition()

    _, cfg = get_config()
    config_regions = cfg.get("default_regions") or []
    in_partition = [
        r for r in config_regions if isinstance(r, str) and detect_partition(r) == partition
    ]
    if in_partition:
        return in_partition
    return get_partition_regions(partition)


def get_partition_default_regions(partition: Optional[str] = None) -> list[str]:
    """
    Get the default AWS regions (alias for get_default_regions for consistency).

    .. deprecated::
        Use :func:`get_default_regions` directly — this function is a redundant alias.

    Args:
        partition: Optional partition to filter regions ('aws' or 'aws-us-gov')

    Returns:
        list: List of default AWS region names
    """
    warnings.warn(
        "get_partition_default_regions() is deprecated; use get_default_regions() instead.",
        DeprecationWarning,
        stacklevel=2,
    )
    return get_default_regions(partition)


# ---------------------------------------------------------------------------
# Credential and region access validation
# ---------------------------------------------------------------------------


def validate_aws_credentials() -> tuple[bool, Optional[str], Optional[str]]:
    """
    Validate AWS credentials.

    Returns:
        tuple: (is_valid, account_id, error_message)
    """
    try:
        sts = get_boto3_client("sts")
        response = sts.get_caller_identity()
        account_id = response["Account"]
        return True, account_id, None
    except Exception as e:
        return False, None, str(e)


def check_aws_region_access(region: str) -> bool:
    """
    Check if a specific AWS region is accessible.

    Args:
        region: AWS region name

    Returns:
        bool: True if accessible, False otherwise
    """
    if not is_aws_region(region):
        return False

    try:
        ec2 = get_boto3_client("ec2", region_name=region)
        ec2.describe_regions(RegionNames=[region])
        return True
    except Exception as e:
        logging.getLogger("stratusscan.utils").warning("Cannot access region %s: %s", region, e)
        return False


def get_available_aws_regions() -> list[str]:
    """
    Get list of AWS regions that are currently accessible.
    Partition-aware: Returns GovCloud regions when in GovCloud, Commercial otherwise.

    Returns:
        list: List of accessible AWS region names
    """
    partition = detect_partition()
    partition_regions = get_partition_regions(partition)

    available_regions = []

    for region in partition_regions:
        if check_aws_region_access(region):
            available_regions.append(region)
        else:
            logging.getLogger("stratusscan.utils").warning("AWS region %s is not accessible", region)

    return available_regions


def is_aws_commercial_environment() -> bool:
    """
    Check if we're currently running in an AWS Commercial environment.

    Returns:
        bool: True if in AWS Commercial, False otherwise
    """
    try:
        sts = get_boto3_client("sts")
        caller_arn = sts.get_caller_identity()["Arn"]
        partition = caller_arn.split(":")[1]
        return partition == "aws"
    except Exception:
        return True


# ---------------------------------------------------------------------------
# Cached account info (Phase 4B optimization)
# ---------------------------------------------------------------------------


def get_cached_account_info() -> tuple[str, str, str]:
    """
    Get AWS account info with session-level caching (Phase 4B optimization).

    Returns:
        tuple: (account_id, account_name, partition)

    Note:
        - Cached in _account_info_cache (module-level) only on successful STS call.
          A transient first-call failure returns default values without poisoning
          the cache, so the next call will retry the STS lookup.
        - Thread-safe: _account_info_lock guards both the read and write paths.
        - Uses get_boto3_client() which includes automatic retry logic.
    """
    global _account_info_cache

    if _account_info_cache is not None:
        return _account_info_cache

    with _account_info_lock:
        if _account_info_cache is not None:
            return _account_info_cache

        try:
            sts = get_boto3_client("sts")
            account_id = sts.get_caller_identity()["Account"]
            account_name = get_account_name(account_id, default=f"AWS-ACCOUNT-{account_id}")
            partition = detect_partition()

            _account_info_cache = (account_id, account_name, partition)
            logging.getLogger("stratusscan.utils").debug(
                "Cached account info: %s (%s) in partition %s",
                account_name,
                account_id,
                partition,
            )
            return _account_info_cache

        except Exception as e:
            logging.getLogger("stratusscan.utils").error("Failed to get account information: %s", e)
            logging.getLogger("stratusscan.utils").warning("Using default account values")
            return "UNKNOWN", "UNKNOWN-ACCOUNT", "aws"


# =============================================================================
# COST — Cost estimation utilities
# =============================================================================

if TYPE_CHECKING:
    # argparse is imported lazily inside parse_script_args() to keep it out of
    # the runtime namespace; declare it here so the "argparse.Namespace"
    # forward-reference annotations resolve for type checkers and linters.
    import argparse

# Path to the reference/ directory (sibling of utils.py)
_REFERENCE_DIR = Path(__file__).parent / "reference"


# =============================================================================
# PRICING FEED ACCESS (Issue #297)
# =============================================================================


def _pricing_settings() -> dict[str, Any]:
    """
    Read the ``pricing`` block of advanced settings, with defaults for gaps.

    Defaults live in ``pricing_feed`` so the module is usable without a
    config.json at all -- a fresh CloudShell session has none until the wizard
    runs.
    """
    import pricing_feed

    defaults = {
        "live_feed_enabled": pricing_feed.DEFAULT_LIVE_FEED_ENABLED,
        "cache_ttl_hours": pricing_feed.DEFAULT_CACHE_TTL_HOURS,
        "max_feed_bytes": pricing_feed.DEFAULT_MAX_FEED_BYTES,
        "timeout_seconds": pricing_feed.DEFAULT_TIMEOUT_SECONDS,
        "max_seconds": pricing_feed.DEFAULT_MAX_SECONDS,
    }
    try:
        configured = config_value("pricing", {}, section="advanced_settings") or {}
        if isinstance(configured, dict):
            defaults.update({k: v for k, v in configured.items() if k in defaults})
    except Exception as exc:  # noqa: BLE001 - settings must never block an export
        logging.getLogger("stratusscan.utils").warning(
            "Could not read pricing advanced settings (%s) - using defaults", exc
        )

    # Environment override, for air-gapped runs, CI, and any context where
    # reaching a public endpoint is not acceptable and editing config.json is
    # not convenient. The env var wins over config.json deliberately: it is the
    # lever an operator reaches for when a network call must not happen.
    override = os.environ.get("STRATUSSCAN_PRICING_LIVE_FEED")
    if override is not None:
        defaults["live_feed_enabled"] = override.strip().lower() not in (
            "0",
            "false",
            "no",
            "off",
            "",
        )
    return defaults


# ---------------------------------------------------------------------------
# Cost Explorer utilization / coverage queries (Issue #285)
# ---------------------------------------------------------------------------

# Cost Explorer bills every paginated API request ($0.01 each -- AWS Cost
# Management user guide, bcm-lite-cost-explorer.html "Considerations"), so the
# Savings Plans / Reserved Instances utilization queries are opt-in.
CE_UTILIZATION_ENV_VAR = "STRATUSSCAN_CE_UTILIZATION"
CE_UTILIZATION_DEFAULT_ENABLED = False
CE_UTILIZATION_DEFAULT_LOOKBACK_MONTHS = 12
# GetSavingsPlansUtilization/-Details/-Coverage: "The Start date must be within
# 13 months" (Cost Explorer API reference). The window ends on the 1st of the
# current month, so 12 complete months is the most that always satisfies it.
CE_UTILIZATION_MAX_LOOKBACK_MONTHS = 12
CE_REQUEST_COST_USD = 0.01
CE_REQUEST_COST_SOURCE = (
    "https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-cost-explorer.html"
)


def cost_explorer_utilization_settings() -> dict[str, Any]:
    """
    Resolve whether the paid Cost Explorer utilization queries may run.

    Reads ``advanced_settings.cost_explorer`` from config.json, then applies
    the ``STRATUSSCAN_CE_UTILIZATION`` environment override (env wins, as with
    the pricing feed override). Never raises: a malformed setting falls back to
    the default (disabled), because the default is the no-charge choice.

    Returns:
        dict with ``enabled`` (bool), ``lookback_months`` (int, 1..12) and
        ``source`` (str: where ``enabled`` came from).
    """
    enabled = CE_UTILIZATION_DEFAULT_ENABLED
    months = CE_UTILIZATION_DEFAULT_LOOKBACK_MONTHS
    source = "default (disabled)"
    try:
        configured = config_value("cost_explorer", {}, section="advanced_settings") or {}
        if isinstance(configured, dict):
            if isinstance(configured.get("utilization_enabled"), bool):
                enabled = configured["utilization_enabled"]
                source = "config.json (advanced_settings.cost_explorer.utilization_enabled)"
            raw_months = configured.get("lookback_months")
            if raw_months is not None:
                try:
                    candidate = int(raw_months)
                    if 1 <= candidate <= CE_UTILIZATION_MAX_LOOKBACK_MONTHS:
                        months = candidate
                except (TypeError, ValueError):
                    pass
    except Exception as exc:  # noqa: BLE001 - settings must never block an export
        logging.getLogger("stratusscan.utils").warning(
            "Could not read cost_explorer advanced settings (%s) - using defaults", exc
        )

    override = os.environ.get(CE_UTILIZATION_ENV_VAR)
    if override is not None and override.strip() != "":
        enabled = override.strip().lower() in ("1", "true", "yes", "on")
        source = f"environment variable {CE_UTILIZATION_ENV_VAR}={override.strip()}"

    return {"enabled": enabled, "lookback_months": months, "source": source}


# Distinct, stated outcomes for a Cost Explorer query. "AWS returned nothing",
# "we never asked" and "the lookup failed" are different facts and must never
# collapse into a blank sheet.
CE_STATUS_DATA = "DATA RETURNED"
CE_STATUS_NO_DATA = "NO DATA (AWS returned no records)"
CE_STATUS_UNAVAILABLE = "NO DATA (AWS: DataUnavailableException)"
CE_STATUS_DISABLED = "NOT QUERIED (Cost Explorer queries disabled)"
CE_STATUS_GOVCLOUD = "NOT QUERIED (Cost Explorer unavailable in aws-us-gov)"
CE_STATUS_FAILED = "LOOKUP FAILED"

# Error codes that mean "this identity may not call Cost Explorer".
_CE_ACCESS_DENIED_CODES = ("AccessDeniedException", "AccessDenied", "UnauthorizedOperation")


def is_cost_explorer_access_denied(exc: BaseException) -> bool:
    """True when ``exc`` is an AWS error meaning the identity may not call this action."""
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return False
    return str((response.get("Error", {}) or {}).get("Code", "")) in _CE_ACCESS_DENIED_CODES


def classify_cost_explorer_error(exc: BaseException) -> tuple[str, str, bool]:
    """
    Map a Cost Explorer exception to ``(status, detail, is_failure)``.

    ``DataUnavailableException`` is a documented Cost Explorer error ("The
    requested data is unavailable") and is reported as its own no-data state,
    not a failure. Everything else is a failed lookup.
    """
    code = ""
    message = str(exc)
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        err = response.get("Error", {}) or {}
        code = str(err.get("Code", "") or "")
        message = str(err.get("Message", "") or message)
    if code == "DataUnavailableException":
        return CE_STATUS_UNAVAILABLE, f"AWS: {message}", False
    if code in _CE_ACCESS_DENIED_CODES:
        return (
            CE_STATUS_FAILED,
            f"{code}: {message}. The identity lacks this Cost Explorer read "
            "action (see policies/); grant it or disable the Cost Explorer queries.",
            True,
        )
    label = code or type(exc).__name__
    return CE_STATUS_FAILED, f"{label}: {message}", True


def cost_explorer_enable_hint() -> str:
    """One-line instruction for turning the Cost Explorer queries on."""
    return (
        "Enable with 'python advanced_settings.py' -> Configure Cost Explorer "
        "Queries (setting advanced_settings.cost_explorer.utilization_enabled), "
        f"or for one run: {CE_UTILIZATION_ENV_VAR}=1 python <script>. "
        f"Cost Explorer charges ${CE_REQUEST_COST_USD:.2f} per paginated API request."
    )


def cost_explorer_month_window(
    lookback_months: int, today: Optional[datetime.date] = None
) -> list[tuple[str, str]]:
    """
    Return ``[(start, end), ...]`` for the last ``lookback_months`` complete months.

    ``end`` is the 1st of the following month: Cost Explorer's ``TimePeriod.End``
    is exclusive (API reference, GetReservationUtilization / DateInterval).
    The current, partial month is excluded. Oldest month first.
    """
    today = today or datetime.date.today()
    months = max(1, min(int(lookback_months), CE_UTILIZATION_MAX_LOOKBACK_MONTHS))
    year, month = today.year, today.month
    periods: list[tuple[str, str]] = []
    for _ in range(months):
        end = datetime.date(year, month, 1)
        month -= 1
        if month == 0:
            month, year = 12, year - 1
        start = datetime.date(year, month, 1)
        periods.append((start.isoformat(), end.isoformat()))
    periods.reverse()
    return periods


def get_pricing_data(
    offer_code: str, region: Optional[str] = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Return ``(records, provenance)`` for one AWS offer code.

    The one pricing entry point for exporters. Serves the live AWS Price List
    Bulk feed when it is reachable, a version-keyed local cache when it is
    fresh, and the bundled ``reference/`` snapshot otherwise -- all through a
    single code path, so the three differ only in what ``provenance`` reports.

    No value returned here is derived. Every rate came from a feed row, in the
    live case and the bundled case alike, because both are produced by the same
    extractor (see ``pricing_feed.extract_ec2_records`` and
    ``tools/refresh_pricing.py``).

    A fetch failure of any kind -- no egress, blocked DNS, proxy denial,
    timeout, oversized feed -- is not an error. It falls back, records the
    reason in provenance, and the export proceeds.

    Args:
        offer_code: AWS offer code, e.g. ``"AmazonEC2"``.
        region: The Region being scanned. Only that Region's feed file is
            fetched live (each is ~200-300 MB for EC2); the bundled fallback
            carries every Region. Omitted, the legacy default pair is fetched.

    Returns:
        ``(records, provenance)``. ``records`` is empty only when the bundled
        snapshot is also unreadable; provenance then reports
        ``source='unavailable'``. Callers must not read an empty map as
        "nothing costs anything".
    """
    import pricing_feed

    settings = _pricing_settings()
    try:
        return pricing_feed.get_pricing(
            offer_code,
            live_feed_enabled=bool(settings["live_feed_enabled"]),
            cache_ttl_hours=float(settings["cache_ttl_hours"]),
            max_feed_bytes=int(settings["max_feed_bytes"]),
            timeout_seconds=float(settings["timeout_seconds"]),
            max_seconds=float(settings["max_seconds"]),
            regions=(region,) if region else None,
        )
    except Exception as exc:  # noqa: BLE001 - pricing must never sink an export
        logging.getLogger("stratusscan.utils").warning(
            "Pricing lookup for %s failed entirely: %s", offer_code, exc
        )
        return {}, {
            "source": pricing_feed.SOURCE_UNAVAILABLE,
            "fallback_reason": "pricing lookup raised",
        }


_STALE_WARNED: set[str] = set()


def pricing_provenance_note(provenance: dict[str, Any]) -> str:
    """
    Render a provenance block as one phrase for a workbook's ``Cost Note``.

    Names the source and snapshot date (``MM.DD.YYYY``). A bundled snapshot
    older than 60 days (#323) carries a stale warning in the phrase, and the
    warning is logged once per snapshot per run. Old prices are still shown,
    never passed off as current.
    """
    import pricing_feed

    provenance = provenance or {}
    warning = pricing_feed.stale_warning(provenance)
    if warning:
        key = f"{provenance.get('dataset') or provenance.get('offer_code') or ''}:{warning}"
        if key not in _STALE_WARNED:
            _STALE_WARNED.add(key)
            log_warning(warning)
    return pricing_feed.provenance_note(provenance)


def bundled_flat_pricing(dataset: str, region: str) -> tuple[dict[str, float], dict[str, Any]]:
    """
    One Region's rates from a flat bundled price file (EBS, NAT, S3, EFS, FSx, ...).

    Only the scanned Region's own rows are returned. A Region with no row gives
    ``{}`` -- never another Region's or partition's rate (#323). Pair with
    :func:`pricing_cost_note` for the workbook note.
    """
    import pricing_feed

    return pricing_feed.flat_region_rates(dataset, region)


def bundled_record_pricing(
    dataset: str, region: str
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """
    One Region's price block per instance type from a bundled records file.

    ``{type: block}`` holds only the types the AWS price feed prices in that
    Region. Pair with :func:`pricing_cost_note`.
    """
    import pricing_feed

    return pricing_feed.record_region_pricing(dataset, region)


def pricing_cost_note(provenance: dict[str, Any]) -> str:
    """
    The ``Cost Note`` for an estimate from one Region's rows.

    Says which Region was priced, the source and snapshot date, the stale
    warning when it applies, and outright that no price was produced when the
    Region has no feed rows. Logs the stale warning once per run.
    """
    import pricing_feed

    pricing_provenance_note(provenance)  # logs the stale warning once
    return pricing_feed.region_cost_note(provenance or {})


_INSTANCE_SPECS_LOCK = threading.Lock()
_INSTANCE_SPECS_CACHE: Optional[dict[str, dict[str, Any]]] = None


def load_instance_type_specs() -> dict[str, dict[str, Any]]:
    """
    Load static per-instance-type hardware specs from reference/ec2-pricing.json.

    Returns a ``{instance_type: {'vcpu': int|None, 'memory_gib': float|None,
    'architecture': str|None}}`` map. These values are partition-independent —
    an ``m5.xlarge`` has the same vCPU and memory count in GovCloud as in
    commercial — so unlike the pricing blocks this map needs no region argument.

    ``vcpu`` here is the true vCPU count (threads), not physical cores. Callers
    must prefer this over ``CpuOptions.CoreCount`` from a describe-instances
    response, which reports physical cores and under-reports by the SMT factor
    on most instance families (see Issue #259).

    The result is cached; the reference file does not change at runtime. Any
    I/O or parse error yields an empty map, leaving callers to fall back to
    ``ec2:DescribeInstanceTypes``.

    Returns:
        Dict mapping instance type → spec dict. Empty on error.
    """
    global _INSTANCE_SPECS_CACHE

    with _INSTANCE_SPECS_LOCK:
        if _INSTANCE_SPECS_CACHE is not None:
            return _INSTANCE_SPECS_CACHE

        specs: dict[str, dict[str, Any]] = {}
        json_path = _REFERENCE_DIR / "ec2-pricing.json"
        try:
            with json_path.open(encoding="utf-8") as fh:
                data = json.load(fh)
            for instance_type, record in data.get("records", {}).items():
                specs[instance_type] = {
                    "vcpu": record.get("vcpu"),
                    "memory_gib": record.get("memory_gib"),
                    "architecture": record.get("architecture"),
                }
        except FileNotFoundError:
            logging.getLogger("stratusscan.utils").warning(
                "Instance spec reference not found: %s — falling back to describe_instance_types",
                json_path,
            )
        except Exception as exc:  # noqa: BLE001
            logging.getLogger("stratusscan.utils").warning(
                "Error reading instance spec reference %s: %s — falling back to "
                "describe_instance_types",
                json_path,
                exc,
            )

        _INSTANCE_SPECS_CACHE = specs
        return specs


# =============================================================================
# EXCEL SIZE ESTIMATION
# =============================================================================


def _estimate_excel_size(df) -> int:
    """
    Estimate Excel file size for a DataFrame.

    Args:
        df: pandas DataFrame

    Returns:
        int: Estimated file size in bytes
    """
    # Rough estimation: 100 bytes per cell + overhead
    num_cells = len(df) * len(df.columns)
    base_size = num_cells * 100

    # Add overhead for Excel formatting
    overhead = base_size * 0.2

    return int(base_size + overhead)


# =============================================================================
# COST ESTIMATION UTILITIES
# =============================================================================


def estimate_s3_monthly_cost(
    total_size_gb: float,
    storage_class: str = "STANDARD",
    requests_per_month: Optional[int] = None,
    region: str = "us-east-1",
) -> dict[str, Any]:
    """
    Estimate monthly storage cost for S3 from the AWS price feed snapshot.

    The rate is the first-tier USD/GB-month row the AWS Price List feed
    publishes for ``region`` and ``storage_class`` (``reference/s3-pricing.json``).
    A class or Region with no row yields ``None`` costs and says why in
    ``note``; there is no fallback rate (#323).

    Request charges and the Intelligent-Tiering monitoring fee are not priced:
    they are different feed rows no bundled file carries, so they are reported
    as ``None`` rather than estimated from a remembered rate.

    Args:
        total_size_gb: Total storage size in GB.
        storage_class: S3 storage class key ('STANDARD', 'GLACIER', ...).
        requests_per_month: Accepted for compatibility; requests are not priced.
        region: Region whose rate applies. Defaults to ``us-east-1``; callers
            pricing a bucket must pass the bucket's Region.

    Returns:
        dict with ``storage_cost``, ``request_cost``, ``monitoring_cost`` and
        ``total`` (``None`` when no rate exists), ``storage_class``, ``region``
        and ``note`` (source and snapshot date, or why nothing was priced).
    """
    rates, provenance = bundled_flat_pricing("s3", region)
    rate = rates.get(storage_class)
    note = pricing_cost_note(provenance)

    if rate is None:
        reason = (
            f"Not estimated: no AWS price feed row for S3 {storage_class} in {region}"
        )
        result: dict[str, Any] = {
            "storage_cost": None,
            "request_cost": None,
            "monitoring_cost": None,
            "total": None,
            "storage_class": storage_class,
            "region": region,
            "note": f"{reason} ({note})",
        }
    else:
        storage_cost = round(total_size_gb * rate, 2)
        result = {
            "storage_cost": storage_cost,
            "request_cost": None,
            "monitoring_cost": None,
            "total": storage_cost,
            "storage_class": storage_class,
            "region": region,
            "note": (
                f"Storage only; requests, monitoring and data transfer are not priced. {note}"
            ),
        }

    logging.getLogger("stratusscan.utils").debug(
        "S3 cost estimate for %.1fGB (%s, %s): %s",
        total_size_gb,
        storage_class,
        region,
        result["total"],
    )
    return result


def calculate_nat_gateway_monthly_cost(
    hours_per_month: int = 730,
    data_processed_gb: float = 0.0,
    region: str = "us-east-1",
) -> dict[str, Any]:
    """
    Calculate monthly cost for a NAT gateway from the AWS price feed snapshot.

    Uses the ``region`` rows of ``reference/natgw-pricing.json`` (hourly and
    per-GB processed). A Region with no NAT gateway rows yields ``None`` costs
    and a note saying so; no other Region's rate is substituted (#323).

    Args:
        hours_per_month: Hours the gateway runs (730 for a full month).
        data_processed_gb: GB processed per month.
        region: Region whose rates apply. Callers must pass the gateway's Region.

    Returns:
        dict with ``hourly_cost``, ``data_processing_cost``, ``total`` (``None``
        when the Region has no rates), ``hours``, ``data_processed_gb``,
        ``region`` and ``note``.
    """
    rates, provenance = bundled_flat_pricing("natgw", region)
    hourly_rate = rates.get("hourly")
    processing_rate = rates.get("data_processing_per_gb")
    note = pricing_cost_note(provenance)

    hourly_cost = None if hourly_rate is None else round(hours_per_month * hourly_rate, 2)
    processing_cost = (
        None if processing_rate is None else round(data_processed_gb * processing_rate, 2)
    )
    total = (
        None
        if hourly_cost is None or processing_cost is None
        else round(hourly_cost + processing_cost, 2)
    )

    result = {
        "hourly_cost": hourly_cost,
        "data_processing_cost": processing_cost,
        "total": total,
        "hours": hours_per_month,
        "data_processed_gb": data_processed_gb,
        "region": region,
        "note": note,
    }

    logging.getLogger("stratusscan.utils").debug(
        "NAT Gateway cost (%s): %s/month (%dh, %.1fGB)",
        region,
        result["total"],
        hours_per_month,
        data_processed_gb,
    )
    return result


# ============================================================================
# SCAN SESSION TRACKING
# ============================================================================

def _get_scan_sessions_dir() -> Path:
    """Return (and create) the scan-sessions directory inside the output dir."""
    sessions_dir = get_output_dir() / "scan-sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    return sessions_dir


def path_is_within(path: object, root: object) -> bool:
    """
    True when ``path`` resolves to a location inside ``root`` (X-H29).

    Both sides are resolved first, so ``..`` segments and symlinks cannot
    escape. Used before any file taken from a saved session is archived or
    deleted.
    """
    try:
        resolved = Path(str(path)).resolve()
        base = Path(str(root)).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return resolved == base or base in resolved.parents


def is_exporter_script_name(name: object) -> bool:
    """
    True when ``name`` is a bare ``*.py`` filename (no directory part).

    A session file is plain JSON a user can edit; a script name taken from it
    must never be an absolute or traversing path (X-H29).
    """
    if not isinstance(name, str) or not name or name != name.strip():
        return False
    if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        return False
    return name.endswith(".py") and Path(name).name == name


def session_account_conflict(session: dict, current_account_id: str) -> Optional[str]:
    """
    Return the reason a smart-scan session may not be resumed under the current
    credentials, or None when it may (X-H28).

    A session that never recorded an account ID cannot be verified, so it is
    refused rather than trusted: resuming it could archive another account's
    completed exports beside this account's new ones.
    """
    saved = session.get("account_id")
    if not saved:
        return "the session recorded no account ID, so it cannot be tied to this account"
    if not current_account_id or current_account_id == "UNKNOWN":
        return "the current account could not be determined"
    if str(saved) != str(current_account_id):
        return (
            f"the session belongs to account {mask_account_id(str(saved))}, "
            f"current credentials are for {mask_account_id(str(current_account_id))}"
        )
    return None


def start_scan_session(scan_type: str, label: str, planned: list) -> dict:
    """
    Create a new scan session file and return the session dict.

    Args:
        scan_type: 'org-scan' or 'smart-scan'
        label: Human-readable run description
        planned: List of dicts, each with at least 'key' (unique per item)

    Returns:
        Session dict — pass to record_scan_result() and complete_scan_session()
    """
    session_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    session_path = _get_scan_sessions_dir() / f"scan-{session_id}.json"
    session = {
        "session_id": session_id,
        "scan_type": scan_type,
        "label": label,
        "status": "running",
        "started_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "completed_at": None,
        "planned": planned,
        "results": [],
        "_path": str(session_path),
    }
    _write_scan_session(session)
    return session


def _write_scan_session(session: dict) -> None:
    """Atomically write session dict to its file (temp-rename pattern)."""
    path = Path(session["_path"])
    data = {k: v for k, v in session.items() if not k.startswith("_")}
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(path)
    except Exception as exc:
        log_warning(f"Failed to write scan session: {exc}")


def record_scan_result(
    session: dict,
    key: str,
    status: str,
    exit_code: int,
    duration_s: float,
    **kwargs,
) -> None:
    """
    Append a completed item to the session file.

    Args:
        session: Session dict from start_scan_session()
        key: Unique key matching a 'planned' entry
        status: 'success' or 'failed'
        exit_code: Process exit code
        duration_s: Wall-clock seconds
        **kwargs: Extra fields to include (account_id, account_name, script, etc.)
    """
    result = {
        "key": key,
        "status": status,
        "exit_code": exit_code,
        "duration_s": round(duration_s, 1),
        "completed_at": datetime.datetime.now().isoformat(timespec="seconds"),
        **kwargs,
    }
    session["results"].append(result)
    _write_scan_session(session)


def complete_scan_session(session: dict) -> None:
    """Mark session as completed and write final state."""
    session["status"] = "completed"
    session["completed_at"] = datetime.datetime.now().isoformat(timespec="seconds")
    _write_scan_session(session)


def load_scan_sessions(limit: int = 10) -> list:
    """Load recent scan sessions, newest first."""
    try:
        sessions_dir = _get_scan_sessions_dir()
    except Exception:
        return []
    files = sorted(sessions_dir.glob("scan-*.json"), reverse=True)[:limit]
    sessions = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            data["_path"] = str(f)
            sessions.append(data)
        except Exception:
            pass
    return sessions


def get_interrupted_sessions() -> list:
    """Return sessions that were never completed (status still 'running')."""
    return [s for s in load_scan_sessions(20) if s.get("status") == "running"]


def resume_scan_session(session: dict) -> None:
    """Mark an interrupted session as running again (for resume flows)."""
    session["status"] = "running"
    session["completed_at"] = None
    _write_scan_session(session)


def update_scan_session(session: dict, **fields) -> None:
    """
    Merge arbitrary metadata into a session and persist it.

    Used by callers that need context to survive an interruption — the regions
    scanned, the discovered service list, the account the run targeted — so a
    resumed run can still produce a complete report. Keys beginning with an
    underscore stay in-memory only (see ``_write_scan_session``).

    Args:
        session: Session dict from start_scan_session()
        **fields: Metadata keys to set on the session
    """
    session.update(fields)
    _write_scan_session(session)
