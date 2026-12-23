#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS Backup Export Tool
Date: NOV-09-2025

Description:
This script exports AWS Backup information from all regions into an Excel file with
multiple worksheets. The output includes backup vaults, backup plans, recovery points,
and backup selections.

Features:
- Backup vaults with recovery point counts
- Backup plans with rules and schedules
- Recovery points by resource type
- Backup selections (resource assignments to plans)
- Vault access policies
- Vault lock configurations
"""

import datetime
import sys
from pathlib import Path
from typing import Any

# Add path to import utils module
try:
    import utils
except ImportError:
    script_dir = Path(__file__).parent.absolute()

    if script_dir.name.lower() == 'scripts':
        sys.path.append(str(script_dir.parent))
    else:
        sys.path.append(str(script_dir))

    try:
        import utils
    except ImportError:
        print("ERROR: Could not import the utils module. Make sure utils.py is in the StratusScan directory.")
        sys.exit(1)

# IAM actions this module's AWS calls need (Issue #318). Checked against the code by
# tests/test_iam_actions_318.py; policies/ is generated from it (tools/build_policies.py).
REQUIRED_ACTIONS = [
    "backup:GetBackupPlan",
    "backup:ListBackupJobs",
    "backup:ListBackupPlans",
    "backup:ListBackupSelections",
    "backup:ListBackupVaults",
]

args = utils.parse_script_args("Export AWS Backup plans, vaults, and jobs to Excel")


def _build_vault_row(vault: dict, region: str) -> dict[str, Any]:
    """Build a single Backup vault export row from a list_backup_vaults response."""
    vault_name = vault.get('BackupVaultName', '')
    vault_arn = vault.get('BackupVaultArn', '')
    creation_date = vault.get('CreationDate', '')
    if creation_date:
        creation_date = creation_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_date, datetime.datetime) else str(creation_date)

    encryption_key_arn = vault.get('EncryptionKeyArn', 'N/A')
    creator_request_id = vault.get('CreatorRequestId', 'N/A')
    number_of_recovery_points = vault.get('NumberOfRecoveryPoints', 0)
    locked = vault.get('Locked', False)
    min_retention_days = vault.get('MinRetentionDays', 'N/A')
    max_retention_days = vault.get('MaxRetentionDays', 'N/A')

    lock_date = vault.get('LockDate', '')
    if lock_date:
        lock_date = lock_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(lock_date, datetime.datetime) else str(lock_date)

    return {
        'Region': region,
        'Vault Name': vault_name,
        'Recovery Point Count': number_of_recovery_points,
        'Locked': locked,
        'Min Retention (days)': min_retention_days,
        'Max Retention (days)': max_retention_days,
        'Lock Date': lock_date if lock_date else 'N/A',
        'Encryption Key ARN': encryption_key_arn,
        'Creation Date': creation_date,
        'Creator Request ID': creator_request_id,
        'Vault ARN': vault_arn
    }


def _scan_backup_vaults_region(region: str) -> list[dict[str, Any]]:
    """
    Collect backup vaults from a single region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no backup vaults" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed vaults are skipped (logged) rather than aborting the
    whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    print(f"\nProcessing region: {region}")

    backup_client = utils.get_boto3_client('backup', region_name=region)
    paginator = backup_client.get_paginator('list_backup_vaults')
    vaults_data = []
    vault_count = 0

    for page in paginator.paginate():
        vaults = page.get('BackupVaultList', [])
        vault_count += len(vaults)

        for vault in vaults:
            try:
                vaults_data.append(_build_vault_row(vault, region))
            except Exception as e:
                # One malformed vault is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed backup vault in {region}: "
                    f"{vault.get('BackupVaultName', '<unknown>')}",
                    e,
                )
                continue

    print(f"  Found {vault_count} backup vaults")
    return vaults_data


def collect_backup_vaults(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect AWS Backup vault information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(vaults, failed_regions)`` where ``failed_regions`` is a list of
        ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING BACKUP VAULTS ===")

    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_backup_vaults_region,
        show_progress=True,
        collect_failures=True,
    )
    all_vaults = [vault for result in region_results for vault in result]

    utils.log_success(f"Total backup vaults collected: {len(all_vaults)}")
    return all_vaults, failed_regions


def _scan_backup_plans_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for backup plans."""
    plans_data = []

    if not utils.is_aws_region(region):
        return plans_data

    try:
        backup_client = utils.get_boto3_client('backup', region_name=region)
        paginator = backup_client.get_paginator('list_backup_plans')

        for page in paginator.paginate():
            plans = page.get('BackupPlansList', [])

            for plan_summary in plans:
                plan_id = plan_summary.get('BackupPlanId', '')
                plan_name = plan_summary.get('BackupPlanName', '')

                try:
                    plan_response = backup_client.get_backup_plan(BackupPlanId=plan_id)
                    plan = plan_response.get('BackupPlan', {})

                    rules = plan.get('Rules', [])
                    rule_count = len(rules)

                    rule_summaries = []
                    for rule in rules:
                        rule_name = rule.get('RuleName', '')
                        target_vault = rule.get('TargetBackupVaultName', '')
                        schedule = rule.get('ScheduleExpression', 'N/A')
                        rule_summaries.append(f"{rule_name} -> {target_vault} ({schedule})")

                    rules_str = '; '.join(rule_summaries) if rule_summaries else 'N/A'
                    advanced_backup_settings = plan.get('AdvancedBackupSettings', [])
                    advanced_count = len(advanced_backup_settings)

                    creation_date = plan_summary.get('CreationDate', '')
                    if creation_date:
                        creation_date = creation_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_date, datetime.datetime) else str(creation_date)

                    last_execution_date = plan_summary.get('LastExecutionDate', '')
                    if last_execution_date:
                        last_execution_date = last_execution_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(last_execution_date, datetime.datetime) else str(last_execution_date)

                    version_id = plan_response.get('VersionId', 'N/A')
                    plan_arn = plan_summary.get('BackupPlanArn', '')

                    plans_data.append({
                        'Region': region,
                        'Plan Name': plan_name,
                        'Plan ID': plan_id,
                        'Rule Count': rule_count,
                        'Rules Summary': rules_str,
                        'Advanced Settings': advanced_count,
                        'Version ID': version_id,
                        'Creation Date': creation_date,
                        'Last Execution': last_execution_date if last_execution_date else 'Never',
                        'Plan ARN': plan_arn
                    })
                except Exception as e:
                    utils.log_warning(f"Could not get details for backup plan {plan_id}: {e}")
    except Exception as e:
        utils.log_error(f"Error scanning backup plans in {region}", e)

    return plans_data


@utils.aws_error_handler("Collecting backup plans", default_return=[])
def collect_backup_plans(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect AWS Backup plan information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with backup plan information
    """
    print("\n=== COLLECTING BACKUP PLANS ===")

    # Use concurrent scanning for better performance
    results = utils.scan_regions_concurrent(regions, _scan_backup_plans_region)
    all_plans = [plan for result in results for plan in result]

    utils.log_success(f"Total backup plans collected: {len(all_plans)}")
    return all_plans


def _scan_backup_selections_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for backup selections."""
    selections_data = []

    if not utils.is_aws_region(region):
        return selections_data

    try:
        backup_client = utils.get_boto3_client('backup', region_name=region)
        plan_paginator = backup_client.get_paginator('list_backup_plans')

        for plan_page in plan_paginator.paginate():
            plans = plan_page.get('BackupPlansList', [])

            for plan_summary in plans:
                plan_id = plan_summary.get('BackupPlanId', '')
                plan_name = plan_summary.get('BackupPlanName', '')

                try:
                    selection_paginator = backup_client.get_paginator('list_backup_selections')

                    for selection_page in selection_paginator.paginate(BackupPlanId=plan_id):
                        selections = selection_page.get('BackupSelectionsList', [])

                        for selection_summary in selections:
                            selection_id = selection_summary.get('SelectionId', '')
                            selection_name = selection_summary.get('SelectionName', '')
                            iam_role_arn = selection_summary.get('IamRoleArn', 'N/A')

                            creation_date = selection_summary.get('CreationDate', '')
                            if creation_date:
                                creation_date = creation_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_date, datetime.datetime) else str(creation_date)

                            creator_request_id = selection_summary.get('CreatorRequestId', 'N/A')

                            selections_data.append({
                                'Region': region,
                                'Plan Name': plan_name,
                                'Selection Name': selection_name,
                                'Selection ID': selection_id,
                                'IAM Role ARN': iam_role_arn,
                                'Creation Date': creation_date,
                                'Creator Request ID': creator_request_id
                            })
                except Exception as e:
                    utils.log_warning(f"Could not get selections for plan {plan_id}: {e}")
    except Exception as e:
        utils.log_error(f"Error scanning backup selections in {region}", e)

    return selections_data


@utils.aws_error_handler("Collecting backup selections", default_return=[])
def collect_backup_selections(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect AWS Backup selection information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with backup selection information
    """
    print("\n=== COLLECTING BACKUP SELECTIONS ===")

    # Use concurrent scanning for better performance
    results = utils.scan_regions_concurrent(regions, _scan_backup_selections_region)
    all_selections = [selection for result in results for selection in result]

    utils.log_success(f"Total backup selections collected: {len(all_selections)}")
    return all_selections


def _scan_backup_jobs_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for backup jobs."""
    jobs_data = []

    if not utils.is_aws_region(region):
        return jobs_data

    try:
        backup_client = utils.get_boto3_client('backup', region_name=region)
        paginator = backup_client.get_paginator('list_backup_jobs')

        for page in paginator.paginate():
            for job in page.get('BackupJobs', []):
                creation_date = job.get('CreationDate', '')
                if creation_date:
                    creation_date = creation_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_date, datetime.datetime) else str(creation_date)

                completion_date = job.get('CompletionDate', '')
                if completion_date:
                    completion_date = completion_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(completion_date, datetime.datetime) else str(completion_date)

                backup_size_bytes = job.get('BackupSizeInBytes', 0) or 0
                backup_size_gb = round(backup_size_bytes / (1024 ** 3), 3) if backup_size_bytes else 0

                jobs_data.append({
                    'Region': region,
                    'Job ID': job.get('BackupJobId', ''),
                    'Resource Type': job.get('ResourceType', 'N/A'),
                    'Resource ARN': job.get('ResourceArn', 'N/A'),
                    'Vault Name': job.get('BackupVaultName', 'N/A'),
                    'State': job.get('State', 'N/A'),
                    'Backup Size (GB)': backup_size_gb,
                    'Percent Done': job.get('PercentDone', 'N/A'),
                    'Created': creation_date,
                    'Completed': completion_date if completion_date else 'N/A',
                })
    except Exception as e:
        utils.log_error(f"Error scanning backup jobs in {region}", e)

    return jobs_data


@utils.aws_error_handler("Collecting backup jobs", default_return=[])
def collect_backup_jobs(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect AWS Backup job information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with backup job information
    """
    print("\n=== COLLECTING BACKUP JOBS ===")

    results = utils.scan_regions_concurrent(regions, _scan_backup_jobs_region)
    all_jobs = [job for result in results for job in result]

    utils.log_success(f"Total backup jobs collected: {len(all_jobs)}")
    return all_jobs


def export_backup_data(account_id: str, account_name: str):
    """
    Export AWS Backup information to an Excel file.

    Args:
        account_id: The AWS account ID
        account_name: The AWS account name
    """
    # Detect partition and set partition-aware example regions
    regions = utils.prompt_region_selection()
    if regions == 'back':
        sys.exit(10)
    if regions == 'exit':
        sys.exit(11)
    region_suffix = 'all'
    # Import pandas for DataFrame handling
    import pandas as pd

    # Dictionary to hold all DataFrames for export
    data_frames = {}

    # STEP 1: Collect backup vaults (primary scope — region failures must
    # propagate as failed_regions, never collapse into "empty").
    vaults, failed_regions = collect_backup_vaults(regions)
    if vaults:
        data_frames['Backup Vaults'] = pd.DataFrame(vaults)

    # STEP 2: Collect backup plans (enrichment — degrades gracefully; a
    # region-level failure here does not fail the whole export).
    plans = collect_backup_plans(regions)
    if plans:
        data_frames['Backup Plans'] = pd.DataFrame(plans)

    # STEP 3: Collect backup selections (enrichment — degrades gracefully).
    selections = collect_backup_selections(regions)
    if selections:
        data_frames['Backup Selections'] = pd.DataFrame(selections)

    # STEP 4: Collect backup jobs (enrichment — degrades gracefully;
    # Phase F: API coverage fix).
    jobs = collect_backup_jobs(regions)
    if jobs:
        data_frames['Backup Jobs'] = pd.DataFrame(jobs)

    # Export whatever succeeded first — a partial export is required even
    # when some regions failed (see the silent-collection-failure blast-radius audit).
    if data_frames:
        # STEP 4: Prepare all DataFrames for export
        for sheet_name in data_frames:
            data_frames[sheet_name] = utils.prepare_dataframe_for_export(data_frames[sheet_name])

        # STEP 5: Create filename and export
        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        final_excel_file = utils.create_export_filename(
            account_name,
            'aws-backup',
            region_suffix,
            current_date
        )

        # Save using utils module for consistent formatting
        try:
            output_path = utils.save_multiple_dataframes_to_excel(data_frames, final_excel_file)

            if output_path:
                utils.log_success("AWS Backup data exported successfully!")
                utils.log_success(f"File location: {output_path}")
                utils.log_info(f"Export contains data from {len(regions)} AWS region(s)")

                # Summary of exported data
                for sheet_name, df in data_frames.items():
                    utils.log_info(f"  - {sheet_name}: {len(df)} records")
                    print(f"  - {sheet_name}: {len(df)} records")
            else:
                utils.log_error("Error creating Excel file. Please check the logs.")

        except Exception as e:
            utils.log_error("Error creating Excel file", e)
    elif not failed_regions:
        # Genuinely empty account: every region succeeded and returned nothing.
        utils.log_warning("No AWS Backup data was collected. Nothing to export.")
        print("\nNo AWS Backup resources found in the selected region(s).")

    # If ANY region failed the primary backup vault scope collection, make it
    # loud: write a marker and exit non-zero, even if some data was exported. A
    # partial export that looks complete is exactly the failure mode this guards.
    if failed_regions:
        utils.report_collection_failures(account_name, 'aws-backup', failed_regions)
        print(
            "\nERROR: AWS Backup export completed with failures — data is incomplete. "
            "See the *-aws-backup-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    # Initialize logging
    utils.setup_logging("backup-export")
    SCRIPT_START_TIME = datetime.datetime.now()
    utils.log_script_start("backup-export.py", "AWS Backup Export Tool")

    try:
        # Print title and get account information
        account_id, account_name = utils.print_script_banner("AWS BACKUP EXPORT")

        # Check and install dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Check if account name is unknown
        if account_name == "unknown" and not utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False):
            print("Exiting script...")
            sys.exit(0)

        # Export AWS Backup data
        export_backup_data(account_id, account_name)

        print("\nAWS Backup export script execution completed.")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        utils.log_info("Script cancelled by user")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
    finally:
        utils.log_script_end("backup-export.py", SCRIPT_START_TIME)


if __name__ == "__main__":
    main()
