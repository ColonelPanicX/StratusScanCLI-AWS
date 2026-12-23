#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS FSx Export Tool
Date: NOV-09-2025

Description:
This script exports AWS FSx file system information from all regions into an Excel file.
Supports FSx for Windows File Server, FSx for Lustre, FSx for NetApp ONTAP, and FSx for OpenZFS.

Features:
- File system overview with type, size, and performance
- Windows File Server configurations with AD integration
- Lustre configurations with S3 integration
- NetApp ONTAP configurations with SVMs
- OpenZFS configurations with volumes
- Backup configurations and schedules
- Network and security settings
"""

import datetime
import sys
from pathlib import Path
from typing import Any, Optional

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

import pricing_feed  # noqa: E402  (repo root is on sys.path once utils has imported)

# IAM actions this module's AWS calls need (Issue #318). Checked against the code by
# tests/test_iam_actions_318.py; policies/ is generated from it (tools/build_policies.py).
REQUIRED_ACTIONS = [
    "fsx:DescribeBackups",
    "fsx:DescribeFileSystems",
]

args = utils.parse_script_args("Export Amazon FSx file systems to Excel")


def _load_fsx_pricing(region: str = 'us-east-1') -> tuple[dict[str, float], dict[str, Any]]:
    """
    Load the scanned Region's FSx storage rates from the AWS price feed snapshot.

    Returns ``({rate_key: USD/GB-month}, provenance)``. Keys are the feed's own
    dimensions (``pricing_feed.fsx_rate_key``); only ``region``'s rows are used
    (#323) and there is no built-in fallback rate.
    """
    return utils.bundled_flat_pricing('fsx', region)


# API DeploymentType -> the feed's "Deployment option" and usage-type suffix,
# per file system type. Only combinations whose feed row is unambiguous are
# listed; every other deployment type is N/A rather than the nearest row. ONTAP
# SINGLE_AZ_2 / MULTI_AZ_2 are absent on purpose: the feed splits them by
# HA-pair count, which the file-system description alone does not settle.
_FSX_WINDOWS_DEPLOYMENTS = {
    'SINGLE_AZ_1': ('Single-AZ', 'Storage', 'Storage:HDD'),
    'SINGLE_AZ_2': ('Single-AZ', 'Storage', 'Storage:HDD'),
    'MULTI_AZ_1': ('Multi-AZ', 'Storage.MultiAZ:SSD', 'Storage.MultiAZ:HDD'),
}
_FSX_ONTAP_DEPLOYMENTS = {
    'MULTI_AZ_1': ('Multi-AZ', 'Storage.MAZ:SSD'),
    'SINGLE_AZ_1': ('Single-AZ_2N', 'Storage.SAZ_2N:SSD'),
}
_FSX_OPENZFS_DEPLOYMENTS = {
    'SINGLE_AZ_1': ('Single-AZ', 'Storage.SAZ:SSD'),
    'SINGLE_AZ_2': ('Single-AZ_2', 'Storage.SAZ2:SSD'),
    'SINGLE_AZ_HA_1': ('Single-AZ_HA', 'Storage.SAZ_HA:SSD'),
    'SINGLE_AZ_HA_2': ('Single-AZ_HA_2', 'Storage.SAZ_HA2:SSD'),
    'MULTI_AZ_1': ('Multi-AZ', 'Storage.MAZ:SSD'),
}


def fsx_price_key(
    file_system_type: str,
    deployment_type: str,
    storage_type: str,
    per_unit_throughput: Any = None,
) -> tuple[Optional[str], str]:
    """
    Map an FSx file system to the feed's storage rate key.

    Returns ``(key, reason)``; ``key`` is None, with ``reason``, when the file
    system's deployment has no unambiguous feed row. The deployment option is
    part of the key, so Multi-AZ is the published Multi-AZ row and never the
    Single-AZ one.
    """
    fs_type = str(file_system_type).upper()
    storage = str(storage_type).upper()
    deployment = str(deployment_type).upper()
    if fs_type == 'WINDOWS':
        entry = _FSX_WINDOWS_DEPLOYMENTS.get(deployment)
        if entry is None or storage not in ('SSD', 'HDD'):
            return None, f"no feed storage row for Windows {deployment_type} {storage_type}"
        option, ssd_usage, hdd_usage = entry
        usage = ssd_usage if storage == 'SSD' else hdd_usage
        return pricing_feed.fsx_rate_key('Windows', option, storage, 'N/A', usage), ''
    if fs_type == 'ONTAP':
        entry2 = _FSX_ONTAP_DEPLOYMENTS.get(deployment)
        if entry2 is None or storage != 'SSD':
            return None, f"no unambiguous feed storage row for ONTAP {deployment_type}"
        return pricing_feed.fsx_rate_key('ONTAP', entry2[0], 'SSD', 'N/A', entry2[1]), ''
    if fs_type == 'OPENZFS':
        entry2 = _FSX_OPENZFS_DEPLOYMENTS.get(deployment)
        if entry2 is None or storage != 'SSD':
            return None, f"no feed storage row for OpenZFS {deployment_type} {storage_type}"
        return pricing_feed.fsx_rate_key('OpenZFS', entry2[0], 'SSD', 'N/A', entry2[1]), ''
    if fs_type == 'LUSTRE':
        if deployment.startswith('SCRATCH') and storage == 'SSD':
            return pricing_feed.fsx_rate_key('Lustre', 'Single-AZ', 'SSD', 'N/A', 'Storage'), ''
        if deployment.startswith('PERSISTENT') and storage in ('SSD', 'HDD'):
            if per_unit_throughput in (None, 'N/A', ''):
                return None, "Lustre per-unit storage throughput unavailable"
            usage = f"Storage.{storage}.{per_unit_throughput}"
            return pricing_feed.fsx_rate_key('Lustre', 'Persistent', storage, 'N/A', usage), ''
        return None, f"no feed storage row for Lustre {deployment_type} {storage_type}"
    return None, f"no feed storage row for file system type {file_system_type}"


def calculate_fsx_monthly_cost(
    file_system_type: str,
    deployment_type: str,
    storage_type: str,
    storage_capacity_gb: int,
    pricing: dict[str, float],
    per_unit_throughput: Any = None,
) -> tuple[Any, str]:
    """
    Estimated monthly storage cost for an FSx file system.

    Returns ``(cost, reason)``: a float priced from the Region's own feed row
    for this type, deployment and storage type, or ``'N/A'`` with the reason.
    Throughput capacity, IOPS, capacity pools and backups are not priced.
    """
    key, reason = fsx_price_key(
        file_system_type, deployment_type, storage_type, per_unit_throughput
    )
    if key is None:
        return 'N/A', reason
    rate = pricing.get(key)
    if rate is None:
        return 'N/A', f"no feed rate for {file_system_type} {deployment_type} {storage_type} in this Region"
    if not storage_capacity_gb:
        return 'N/A', "storage capacity unavailable"
    return round(float(storage_capacity_gb) * rate, 2), ''


def _build_filesystem_row(
    fs: dict[str, Any], region: str, pricing: dict[str, float], cost_note: str = ''
) -> dict[str, Any]:
    """
    Build the export row for a single FSx file system.

    Extracted so the per-item processing can be wrapped in try/except by the
    caller: a malformed file system entry is logged and skipped rather than
    discarding the whole region's results. Every field is read with ``.get()``
    and a safe default for the same reason.

    Args:
        fs: A single FileSystems entry from describe_file_systems.
        region: AWS region name.
        pricing: The Region's FSx per-GB-month storage rates.
        cost_note: Source and snapshot-date note for the cost column.

    Returns:
        dict: The assembled file system row.
    """
    file_system_id = fs.get('FileSystemId', '')

    # Basic information
    file_system_type = fs.get('FileSystemType', '')
    lifecycle = fs.get('Lifecycle', '')
    storage_capacity = fs.get('StorageCapacity', 0)
    storage_type = fs.get('StorageType', 'N/A')
    vpc_id = fs.get('VpcId', 'N/A')

    # Creation time
    creation_time = fs.get('CreationTime', '')
    if creation_time:
        creation_time = creation_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_time, datetime.datetime) else str(creation_time)

    # DNS name
    dns_name = fs.get('DNSName', 'N/A')

    # KMS key
    kms_key_id = fs.get('KmsKeyId', 'N/A')

    # Resource ARN
    resource_arn = fs.get('ResourceARN', '')

    # Subnet IDs
    subnet_ids = fs.get('SubnetIds', [])
    subnet_ids_str = ', '.join(subnet_ids) if subnet_ids else 'N/A'

    # Network interface IDs
    network_interface_ids = fs.get('NetworkInterfaceIds', [])
    eni_count = len(network_interface_ids)

    # File system type-specific configuration
    type_specific_config = 'N/A'
    deployment_type = 'N/A'
    throughput_capacity = 'N/A'

    if file_system_type == 'WINDOWS':
        windows_config = fs.get('WindowsConfiguration', {})
        deployment_type = windows_config.get('DeploymentType', 'N/A')
        throughput_capacity = windows_config.get('ThroughputCapacity', 'N/A')
        active_directory_id = windows_config.get('ActiveDirectoryId', 'N/A')
        type_specific_config = f"AD: {active_directory_id}, Throughput: {throughput_capacity} MB/s"

    elif file_system_type == 'LUSTRE':
        lustre_config = fs.get('LustreConfiguration', {})
        deployment_type = lustre_config.get('DeploymentType', 'N/A')
        per_unit_storage_throughput = lustre_config.get('PerUnitStorageThroughput', 'N/A')
        data_repo_config = lustre_config.get('DataRepositoryConfiguration', {})
        import_path = data_repo_config.get('ImportPath', 'N/A')
        type_specific_config = f"S3: {import_path}, Throughput: {per_unit_storage_throughput} MB/s/TiB"

    elif file_system_type == 'ONTAP':
        ontap_config = fs.get('OntapConfiguration', {})
        deployment_type = ontap_config.get('DeploymentType', 'N/A')
        throughput_capacity = ontap_config.get('ThroughputCapacity', 'N/A')
        endpoint_ip_address_range = ontap_config.get('EndpointIpAddressRange', 'N/A')
        type_specific_config = f"Endpoint Range: {endpoint_ip_address_range}, Throughput: {throughput_capacity} MB/s"

    elif file_system_type == 'OPENZFS':
        openzfs_config = fs.get('OpenZFSConfiguration', {})
        deployment_type = openzfs_config.get('DeploymentType', 'N/A')
        throughput_capacity = openzfs_config.get('ThroughputCapacity', 'N/A')
        type_specific_config = f"Throughput: {throughput_capacity} MB/s"

    # Tags
    tags = fs.get('Tags', [])
    tag_dict = {tag.get('Key'): tag.get('Value') for tag in tags if 'Key' in tag and 'Value' in tag}
    tags_str = ', '.join([f"{k}={v}" for k, v in tag_dict.items()]) if tag_dict else 'N/A'

    per_unit = None
    if file_system_type == 'LUSTRE':
        per_unit = fs.get('LustreConfiguration', {}).get('PerUnitStorageThroughput')
    monthly_cost, cost_reason = calculate_fsx_monthly_cost(
        file_system_type, deployment_type, storage_type, storage_capacity, pricing, per_unit
    )
    row_cost_note = f"{cost_note}; {cost_reason}" if cost_reason else cost_note

    return {
        'Region': region,
        'File System ID': file_system_id,
        'File System Type': file_system_type,
        'Lifecycle': lifecycle,
        'Storage Capacity (GB)': storage_capacity,
        'Storage Type': storage_type,
        'Deployment Type': deployment_type,
        'Throughput Capacity': throughput_capacity,
        'Type-Specific Config': type_specific_config,
        'VPC ID': vpc_id,
        'Subnet IDs': subnet_ids_str,
        'Network Interface Count': eni_count,
        'DNS Name': dns_name,
        'KMS Key ID': kms_key_id,
        'Creation Time': creation_time,
        'Tags': tags_str,
        'Resource ARN': resource_arn,
        'Monthly Cost (On-Demand)': monthly_cost,
        'Cost Note': row_cost_note,
    }


def _scan_fsx_file_systems_region(region: str) -> list[dict[str, Any]]:
    """
    Scan a single region for FSx file systems.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no FSx file systems" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed file systems are skipped (logged) rather than
    aborting the whole region.
    """
    file_systems_data = []

    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return file_systems_data

    pricing, pricing_provenance = _load_fsx_pricing(region)
    cost_note = (
        'Storage only; excludes throughput capacity, IOPS and backups. '
        f'{utils.pricing_cost_note(pricing_provenance)}'
    )

    fsx_client = utils.get_boto3_client('fsx', region_name=region)

    # Get FSx file systems
    paginator = fsx_client.get_paginator('describe_file_systems')

    for page in paginator.paginate():
        file_systems = page.get('FileSystems', [])

        for fs in file_systems:
            try:
                file_systems_data.append(_build_filesystem_row(fs, region, pricing, cost_note))
            except Exception as e:
                utils.log_error(
                    f"Skipping malformed FSx file system in {region}: "
                    f"{fs.get('FileSystemId', '<unknown>')}",
                    e,
                )
                continue

    return file_systems_data


def collect_fsx_file_systems(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect FSx file system information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Args:
        regions: List of AWS regions to scan

    Returns:
        tuple: ``(file_systems, failed_regions)`` where ``failed_regions`` is a
        list of ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING FSx FILE SYSTEMS ===")
    results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_fsx_file_systems_region,
        show_progress=True,
        collect_failures=True,
    )
    all_file_systems = [fs for result in results for fs in result]
    utils.log_success(f"Total FSx file systems collected: {len(all_file_systems)}")
    return all_file_systems, failed_regions


def _scan_fsx_backups_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for FSx backups."""
    backups_data = []

    if not utils.is_aws_region(region):
        return backups_data

    try:
        fsx_client = utils.get_boto3_client('fsx', region_name=region)

        # Get backups
        paginator = fsx_client.get_paginator('describe_backups')

        for page in paginator.paginate():
            backups = page.get('Backups', [])

            for backup in backups:
                backup_id = backup.get('BackupId', '')
                file_system_id = backup.get('FileSystem', {}).get('FileSystemId', 'N/A')
                backup_type = backup.get('Type', '')
                lifecycle = backup.get('Lifecycle', '')

                # Creation time
                creation_time = backup.get('CreationTime', '')
                if creation_time:
                    creation_time = creation_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_time, datetime.datetime) else str(creation_time)

                # Progress percent
                progress_percent = backup.get('ProgressPercent', 0)

                # KMS key
                kms_key_id = backup.get('KmsKeyId', 'N/A')

                # Resource ARN
                resource_arn = backup.get('ResourceARN', '')

                # Tags
                tags = backup.get('Tags', [])
                tag_dict = {tag['Key']: tag['Value'] for tag in tags if 'Key' in tag and 'Value' in tag}
                tags_str = ', '.join([f"{k}={v}" for k, v in tag_dict.items()]) if tag_dict else 'N/A'

                backups_data.append({
                    'Region': region,
                    'Backup ID': backup_id,
                    'File System ID': file_system_id,
                    'Backup Type': backup_type,
                    'Lifecycle': lifecycle,
                    'Progress (%)': progress_percent,
                    'Creation Time': creation_time,
                    'KMS Key ID': kms_key_id,
                    'Tags': tags_str,
                    'Resource ARN': resource_arn
                })

    except Exception as e:
        utils.log_error(f"Error collecting FSx backups in {region}", e)

    return backups_data


@utils.aws_error_handler("Collecting FSx backups", default_return=[])
def collect_fsx_backups(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect FSx backup information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with backup information
    """
    print("\n=== COLLECTING FSx BACKUPS ===")
    results = utils.scan_regions_concurrent(regions, _scan_fsx_backups_region)
    all_backups = [backup for result in results for backup in result]
    utils.log_success(f"Total FSx backups collected: {len(all_backups)}")
    return all_backups


def export_fsx_data(account_id: str, account_name: str):
    """
    Export FSx information to an Excel file.

    Args:
        account_id: The AWS account ID
        account_name: The AWS account name
    """
    # Detect partition for region examples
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

    # STEP 1: Collect file systems (primary scope — region failures must
    # propagate as failed_regions, never collapse into "empty").
    file_systems, failed_regions = collect_fsx_file_systems(regions)
    if file_systems:
        data_frames['File Systems'] = pd.DataFrame(file_systems)

    # STEP 2: Collect backups (enrichment — degrades gracefully; a
    # region-level failure here does not fail the whole export).
    backups = collect_fsx_backups(regions)
    if backups:
        data_frames['Backups'] = pd.DataFrame(backups)

    # Export whatever succeeded first — a partial export is required even
    # when some regions failed (see the silent-collection-failure blast-radius audit).
    if data_frames:
        # STEP 3: Prepare all DataFrames for export
        for sheet_name in data_frames:
            data_frames[sheet_name] = utils.prepare_dataframe_for_export(data_frames[sheet_name])

        # STEP 4: Create filename and export
        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        final_excel_file = utils.create_export_filename(
            account_name,
            'fsx',
            region_suffix,
            current_date
        )

        # Save using utils module for consistent formatting
        try:
            output_path = utils.save_multiple_dataframes_to_excel(data_frames, final_excel_file)

            if output_path:
                utils.log_success("FSx data exported successfully!")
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
        utils.log_warning("No FSx data was collected. Nothing to export.")
        print("\nNo FSx file systems found in the selected region(s).")

    # If ANY region failed the primary file system scope collection, make it
    # loud: write a marker and exit non-zero, even if some data was exported.
    # A partial export that looks complete is exactly the failure mode this
    # guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'fsx', failed_regions)
        print(
            "\nERROR: FSx export completed with failures — data is incomplete. "
            "See the *-fsx-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    # Initialize logging
    utils.setup_logging("fsx-export")
    SCRIPT_START_TIME = datetime.datetime.now()
    utils.log_script_start("fsx-export.py", "AWS FSx Export Tool")

    try:
        # Print title and get account information
        account_id, account_name = utils.print_script_banner("AWS FSX EXPORT")

        # Check and install dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Check if account name is unknown
        if account_name == "unknown" and not utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False):
            print("Exiting script...")
            sys.exit(0)

        # Export FSx data
        export_fsx_data(account_id, account_name)

        print("\nFSx export script execution completed.")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        utils.log_info("Script cancelled by user")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
    finally:
        utils.log_script_end("fsx-export.py", SCRIPT_START_TIME)


if __name__ == "__main__":
    main()
