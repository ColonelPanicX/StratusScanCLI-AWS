#!/usr/bin/env python3

"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS EBS Volume Data Export
Date: NOV-15-2025

Description:
This script collects EBS volume information across AWS regions in an account and exports the data
to a spreadsheet file. The data includes volume ID, name, size, state, instance ID (if attached),
encryption status, and comprehensive volume metadata.

Features:
- Supports all standard AWS regions
- Comprehensive volume data export
- Cost calculation integration

Phase 4B Update:
- Concurrent region scanning (4x-10x performance improvement)
- Automatic fallback to sequential on errors
- Flexible region filtering
- Enhanced error handling and logging
"""

import datetime
import json
import re
import sys
from pathlib import Path

# Add path to import utils module
try:
    # Try to import directly (if utils.py is in Python path)
    import utils
except ImportError:
    # If import fails, try to find the module relative to this script
    script_dir = Path(__file__).parent.absolute()

    # Check if we're in the scripts directory
    if script_dir.name.lower() == 'scripts':
        # Add the parent directory (StratusScan root) to the path
        sys.path.append(str(script_dir.parent))
    else:
        # Add the current directory to the path
        sys.path.append(str(script_dir))

    # Try import again
    try:
        import utils
    except ImportError:
        print("ERROR: Could not import the utils module. Make sure utils.py is in the StratusScan directory.")
        sys.exit(1)

# IAM actions this module's AWS calls need (Issue #318). Checked against the code by
# tests/test_iam_actions_318.py; policies/ is generated from it (tools/build_policies.py).
REQUIRED_ACTIONS = [
    "ec2:DescribeVolumes",
]

args = utils.parse_script_args("Export EBS volumes to Excel")
def is_valid_aws_region(region_name):
    """
    Check if a region name is a valid AWS region.

    Args:
        region_name (str): The region name to validate

    Returns:
        bool: True if valid, False otherwise
    """
    return utils.is_aws_region(region_name)

def get_volume_name(volume):
    """
    Extract the volume name from tags.

    Args:
        volume (dict): The volume object from the API response

    Returns:
        str: The name of the volume or 'N/A' if not present
    """
    if 'Tags' in volume:
        for tag in volume['Tags']:
            if tag['Key'] == 'Name':
                return tag['Value']
    return 'N/A'

def format_tags(tags):
    """
    Format volume tags in the format "Key1:Value1, Key2:Value2, etc..."

    Args:
        tags (list): List of tag dictionaries with Key and Value

    Returns:
        str: Formatted tags string or 'N/A' if no tags
    """
    if not tags:
        return 'N/A'

    formatted_tags = []
    for tag in tags:
        if 'Key' in tag and 'Value' in tag:
            formatted_tags.append(f"{tag['Key']}:{tag['Value']}")

    if formatted_tags:
        return ', '.join(formatted_tags)
    else:
        return 'N/A'

def load_ebs_pricing_data():
    """
    Load EBS volume pricing data from the reference JSON file.

    Returns:
        dict: Dictionary mapping volume types to price per GB per month
    """
    pricing_data = {}
    try:
        script_dir = Path(__file__).parent.absolute()
        pricing_file = script_dir.parent / 'reference' / 'ebs-pricing.json'

        if not pricing_file.exists():
            utils.log_warning(f"Pricing file not found at {pricing_file}")
            return pricing_data

        with open(pricing_file, encoding='utf-8') as fh:
            data = json.load(fh)
        pricing_data = {k: float(v) for k, v in data.get('rates', {}).items()}
        utils.log_info(f"Loaded pricing data for {len(pricing_data)} EBS volume types")
        return pricing_data

    except Exception as e:
        utils.log_warning(f"Error loading EBS pricing data: {e}")
        return pricing_data

def parse_ebs_price(price_str):
    """
    Parse EBS price string and return float value

    Args:
        price_str (str): Price string like "$0.08" or "$0.125"

    Returns:
        float or None: Parsed price per GB per month or None if unavailable
    """
    if not price_str or price_str.lower() in ['unavailable', 'n/a', '']:
        return None

    # Remove currency symbols, commas, and spaces
    cleaned = re.sub(r'[$,\s]', '', price_str)

    try:
        return float(cleaned)
    except ValueError:
        return None

def calculate_ebs_monthly_cost(volume_type, size_gb, state, pricing_data):
    """
    Calculate monthly cost for an EBS volume

    Args:
        volume_type (str): EBS volume type (e.g., 'gp3', 'gp2', 'io2')
        size_gb (int): Volume size in GB
        state (str): Volume state ('in-use', 'available', etc.)
        pricing_data (dict): Pricing data dictionary

    Returns:
        float or str: Monthly cost as a number or 'N/A' if unavailable
    """
    if volume_type not in pricing_data:
        return 'N/A'

    price_per_gb = pricing_data[volume_type]

    if price_per_gb is None:
        return 'N/A'

    # Calculate total monthly cost and return as number
    total_cost = price_per_gb * size_gb
    return round(total_cost, 2)

def _build_volume_data(volume, region, pricing_data):
    """
    Build the export row for a single EBS volume.

    Extracted so the per-volume processing can be wrapped in try/except by the
    caller: a malformed volume must be logged and skipped rather than
    discarding the whole region's results. Every required field is read with
    ``.get()`` and a safe default for the same reason.

    Args:
        volume (dict): A single Volumes entry from describe_volumes.
        region (str): AWS region name.
        pricing_data (dict): EBS pricing data.

    Returns:
        dict: The assembled volume row.
    """
    volume_id = volume.get('VolumeId', 'Unknown')

    # Initialize variables for volume data
    volume_name = get_volume_name(volume)
    instance_id = "Not attached"
    device_name = "N/A"
    attachment_state = "N/A"

    # Get attachment information if the volume is attached
    attachments = volume.get('Attachments', [])
    if attachments:
        attachment = attachments[0]
        instance_id = attachment.get('InstanceId', 'Unknown')
        device_name = attachment.get('Device', 'N/A')
        attachment_state = attachment.get('State', 'N/A')

    # Get KMS key information for encrypted volumes
    kms_key_id = volume.get('KmsKeyId', 'N/A') if volume.get('Encrypted', False) else 'N/A'

    # Get IOPS information
    iops = volume.get('Iops', 'N/A')

    # Get throughput information (for gp3 volumes)
    throughput = volume.get('Throughput', 'N/A')

    # Get multi-attach enabled status
    multi_attach = 'Yes' if volume.get('MultiAttachEnabled', False) else 'No'

    # Format tags
    volume_tags = format_tags(volume.get('Tags', []))

    # Get owner information
    owner_id = utils.get_account_name_formatted(volume.get('OwnerId', 'N/A'))

    # Format creation time
    create_time = volume['CreateTime'].strftime('%Y-%m-%d %H:%M:%S') if 'CreateTime' in volume else 'N/A'

    # Required fields read defensively: a missing field yields 'N/A' (or a
    # sane default), not a KeyError that would sink the entire region.
    size_gb = volume.get('Size', 'N/A')
    volume_type = volume.get('VolumeType', 'N/A')
    state = volume.get('State', 'N/A')

    # Calculate monthly cost
    monthly_cost = calculate_ebs_monthly_cost(volume_type, size_gb, state, pricing_data)

    return {
        'Region': region,
        'Volume ID': volume_id,
        'Name': volume_name,
        'Size (GB)': size_gb,
        'Volume Type': volume_type,
        'Monthly Cost': monthly_cost,
        'State': state,
        'Attached To': instance_id,
        'Device Name': device_name,
        'Attachment State': attachment_state,
        'IOPS': iops,
        'Throughput (MiB/s)': throughput,
        'Encrypted': 'Yes' if volume.get('Encrypted', False) else 'No',
        'KMS Key ID': kms_key_id,
        'Multi-Attach': multi_attach,
        'Create Time': create_time,
        'Availability Zone': volume.get('AvailabilityZone', 'N/A'),
        'Snapshot ID': volume.get('SnapshotId', 'N/A'),
        'Owner ID': owner_id,
        'Tags': volume_tags
    }


def get_ebs_volumes(region):
    """
    Get all EBS volumes in a specific AWS region.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list that ``main()`` cannot distinguish from a genuinely empty
    region, producing silent data loss (no file written). Region-level
    failures are allowed to raise so the caller can record the region as
    *failed* rather than *empty*. Per-volume errors are contained internally
    (logged and skipped).

    Args:
        region (str): AWS region name

    Returns:
        list: List of volume dictionaries with relevant information

    Raises:
        Exception: Any AWS/pagination error for the region (caller records it
            as a failed region and surfaces it; it is never masked as empty).
    """
    # Validate region is AWS
    if not utils.is_aws_region(region):
        utils.log_error(f"Invalid AWS region: {region}")
        return []

    # Create EC2 client using utils for proper retry logic
    ec2_client = utils.get_boto3_client('ec2', region_name=region)

    # Initialize an empty list to store volume information
    volumes_data = []

    # Load EBS pricing data
    pricing_data = load_ebs_pricing_data()

    # Use pagination to handle large numbers of volumes
    paginator = ec2_client.get_paginator('describe_volumes')
    all_volumes = []
    for page in paginator.paginate():
        all_volumes.extend(page['Volumes'])

    # Process each volume. One malformed volume must not sink the region, so
    # each is built inside try/except; failures are logged and skipped.
    skipped = 0
    for volume in all_volumes:
        volume_id = volume.get('VolumeId', 'Unknown')
        try:
            volume_data = _build_volume_data(volume, region, pricing_data)
        except Exception as e:
            skipped += 1
            utils.log_error(
                f"Skipping EBS volume '{volume_id}' in {region} due to a processing error", e
            )
            continue

        volumes_data.append(volume_data)

    if skipped:
        utils.log_warning(
            f"{skipped} of {len(all_volumes)} EBS volume(s) in {region} were skipped due to "
            "processing errors (see log above); the remaining volumes were still collected."
        )

    return volumes_data

def create_excel_file(account_name, volumes_data, region_input="all"):
    """
    Export volumes data to an Excel file using pandas.

    Args:
        account_name (str): Name of the AWS account
        volumes_data (list): List of dictionaries containing volume information
        region_input (str): Region specification for filename (default: "all")

    Returns:
        str: Path to the exported Excel file
    """
    # Import pandas here to avoid issues if it's not installed
    import pandas as pd

    # Convert data to pandas DataFrame
    df = pd.DataFrame(volumes_data)

    # Prepare and sanitize DataFrame (tags may contain secrets)
    df = utils.sanitize_for_export(
        utils.prepare_dataframe_for_export(df)
    )

    # Generate suffix based on region input
    suffix = "" if region_input == "all" else region_input

    # Generate filename using utils
    filename = utils.create_export_filename(
        account_name,
        "ebs-volumes",
        suffix,
        datetime.datetime.now().strftime("%m.%d.%Y")
    )

    # Save using the utility function. No direct-write fallback: a failed save
    # returns None so the caller reports the failure (#320).
    return utils.save_dataframe_to_excel(df, filename)

def main():
    """
    Main function to execute the script.
    """
    try:
        # Print the script title and get account information
        utils.setup_logging("ebs-volumes-export")
        account_id, account_name = utils.print_script_banner("AWS EBS VOLUME DATA EXPORT")

        # Check for required dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Import pandas now that we've checked dependencies

        if account_name == "UNKNOWN-ACCOUNT":
            proceed = utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False)
            if not proceed:
                utils.log_info("Exiting script...")
                sys.exit(0)

        # Get AWS regions
        utils.log_info("Getting list of AWS regions...")
        all_regions = utils.get_aws_regions()

        if not all_regions:
            utils.log_error("No AWS regions found. Please check your AWS credentials and permissions.")
            sys.exit(1)

        utils.log_info(f"Found {len(all_regions)} AWS regions: {', '.join(all_regions)}")

        regions = utils.prompt_region_selection()

        if regions == 'back':

            sys.exit(10)

        if regions == 'exit':

            sys.exit(11)
        region_input = regions[0] if len(regions) == 1 else 'all'

        # Collect EBS volume data from all regions (Phase 4B: concurrent)
        utils.log_info("Collecting EBS volume data from all regions...")

        # Define region scan function for concurrent execution. It lets
        # get_ebs_volumes raise on a region-level failure so the scanner
        # records that region as FAILED — a failed region must never be
        # collapsed into "empty," which is the silent-data-loss bug.
        def scan_region_ebs_volumes(region):
            utils.log_info(f"Collecting EBS volume data from {region}")
            region_volumes = get_ebs_volumes(region)
            utils.log_info(f"Found {len(region_volumes)} volumes in {region}")
            return region_volumes

        # Use concurrent region scanning. collect_failures=True returns the
        # regions that raised so a failed collection is distinguishable from
        # a genuinely empty account.
        region_results, failed_regions = utils.scan_regions_concurrent(
            regions=regions,
            scan_function=scan_region_ebs_volumes,
            show_progress=True,
            collect_failures=True,
        )

        # Flatten results
        all_volumes = []
        for volumes in region_results:
            all_volumes.extend(volumes)

        # Print summary of collected data
        utils.log_success(f"Total EBS volumes found across all AWS regions: {len(all_volumes)}")

        # Export whatever succeeded, then decide on exit status based on failures.
        if all_volumes:
            # Export data to Excel file
            utils.log_info("Exporting data to Excel format...")
            excel_path = create_excel_file(account_name, all_volumes, region_input)

            if excel_path:
                utils.log_success("AWS EBS volume data exported successfully!")
                utils.log_success(f"File location: {excel_path}")
                utils.log_info(f"Export contains data from {len(regions)} AWS region(s)")
                utils.log_info(f"Total volumes exported: {len(all_volumes)}")
                print("\nScript execution completed.")
            else:
                utils.log_error("Error exporting data. Please check the logs.")
                sys.exit(1)
        elif not failed_regions:
            # Genuinely empty account: every region succeeded and returned nothing.
            utils.log_warning("No volumes found in any AWS region. Exiting...")

        # If ANY region failed, make it loud: write a marker and exit non-zero,
        # even if some data was exported. A partial export that looks complete
        # is exactly the failure mode this guards against.
        if failed_regions:
            utils.report_collection_failures(account_name, "ebs-volumes", failed_regions)
            print(
                "\nERROR: EBS volumes export completed with failures — data is incomplete. "
                "See the *-ebs-volumes-FAILED-*.txt marker in the output directory."
            )
            sys.exit(1)

    except KeyboardInterrupt:
        print("\n\nScript interrupted by user. Exiting...")
        sys.exit(0)
    except Exception as e:
        utils.log_error("Unexpected error occurred", e)
        sys.exit(1)

if __name__ == "__main__":
    main()
