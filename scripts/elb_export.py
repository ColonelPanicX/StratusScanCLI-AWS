#!/usr/bin/env python3

"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS Elastic Load Balancer Data Export
Date: NOV-15-2025

Description:
This script queries for Load Balancers across available AWS regions or a specific
AWS region and exports the list to a single Excel spreadsheet.

Phase 4B Update:
- Concurrent region scanning (4x-10x performance improvement)
- Automatic fallback to sequential on errors
"""

import datetime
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
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeSubnets",
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeTargetGroups",
]

args = utils.parse_script_args("Export Elastic Load Balancers to Excel")

def is_valid_aws_region(region_name):
    """
    Check if a region name is a valid AWS region

    Args:
        region_name (str): The region name to check

    Returns:
        bool: True if valid, False otherwise
    """
    return utils.is_aws_region(region_name)

@utils.aws_error_handler("Fetching security group names", default_return={})
def get_security_group_names(security_group_ids, region):
    """
    Get security group names for the given IDs

    Args:
        security_group_ids (list): List of security group IDs
        region (str): AWS region

    Returns:
        dict: Mapping of security group IDs to names
    """
    if not security_group_ids:
        return {}

    # Validate region is AWS
    if not utils.is_aws_region(region):
        utils.log_error(f"Invalid AWS region: {region}")
        return {}

    ec2 = utils.get_boto3_client('ec2', region_name=region)
    sg_mapping = {}

    # Fetch security group information
    response = ec2.describe_security_groups(GroupIds=security_group_ids)

    # Create a mapping of security group IDs to names
    for sg in response['SecurityGroups']:
        sg_mapping[sg['GroupId']] = sg['GroupName']

    return sg_mapping

def _build_classic_lb_row(lb, region):
    """
    Build the export row for a single Classic Load Balancer.

    Extracted so the per-LB processing can be wrapped in try/except by the
    caller: a malformed load balancer must not sink the whole region's
    results. Every field is read with ``.get()`` and a safe default.

    Args:
        lb (dict): A single LoadBalancerDescriptions entry.
        region (str): AWS region name.

    Returns:
        dict: The assembled load balancer row.
    """
    # Get security group names for the security group IDs
    sg_ids = lb.get('SecurityGroups', [])
    sg_mapping = get_security_group_names(sg_ids, region)

    # Format security groups as "sg-name (sg-id), ..."
    security_groups = []
    for sg_id in sg_ids:
        sg_name = sg_mapping.get(sg_id, "Unknown")
        security_groups.append(f"{sg_name} ({sg_id})")

    # Format availability zones as "subnet-id (az), ..."
    availability_zones = []
    for az in lb.get('AvailabilityZones', []):
        availability_zones.append(f"{az}")

    # Add subnets if available (VPC Classic ELB)
    for subnet_id in lb.get('Subnets', []):
        # For VPC Classic ELBs, we need to get the AZ for each subnet
        try:
            ec2 = utils.get_boto3_client('ec2', region_name=region)
            subnet_response = ec2.describe_subnets(SubnetIds=[subnet_id])
            subnet_az = subnet_response.get('Subnets', [{}])[0].get('AvailabilityZone', 'Unknown')
            availability_zones.append(f"{subnet_id} ({subnet_az})")
        except Exception as e:
            utils.log_warning(f"Could not get AZ for subnet {subnet_id}: {e}")
            availability_zones.append(f"{subnet_id} (Unknown AZ)")

    # Get creation time
    created_time = lb.get('CreatedTime', datetime.datetime.now())

    # Get owner information
    owner_id = lb.get('OwnerId', 'N/A')
    owner_name = utils.get_account_name_formatted(owner_id)

    return {
        'Region': region,
        'Name': lb.get('LoadBalancerName', ''),
        'DNS Name': lb.get('DNSName', ''),
        'VPC ID': lb.get('VPCId', 'N/A'),
        'Availability Zones': ', '.join(availability_zones),
        'Type': 'Classic',
        'Date Created': created_time.strftime('%Y-%m-%d'),
        'Security Groups': ', '.join(security_groups) if security_groups else 'N/A',
        'Owner': owner_name
    }


def get_classic_load_balancers(region):
    """
    Get information about Classic Load Balancers in the specified AWS region.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list that ``main()`` cannot distinguish from a genuinely empty
    region, producing silent data loss (no file written). Region-level
    failures are allowed to raise so the caller can record the region as
    *failed* rather than *empty*. Per-LB errors are contained internally
    (logged and skipped).

    Args:
        region (str): AWS region

    Returns:
        list: List of dictionaries containing Classic Load Balancer information

    Raises:
        Exception: Any AWS/pagination error for the region (caller records it
            as a failed region and surfaces it; it is never masked as empty).
    """
    # Validate region is AWS
    if not utils.is_aws_region(region):
        utils.log_error(f"Invalid AWS region: {region}")
        return []

    elb_data = []

    # Create an ELB client for the specified region
    elb = utils.get_boto3_client('elb', region_name=region)

    # Describe all Classic Load Balancers
    paginator = elb.get_paginator('describe_load_balancers')
    all_lbs = []
    for page in paginator.paginate():
        all_lbs.extend(page.get('LoadBalancerDescriptions', []))

    # Process each LB. One malformed LB must not sink the region, so each is
    # built inside try/except; failures are logged and skipped.
    skipped = 0
    for lb in all_lbs:
        lb_name = lb.get('LoadBalancerName', 'Unknown')
        try:
            elb_data.append(_build_classic_lb_row(lb, region))
        except Exception as e:
            skipped += 1
            utils.log_error(
                f"Skipping Classic Load Balancer '{lb_name}' in {region} due to a processing error", e
            )
            continue

    if skipped:
        utils.log_warning(
            f"{skipped} of {len(all_lbs)} Classic Load Balancer(s) in {region} were skipped due to "
            "processing errors (see log above); the remaining load balancers were still collected."
        )

    return elb_data

def _build_albnlb_row(lb, region):
    """
    Build the export row for a single ALB/NLB.

    Extracted so the per-LB processing can be wrapped in try/except by the
    caller: a malformed load balancer must not sink the whole region's
    results. Every field is read with ``.get()`` and a safe default.

    Args:
        lb (dict): A single LoadBalancers entry from describe_load_balancers (elbv2).
        region (str): AWS region name.

    Returns:
        dict: The assembled load balancer row.
    """
    # Get load balancer type
    lb_type = lb.get('Type', 'Unknown')

    # Get security group names for ALBs (NLBs don't have security groups)
    sg_ids = lb.get('SecurityGroups', [])
    security_groups = []

    if sg_ids:
        sg_mapping = get_security_group_names(sg_ids, region)
        for sg_id in sg_ids:
            sg_name = sg_mapping.get(sg_id, "Unknown")
            security_groups.append(f"{sg_name} ({sg_id})")

    # Get subnet information
    availability_zones = []
    for az_info in lb.get('AvailabilityZones', []):
        subnet_id = az_info.get('SubnetId', '')
        zone_name = az_info.get('ZoneName', '')
        availability_zones.append(f"{subnet_id} ({zone_name})")

    # Get creation time
    created_time = lb.get('CreatedTime', datetime.datetime.now())

    # Get owner information from the ARN
    lb_arn = lb.get('LoadBalancerArn', '')
    owner_name = 'N/A'
    if lb_arn:
        # Parse owner from ARN
        try:
            arn_parts = lb_arn.split(':')
            if len(arn_parts) >= 5:
                owner_id = arn_parts[4]
                owner_name = utils.get_account_name_formatted(owner_id)
        except Exception:
            owner_name = 'N/A'

    return {
        'Region': region,
        'Name': lb.get('LoadBalancerName', ''),
        'DNS Name': lb.get('DNSName', ''),
        'VPC ID': lb.get('VpcId', 'N/A'),
        'Availability Zones': ', '.join(availability_zones),
        'Type': lb_type,
        'Date Created': created_time.strftime('%Y-%m-%d'),
        'Security Groups': ', '.join(security_groups) if security_groups else 'N/A',
        'Owner': owner_name
    }


def get_application_network_load_balancers(region):
    """
    Get information about Application and Network Load Balancers in the
    specified AWS region.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list that ``main()`` cannot distinguish from a genuinely empty
    region, producing silent data loss (no file written). Region-level
    failures are allowed to raise so the caller can record the region as
    *failed* rather than *empty*. Per-LB errors are contained internally
    (logged and skipped).

    Args:
        region (str): AWS region

    Returns:
        list: List of dictionaries containing ALB/NLB information

    Raises:
        Exception: Any AWS/pagination error for the region (caller records it
            as a failed region and surfaces it; it is never masked as empty).
    """
    # Validate region is AWS
    if not utils.is_aws_region(region):
        utils.log_error(f"Invalid AWS region: {region}")
        return []

    elb_data = []

    # Create an ELBv2 client for the specified region
    elbv2 = utils.get_boto3_client('elbv2', region_name=region)

    # Describe all ALBs and NLBs
    paginator = elbv2.get_paginator('describe_load_balancers')
    all_lbs = []
    for page in paginator.paginate():
        all_lbs.extend(page.get('LoadBalancers', []))

    # Process each LB. One malformed LB must not sink the region, so each is
    # built inside try/except; failures are logged and skipped.
    skipped = 0
    for lb in all_lbs:
        lb_name = lb.get('LoadBalancerName', 'Unknown')
        try:
            elb_data.append(_build_albnlb_row(lb, region))
        except Exception as e:
            skipped += 1
            utils.log_error(
                f"Skipping Application/Network Load Balancer '{lb_name}' in {region} due to a processing error", e
            )
            continue

    if skipped:
        utils.log_warning(
            f"{skipped} of {len(all_lbs)} Application/Network Load Balancer(s) in {region} were skipped due to "
            "processing errors (see log above); the remaining load balancers were still collected."
        )

    return elb_data

@utils.aws_error_handler("Collecting ELB target groups", default_return=[])
def get_target_groups(region):
    """
    Get ALB/NLB target group information in the specified region.

    Args:
        region (str): AWS region

    Returns:
        list: List of dictionaries containing target group information
    """
    if not utils.is_aws_region(region):
        return []

    tg_data = []
    elbv2 = utils.get_boto3_client('elbv2', region_name=region)

    paginator = elbv2.get_paginator('describe_target_groups')
    for page in paginator.paginate():
        for tg in page.get('TargetGroups', []):
            lb_arns = tg.get('LoadBalancerArns', [])
            tg_data.append({
                'Region': region,
                'Target Group Name': tg.get('TargetGroupName', ''),
                'Protocol': tg.get('Protocol', 'N/A'),
                'Port': tg.get('Port', 'N/A'),
                'VPC ID': tg.get('VpcId', 'N/A'),
                'Target Type': tg.get('TargetType', 'N/A'),
                'Health Check Protocol': tg.get('HealthCheckProtocol', 'N/A'),
                'Health Check Path': tg.get('HealthCheckPath', 'N/A'),
                'Load Balancer ARNs': ', '.join(lb_arns) if lb_arns else 'None',
                'Target Group ARN': tg.get('TargetGroupArn', ''),
            })

    return tg_data


@utils.aws_error_handler("Collecting ELB listeners", default_return=[])
def get_listeners(region):
    """
    Get ALB/NLB listener information in the specified region.

    Args:
        region (str): AWS region

    Returns:
        list: List of dictionaries containing listener information
    """
    if not utils.is_aws_region(region):
        return []

    listeners_data = []
    elbv2 = utils.get_boto3_client('elbv2', region_name=region)

    lb_paginator = elbv2.get_paginator('describe_load_balancers')
    lb_arns = []
    for page in lb_paginator.paginate():
        for lb in page.get('LoadBalancers', []):
            lb_arns.append((lb.get('LoadBalancerArn', ''), lb.get('LoadBalancerName', '')))

    for lb_arn, lb_name in lb_arns:
        try:
            listener_paginator = elbv2.get_paginator('describe_listeners')
            for page in listener_paginator.paginate(LoadBalancerArn=lb_arn):
                for listener in page.get('Listeners', []):
                    default_actions = listener.get('DefaultActions', [])
                    default_action_type = default_actions[0].get('Type', 'N/A') if default_actions else 'N/A'
                    listeners_data.append({
                        'Region': region,
                        'Load Balancer Name': lb_name,
                        'Protocol': listener.get('Protocol', 'N/A'),
                        'Port': listener.get('Port', 'N/A'),
                        'SSL Policy': listener.get('SslPolicy', 'N/A'),
                        'Default Action': default_action_type,
                        'Listener ARN': listener.get('ListenerArn', ''),
                    })
        except Exception as e:
            utils.log_warning(f"Could not get listeners for LB {lb_name}: {e}")

    return listeners_data


def main():
    """
    Main function to run the script
    """
    # Print the title screen and get the account name
    utils.setup_logging("elb-export")
    account_id, account_name = utils.print_script_banner("AWS ELB INVENTORY EXPORT")

    # Check for required dependencies
    if not utils.ensure_dependencies('pandas', 'openpyxl'):
        sys.exit(1)
    global pd
    import pandas as pd

    regions = utils.prompt_region_selection()

    if regions == 'back':

        sys.exit(10)

    if regions == 'exit':

        sys.exit(11)
    region_suffix = 'all'

    # Collect ELB data from all regions (Phase 4B: concurrent)
    utils.log_info("Collecting ELB data from all regions...")

    # Define region scan function
    def scan_region_elbs(region):
        utils.log_info(f"Processing AWS region: {region}")
        region_elbs = []

        # Get Classic Load Balancers
        utils.log_info("  Fetching Classic Load Balancers...")
        classic_elbs = get_classic_load_balancers(region)
        classic_count = len(classic_elbs)
        utils.log_info(f"  Found {classic_count} Classic Load Balancers.")
        region_elbs.extend(classic_elbs)

        # Get Application and Network Load Balancers
        utils.log_info("  Fetching Application and Network Load Balancers...")
        elbv2s = get_application_network_load_balancers(region)
        elbv2_count = len(elbv2s)
        utils.log_info(f"  Found {elbv2_count} Application and Network Load Balancers.")
        region_elbs.extend(elbv2s)

        return region_elbs

    # Use concurrent region scanning (with automatic fallback to sequential on
    # errors). collect_failures=True returns the regions that raised so a
    # failed collection is distinguishable from a genuinely empty account
    # (silent-data-loss bug, 07.15.2026 audit).
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=scan_region_elbs,
        show_progress=True,
        collect_failures=True,
    )

    # Flatten results and count totals
    all_elb_data = []
    total_classic_elbs = 0
    total_elbv2s = 0

    for region_elbs in region_results:
        for elb in region_elbs:
            if elb.get('Type') == 'Classic':
                total_classic_elbs += 1
            else:
                total_elbv2s += 1
        all_elb_data.extend(region_elbs)

    # Export whatever succeeded, then decide on exit status based on failures.
    if all_elb_data:
        # Convert to DataFrame
        df = pd.DataFrame(all_elb_data)
        df = df.sort_values(by=['Region', 'Type', 'Name'])

        # Collect target groups and listeners (Phase F: API coverage fix)
        utils.log_info("Collecting target groups...")
        tg_results = utils.scan_regions_concurrent(
            regions=regions,
            scan_function=get_target_groups,
            show_progress=True
        )
        all_tg_data = [tg for result in tg_results for tg in result]
        utils.log_success(f"Total target groups collected: {len(all_tg_data)}")

        utils.log_info("Collecting listeners...")
        listener_results = utils.scan_regions_concurrent(
            regions=regions,
            scan_function=get_listeners,
            show_progress=True
        )
        all_listener_data = [listener for result in listener_results for listener in result]
        utils.log_success(f"Total listeners collected: {len(all_listener_data)}")

        # Generate filename with current date
        current_date = datetime.datetime.now().strftime('%m.%d.%Y')
        filename = utils.create_export_filename(
            account_name,
            "elb",
            region_suffix,
            current_date
        )

        # Build multi-sheet workbook
        data_frames = {'Load Balancers': df}
        if all_tg_data:
            tg_df = pd.DataFrame(all_tg_data)
            tg_df = tg_df.sort_values(by=['Region', 'Target Group Name'])
            data_frames['Target Groups'] = tg_df
        if all_listener_data:
            listener_df = pd.DataFrame(all_listener_data)
            listener_df = listener_df.sort_values(by=['Region', 'Load Balancer Name', 'Port'])
            data_frames['Listeners'] = listener_df

        output_path = utils.save_multiple_dataframes_to_excel(data_frames, filename)

        if output_path:
            utils.log_success("AWS ELB data exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains data from {len(regions)} AWS region(s)")
            utils.log_info(f"Total Classic ELBs: {total_classic_elbs}")
            utils.log_info(f"Total ALB/NLB: {total_elbv2s}")
            utils.log_info(f"Total Load Balancers: {len(all_elb_data)}")
            print("\nScript execution completed.")
        else:
            utils.log_error("Failed to save the Excel file.")
    elif not failed_regions:
        # Genuinely empty account: every region succeeded and returned nothing.
        utils.log_warning("No Elastic Load Balancers found in any AWS region.")

    # If ANY region failed, make it loud: write a marker and exit non-zero,
    # even if some data was exported. A partial export that looks complete is
    # exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, "elb", failed_regions)
        print(
            "\nERROR: ELB export completed with failures — data is incomplete. "
            "See the *-elb-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
