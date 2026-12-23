#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS Transit Gateway Export Tool
Date: NOV-09-2025

Description:
This script exports AWS Transit Gateway information from all regions into an Excel file with
multiple worksheets. The output includes Transit Gateway configurations, attachments,
route tables, routes, and peering connections.

Features:
- Transit Gateway overview with configurations and state
- VPC attachments with association details
- VPN attachments
- Direct Connect Gateway attachments
- Peering attachments (inter-region and cross-account)
- Route tables and propagations
- Route entries with CIDR blocks and attachment targets
- Resource sharing information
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
    "ec2:DescribeTransitGatewayAttachments",
    "ec2:DescribeTransitGatewayRouteTables",
    "ec2:DescribeTransitGateways",
    "ec2:SearchTransitGatewayRoutes",
]

args = utils.parse_script_args("Export Transit Gateways and attachments to Excel")


def _build_tgw_row(tgw: dict, region: str) -> dict[str, Any]:
    """Build a single Transit Gateway export row from a describe response."""
    tgw_id = tgw.get('TransitGatewayId', '')
    print(f"  Processing Transit Gateway: {tgw_id}")

    # Extract basic information
    state = tgw.get('State', '')
    description = tgw.get('Description', 'N/A')
    owner_id = tgw.get('OwnerId', '')
    owner_name = utils.get_account_name_formatted(owner_id)

    # Creation time
    creation_time = tgw.get('CreationTime', '')
    if creation_time:
        creation_time = creation_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_time, datetime.datetime) else str(creation_time)

    # Options
    options = tgw.get('Options', {})
    amazon_side_asn = options.get('AmazonSideAsn', 'N/A')
    default_route_table_association = options.get('DefaultRouteTableAssociation', 'N/A')
    default_route_table_propagation = options.get('DefaultRouteTablePropagation', 'N/A')
    vpn_ecmp_support = options.get('VpnEcmpSupport', 'N/A')
    dns_support = options.get('DnsSupport', 'N/A')
    auto_accept_shared_attachments = options.get('AutoAcceptSharedAttachments', 'N/A')
    multicast_support = options.get('MulticastSupport', 'N/A')

    # Default route table IDs
    association_default_rt = options.get('AssociationDefaultRouteTableId', 'N/A')
    propagation_default_rt = options.get('PropagationDefaultRouteTableId', 'N/A')

    # CIDR blocks
    transit_gateway_cidr_blocks = options.get('TransitGatewayCidrBlocks', [])
    cidr_blocks_str = ', '.join(transit_gateway_cidr_blocks) if transit_gateway_cidr_blocks else 'N/A'

    # Get tags
    tags = tgw.get('Tags', [])
    name_tag = 'N/A'
    for tag in tags:
        if tag.get('Key') == 'Name':
            name_tag = tag.get('Value')
            break

    return {
        'Region': region,
        'Transit Gateway ID': tgw_id,
        'Name': name_tag,
        'State': state,
        'Description': description,
        'Owner Account': owner_name,
        'Amazon Side ASN': amazon_side_asn,
        'CIDR Blocks': cidr_blocks_str,
        'Default Route Table Association': default_route_table_association,
        'Default Route Table Propagation': default_route_table_propagation,
        'Association Default RT ID': association_default_rt,
        'Propagation Default RT ID': propagation_default_rt,
        'VPN ECMP Support': vpn_ecmp_support,
        'DNS Support': dns_support,
        'Auto Accept Shared Attachments': auto_accept_shared_attachments,
        'Multicast Support': multicast_support,
        'Creation Time': creation_time
    }


def scan_transit_gateways_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan Transit Gateways in a single AWS region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no Transit Gateways" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed Transit Gateways are skipped (logged) rather than
    aborting the whole region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of Transit Gateway dictionaries for this region
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    region_tgws = []

    ec2 = utils.get_boto3_client('ec2', region_name=region)

    # Get Transit Gateways in the region
    paginator = ec2.get_paginator('describe_transit_gateways')
    tgw_count = 0

    for page in paginator.paginate():
        tgws = page.get('TransitGateways', [])
        tgw_count += len(tgws)

        for tgw in tgws:
            try:
                region_tgws.append(_build_tgw_row(tgw, region))
            except Exception as e:
                # One malformed Transit Gateway is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed Transit Gateway in {region}: "
                    f"{tgw.get('TransitGatewayId', '<unknown>')}",
                    e,
                )
                continue

    print(f"  Found {tgw_count} Transit Gateways")

    utils.log_info(f"Found {len(region_tgws)} Transit Gateways in {region}")
    return region_tgws


def collect_transit_gateways(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect Transit Gateway information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Args:
        regions: List of AWS regions to scan

    Returns:
        tuple: ``(tgws, failed_regions)`` where ``failed_regions`` is a list of
        ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING TRANSIT GATEWAYS ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=scan_transit_gateways_in_region,
        show_progress=True,
        collect_failures=True,
    )
    all_tgws = [tgw for result in region_results for tgw in result]

    utils.log_success(f"Total Transit Gateways collected: {len(all_tgws)}")
    return all_tgws, failed_regions


def scan_transit_gateway_attachments_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan Transit Gateway attachments in a single AWS region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of attachment dictionaries for this region
    """
    region_attachments = []

    try:
        ec2 = utils.get_boto3_client('ec2', region_name=region)

        # Get Transit Gateway attachments
        paginator = ec2.get_paginator('describe_transit_gateway_attachments')
        attachment_count = 0

        for page in paginator.paginate():
            attachments = page.get('TransitGatewayAttachments', [])
            attachment_count += len(attachments)

            for attachment in attachments:
                attachment_id = attachment.get('TransitGatewayAttachmentId', '')
                tgw_id = attachment.get('TransitGatewayId', '')
                resource_type = attachment.get('ResourceType', '')

                print(f"  Processing attachment: {attachment_id} ({resource_type})")

                # Extract basic information
                state = attachment.get('State', '')
                resource_id = attachment.get('ResourceId', 'N/A')
                resource_owner_id = attachment.get('ResourceOwnerId', '')
                resource_owner_name = utils.get_account_name_formatted(resource_owner_id)
                tgw_owner_id = attachment.get('TransitGatewayOwnerId', '')
                tgw_owner_name = utils.get_account_name_formatted(tgw_owner_id)

                # Creation time
                creation_time = attachment.get('CreationTime', '')
                if creation_time:
                    creation_time = creation_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_time, datetime.datetime) else str(creation_time)

                # Association
                association = attachment.get('Association', {})
                route_table_id = association.get('TransitGatewayRouteTableId', 'N/A')
                association_state = association.get('State', 'N/A')

                # Get tags
                tags = attachment.get('Tags', [])
                name_tag = 'N/A'
                for tag in tags:
                    if tag['Key'] == 'Name':
                        name_tag = tag['Value']
                        break

                region_attachments.append({
                    'Region': region,
                    'Attachment ID': attachment_id,
                    'Name': name_tag,
                    'Transit Gateway ID': tgw_id,
                    'Resource Type': resource_type,
                    'Resource ID': resource_id,
                    'State': state,
                    'Resource Owner': resource_owner_name,
                    'TGW Owner': tgw_owner_name,
                    'Route Table ID': route_table_id,
                    'Association State': association_state,
                    'Creation Time': creation_time
                })

        print(f"  Found {attachment_count} attachments")

    except Exception as e:
        utils.log_error(f"Error processing region {region} for attachments", e)

    utils.log_info(f"Found {len(region_attachments)} attachments in {region}")
    return region_attachments


@utils.aws_error_handler("Collecting Transit Gateway attachments", default_return=[])
def collect_transit_gateway_attachments(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect Transit Gateway attachment information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with attachment information
    """
    print("\n=== COLLECTING TRANSIT GATEWAY ATTACHMENTS ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    all_attachments = []
    for region_data in utils.scan_regions_concurrent(
        regions=regions,
        scan_function=scan_transit_gateway_attachments_in_region,
    ):
        all_attachments.extend(region_data)

    utils.log_success(f"Total attachments collected: {len(all_attachments)}")
    return all_attachments


def scan_transit_gateway_route_tables_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan Transit Gateway route tables in a single AWS region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of route table dictionaries for this region
    """
    region_route_tables = []

    try:
        ec2 = utils.get_boto3_client('ec2', region_name=region)

        # Get Transit Gateway route tables
        paginator = ec2.get_paginator('describe_transit_gateway_route_tables')
        rt_count = 0

        for page in paginator.paginate():
            route_tables = page.get('TransitGatewayRouteTables', [])
            rt_count += len(route_tables)

            for rt in route_tables:
                rt_id = rt.get('TransitGatewayRouteTableId', '')
                tgw_id = rt.get('TransitGatewayId', '')

                print(f"  Processing route table: {rt_id}")

                # Extract basic information
                state = rt.get('State', '')
                default_association_rt = rt.get('DefaultAssociationRouteTable', False)
                default_propagation_rt = rt.get('DefaultPropagationRouteTable', False)

                # Creation time
                creation_time = rt.get('CreationTime', '')
                if creation_time:
                    creation_time = creation_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(creation_time, datetime.datetime) else str(creation_time)

                # Get tags
                tags = rt.get('Tags', [])
                name_tag = 'N/A'
                for tag in tags:
                    if tag['Key'] == 'Name':
                        name_tag = tag['Value']
                        break

                region_route_tables.append({
                    'Region': region,
                    'Route Table ID': rt_id,
                    'Name': name_tag,
                    'Transit Gateway ID': tgw_id,
                    'State': state,
                    'Default Association RT': default_association_rt,
                    'Default Propagation RT': default_propagation_rt,
                    'Creation Time': creation_time
                })

        print(f"  Found {rt_count} route tables")

    except Exception as e:
        utils.log_error(f"Error processing region {region} for route tables", e)

    utils.log_info(f"Found {len(region_route_tables)} route tables in {region}")
    return region_route_tables


@utils.aws_error_handler("Collecting Transit Gateway route tables", default_return=[])
def collect_transit_gateway_route_tables(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect Transit Gateway route table information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with route table information
    """
    print("\n=== COLLECTING TRANSIT GATEWAY ROUTE TABLES ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    all_route_tables = []
    for region_data in utils.scan_regions_concurrent(
        regions=regions,
        scan_function=scan_transit_gateway_route_tables_in_region,
    ):
        all_route_tables.extend(region_data)

    utils.log_success(f"Total route tables collected: {len(all_route_tables)}")
    return all_route_tables


def scan_transit_gateway_routes_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan Transit Gateway routes in a single AWS region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of route dictionaries for this region
    """
    region_routes = []

    try:
        ec2 = utils.get_boto3_client('ec2', region_name=region)

        # First get all route tables
        paginator = ec2.get_paginator('describe_transit_gateway_route_tables')

        for page in paginator.paginate():
            route_tables = page.get('TransitGatewayRouteTables', [])

            for rt in route_tables:
                rt_id = rt.get('TransitGatewayRouteTableId', '')
                tgw_id = rt.get('TransitGatewayId', '')

                print(f"  Searching routes in route table: {rt_id}")

                try:
                    # Get routes for this route table
                    # MaxResults 1000 is the API maximum. Newer SDKs follow
                    # NextToken; an SDK without it can return only 1000 routes
                    # and sets AdditionalRoutesAvailable, which is a recorded
                    # failure rather than a silently short route table.
                    routes = []
                    for routes_page in utils.iter_pages(
                        ec2, 'search_transit_gateway_routes',
                        TransitGatewayRouteTableId=rt_id,
                        MaxResults=1000,
                        Filters=[
                            {
                                'Name': 'state',
                                'Values': ['active', 'blackhole']
                            }
                        ],
                    ):
                        routes.extend(routes_page.get('Routes', []))
                        if routes_page.get('AdditionalRoutesAvailable') and not routes_page.get('NextToken'):
                            utils.record_collection_failure(
                                f"ec2:SearchTransitGatewayRoutes {rt_id} ({region})",
                                "more routes exist than the 1000 returned and this SDK "
                                "cannot page them; upgrade boto3/botocore",
                            )

                    for route in routes:
                        destination_cidr = route.get('DestinationCidrBlock', 'N/A')
                        route_type = route.get('Type', '')
                        state = route.get('State', '')

                        # Get attachment information
                        attachments = route.get('TransitGatewayAttachments', [])
                        if attachments:
                            for att in attachments:
                                attachment_id = att.get('TransitGatewayAttachmentId', 'N/A')
                                resource_id = att.get('ResourceId', 'N/A')
                                resource_type = att.get('ResourceType', 'N/A')

                                region_routes.append({
                                    'Region': region,
                                    'Route Table ID': rt_id,
                                    'Transit Gateway ID': tgw_id,
                                    'Destination CIDR': destination_cidr,
                                    'Type': route_type,
                                    'State': state,
                                    'Attachment ID': attachment_id,
                                    'Resource Type': resource_type,
                                    'Resource ID': resource_id
                                })
                        else:
                            # Route without attachment (e.g., blackhole)
                            region_routes.append({
                                'Region': region,
                                'Route Table ID': rt_id,
                                'Transit Gateway ID': tgw_id,
                                'Destination CIDR': destination_cidr,
                                'Type': route_type,
                                'State': state,
                                'Attachment ID': 'N/A',
                                'Resource Type': 'N/A',
                                'Resource ID': 'N/A'
                            })

                except Exception as e:
                    utils.log_error(f"Error getting routes for route table {rt_id}", e)

    except Exception as e:
        utils.log_error(f"Error processing region {region} for routes", e)

    utils.log_info(f"Found {len(region_routes)} routes in {region}")
    return region_routes


@utils.aws_error_handler("Collecting Transit Gateway routes", default_return=[])
def collect_transit_gateway_routes(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect Transit Gateway route information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with route information
    """
    print("\n=== COLLECTING TRANSIT GATEWAY ROUTES ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    all_routes = []
    for region_data in utils.scan_regions_concurrent(
        regions=regions,
        scan_function=scan_transit_gateway_routes_in_region,
    ):
        all_routes.extend(region_data)

    utils.log_success(f"Total routes collected: {len(all_routes)}")
    return all_routes


def export_transit_gateway_data(account_id: str, account_name: str):
    """
    Export Transit Gateway information to an Excel file.

    Args:
        account_id: The AWS account ID
        account_name: The AWS account name
    """
    # Ask for region selection
    print("\n" + "=" * 60)
    print("AWS Region Selection:")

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

    # STEP 1: Collect Transit Gateways (primary scope — region failures must
    # propagate as failed_regions, never collapse into "empty").
    tgws, failed_regions = collect_transit_gateways(regions)
    if tgws:
        data_frames['Transit Gateways'] = pd.DataFrame(tgws)

    # STEP 2: Collect attachments (enrichment — degrades gracefully)
    attachments = collect_transit_gateway_attachments(regions)
    if attachments:
        data_frames['Attachments'] = pd.DataFrame(attachments)

    # STEP 3: Collect route tables (enrichment — degrades gracefully)
    route_tables = collect_transit_gateway_route_tables(regions)
    if route_tables:
        data_frames['Route Tables'] = pd.DataFrame(route_tables)

    # STEP 4: Collect routes (enrichment — degrades gracefully)
    routes = collect_transit_gateway_routes(regions)
    if routes:
        data_frames['Routes'] = pd.DataFrame(routes)

    # Export whatever succeeded first — a partial export is required even when
    # some regions failed (see the silent-collection-failure blast-radius audit).
    if data_frames:
        # STEP 5: Prepare all DataFrames for export
        for sheet_name in data_frames:
            data_frames[sheet_name] = utils.prepare_dataframe_for_export(data_frames[sheet_name])

        # STEP 6: Create filename and export
        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        final_excel_file = utils.create_export_filename(
            account_name,
            'transit-gateway',
            region_suffix,
            current_date
        )

        # Save using utils module for consistent formatting
        try:
            output_path = utils.save_multiple_dataframes_to_excel(
                utils.with_coverage_notes(data_frames, [
                    ('Routes', 'Only routes in state active or blackhole are listed; routes in any '
                               'other state are not collected. Every route table is read to the last page.'),
                ]),
                final_excel_file,
            )

            if output_path:
                utils.log_success("Transit Gateway data exported successfully!")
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
        utils.log_warning("No Transit Gateway data was collected. Nothing to export.")
        print("\nNo Transit Gateways found in the selected region(s).")

    # If ANY region failed the primary Transit Gateway scope collection, make
    # it loud: write a marker and exit non-zero, even if some data was
    # exported. A partial export that looks complete is exactly the failure
    # mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'transit-gateway', failed_regions)
        print(
            "\nERROR: Transit Gateway export completed with failures — data is incomplete. "
            "See the *-transit-gateway-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    # Initialize logging
    utils.setup_logging("transit-gateway-export")
    SCRIPT_START_TIME = datetime.datetime.now()
    utils.log_script_start("transit-gateway-export.py", "AWS Transit Gateway Export Tool")

    try:
        # Print title and get account information
        account_id, account_name = utils.print_script_banner("AWS TRANSIT GATEWAY EXPORT")

        # Check and install dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Check if account name is unknown
        if account_name == "unknown" and not utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False):
            print("Exiting script...")
            sys.exit(0)

        # Export Transit Gateway data
        export_transit_gateway_data(account_id, account_name)

        print("\nTransit Gateway export script execution completed.")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        utils.log_info("Script cancelled by user")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
    finally:
        utils.log_script_end("transit-gateway-export.py", SCRIPT_START_TIME)


if __name__ == "__main__":
    main()
