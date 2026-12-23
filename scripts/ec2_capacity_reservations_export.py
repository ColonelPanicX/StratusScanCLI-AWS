#!/usr/bin/env python3
"""
EC2 Capacity Reservations Export Script

Exports AWS EC2 Capacity Reservations for on-demand capacity management:
- On-Demand Capacity Reservations (ODCRs)
- Capacity Reservation Groups/Fleets
- Capacity Block Reservations (for ML workloads)
- Reservation utilization and availability
- Instance type and availability zone details
- Tenancy and EBS optimization settings

Features:
- Complete capacity reservation inventory
- Utilization tracking (used vs total capacity)
- Expiration and renewal tracking
- Cost optimization insights
- Multi-region support
- Comprehensive multi-worksheet export

Note: Requires ec2:Describe*CapacityReservation* permissions
"""

import sys
from pathlib import Path
from typing import Any

# Standard utils import pattern
try:
    import utils
except ImportError:
    script_dir = Path(__file__).parent.absolute()
    if script_dir.name.lower() == 'scripts':
        sys.path.append(str(script_dir.parent))
    else:
        sys.path.append(str(script_dir))
    import utils

# IAM actions this module's AWS calls need (Issue #318). Checked against the code by
# tests/test_iam_actions_318.py; policies/ is generated from it (tools/build_policies.py).
REQUIRED_ACTIONS = [
    "ec2:DescribeCapacityReservationFleets",
    "ec2:DescribeCapacityReservations",
]

args = utils.parse_script_args("Export EC2 Capacity Reservations to Excel")

utils.setup_logging('ec2-capacity-reservations-export')


def _build_reservation_row(cr: dict, region: str) -> dict[str, Any]:
    """Build a single Capacity Reservation export row from a describe response."""
    # Calculate utilization
    total_capacity = cr.get('TotalInstanceCount', 0)
    available_capacity = cr.get('AvailableInstanceCount', 0)
    used_capacity = total_capacity - available_capacity
    utilization_pct = (used_capacity / total_capacity * 100) if total_capacity > 0 else 0

    # Format tags
    tags = []
    for tag in cr.get('Tags', []):
        tags.append(f"{tag.get('Key')}={tag.get('Value')}")

    return {
        'Region': region,
        'CapacityReservationId': cr.get('CapacityReservationId', 'N/A'),
        'CapacityReservationArn': cr.get('CapacityReservationArn', 'N/A'),
        'InstanceType': cr.get('InstanceType', 'N/A'),
        'AvailabilityZone': cr.get('AvailabilityZone', 'N/A'),
        'AvailabilityZoneId': cr.get('AvailabilityZoneId', 'N/A'),
        'State': cr.get('State', 'N/A'),
        'TotalInstanceCount': total_capacity,
        'AvailableInstanceCount': available_capacity,
        'UsedInstanceCount': used_capacity,
        'UtilizationPercent': f"{utilization_pct:.1f}%",
        'Tenancy': cr.get('Tenancy', 'default'),
        'EbsOptimized': cr.get('EbsOptimized', False),
        'EphemeralStorage': cr.get('EphemeralStorage', False),
        'InstancePlatform': cr.get('InstancePlatform', 'N/A'),
        'EndDate': cr.get('EndDate', 'N/A'),
        'EndDateType': cr.get('EndDateType', 'unlimited'),
        'InstanceMatchCriteria': cr.get('InstanceMatchCriteria', 'open'),
        'CreateDate': cr.get('CreateDate'),
        'StartDate': cr.get('StartDate', 'N/A'),
        'OwnerId': cr.get('OwnerId', 'N/A'),
        'PlacementGroupArn': cr.get('PlacementGroupArn', 'N/A'),
        'OutpostArn': cr.get('OutpostArn', 'N/A'),
        'CapacityReservationFleetId': cr.get('CapacityReservationFleetId', 'N/A'),
        'Tags': ', '.join(tags) if tags else 'N/A',
    }


def _scan_capacity_reservations_region(region: str) -> list[dict[str, Any]]:
    """
    Collect all EC2 Capacity Reservations in a single region.

    This is a primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the
    region as failed instead of silently reporting "no reservations" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed reservations are skipped (logged) rather than
    aborting the whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    ec2 = utils.get_boto3_client('ec2', region_name=region)
    reservations = []

    paginator = ec2.get_paginator('describe_capacity_reservations')
    for page in paginator.paginate():
        for cr in page.get('CapacityReservations', []):
            try:
                reservations.append(_build_reservation_row(cr, region))
            except Exception as e:
                # One malformed reservation is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed Capacity Reservation in {region}: "
                    f"{cr.get('CapacityReservationId', '<unknown>')}",
                    e,
                )
                continue

    return reservations


def collect_capacity_reservations(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect EC2 Capacity Reservations across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(reservations, failed_regions)`` where ``failed_regions`` is
        a list of ``(region, error_message)`` tuples.
    """
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_capacity_reservations_region,
        show_progress=True,
        collect_failures=True,
    )
    all_reservations = [r for result in region_results for r in result]
    return all_reservations, failed_regions


def _build_fleet_row(fleet: dict, region: str) -> dict[str, Any]:
    """Build a single Capacity Reservation Fleet export row from a describe response."""
    # Format tags
    tags = []
    for tag in fleet.get('Tags', []):
        tags.append(f"{tag.get('Key')}={tag.get('Value')}")

    return {
        'Region': region,
        'CapacityReservationFleetId': fleet.get('CapacityReservationFleetId', 'N/A'),
        'CapacityReservationFleetArn': fleet.get('CapacityReservationFleetArn', 'N/A'),
        'State': fleet.get('State', 'N/A'),
        'TotalTargetCapacity': fleet.get('TotalTargetCapacity', 0),
        'TotalFulfilledCapacity': fleet.get('TotalFulfilledCapacity', 0),
        'Tenancy': fleet.get('Tenancy', 'default'),
        'EndDate': fleet.get('EndDate', 'N/A'),
        'InstanceMatchCriteria': fleet.get('InstanceMatchCriteria', 'open'),
        'AllocationStrategy': fleet.get('AllocationStrategy', 'N/A'),
        'CreateTime': fleet.get('CreateTime'),
        'Tags': ', '.join(tags) if tags else 'N/A',
    }


def _scan_capacity_reservation_fleets_region(region: str) -> list[dict[str, Any]]:
    """
    Collect Capacity Reservation Fleets in a single region.

    This is a primary scope collector — same no-swallow contract as
    ``_scan_capacity_reservations_region``. A region-level API failure must
    propagate rather than being masked as "fleets not available here".
    Individual malformed fleets are skipped (logged), not fatal to the
    region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    ec2 = utils.get_boto3_client('ec2', region_name=region)
    fleets = []

    paginator = ec2.get_paginator('describe_capacity_reservation_fleets')
    for page in paginator.paginate():
        for fleet in page.get('CapacityReservationFleets', []):
            try:
                fleets.append(_build_fleet_row(fleet, region))
            except Exception as e:
                # One malformed fleet is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed Capacity Reservation Fleet in {region}: "
                    f"{fleet.get('CapacityReservationFleetId', '<unknown>')}",
                    e,
                )
                continue

    return fleets


def collect_capacity_reservation_fleets(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect Capacity Reservation Fleets across regions, surfacing failures.

    Uses ``collect_failures=True`` — same contract as
    ``collect_capacity_reservations``.

    Returns:
        tuple: ``(fleets, failed_regions)`` where ``failed_regions`` is a
        list of ``(region, error_message)`` tuples.
    """
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_capacity_reservation_fleets_region,
        show_progress=True,
        collect_failures=True,
    )
    all_fleets = [f for result in region_results for f in result]
    return all_fleets, failed_regions


@utils.aws_error_handler("Collecting capacity blocks", default_return=[])
def collect_capacity_blocks(region: str) -> list[dict[str, Any]]:
    """Collect Capacity Block Reservations (for ML workloads)."""
    ec2 = utils.get_boto3_client('ec2', region_name=region)
    blocks = []

    try:
        # Capacity blocks are filtered capacity reservations with specific criteria
        paginator = ec2.get_paginator('describe_capacity_reservations')
        for page in paginator.paginate(
            Filters=[
                {'Name': 'instance-match-criteria', 'Values': ['targeted']}
            ]
        ):
            for cr in page.get('CapacityReservations', []):
                # Check if this looks like a capacity block (has specific attributes)
                if cr.get('EndDateType') == 'limited' and cr.get('InstanceMatchCriteria') == 'targeted':
                    blocks.append({
                        'Region': region,
                        'CapacityReservationId': cr.get('CapacityReservationId', 'N/A'),
                        'InstanceType': cr.get('InstanceType', 'N/A'),
                        'AvailabilityZone': cr.get('AvailabilityZone', 'N/A'),
                        'State': cr.get('State', 'N/A'),
                        'TotalInstanceCount': cr.get('TotalInstanceCount', 0),
                        'StartDate': cr.get('StartDate', 'N/A'),
                        'EndDate': cr.get('EndDate', 'N/A'),
                        'InstancePlatform': cr.get('InstancePlatform', 'N/A'),
                    })
    except Exception:
        pass

    return blocks


def _run_export(account_id: str, account_name: str, regions: list[str]) -> None:
    """Collect EC2 Capacity Reservation data and write the Excel export."""
    utils.log_info(f"Scanning {len(regions)} region(s) for EC2 Capacity Reservations...")

    # STEP 1: Collect Capacity Reservations (primary scope — region failures
    # must propagate as failed_regions, never collapse into "empty").
    all_reservations, failed_reservation_regions = collect_capacity_reservations(regions)
    utils.log_info(f"Total capacity reservations found: {len(all_reservations)}")

    # STEP 2: Collect Capacity Reservation Fleets (primary scope — same
    # no-swallow contract).
    all_fleets, failed_fleet_regions = collect_capacity_reservation_fleets(regions)
    utils.log_info(f"Total capacity fleets found: {len(all_fleets)}")

    # Combine both scopes' failures into ONE list so a single FAILED marker
    # and exit code cover the whole export (see
    # .collab/audit/07.16.2026-silent-collection-failure-blast-radius.md).
    failed_regions = failed_reservation_regions + failed_fleet_regions

    # STEP 3: Collect capacity blocks (enrichment — degrades gracefully; a
    # region-level failure here does not fail the whole export).
    all_blocks = []
    for idx, region in enumerate(regions, 1):
        utils.log_info(f"[{idx}/{len(regions)}] Processing region for capacity blocks: {region}")
        blocks = collect_capacity_blocks(region)
        if blocks:
            utils.log_info(f"  Found {len(blocks)} capacity block(s)")
            all_blocks.extend(blocks)

    if not all_reservations and not all_fleets and not failed_regions:
        utils.log_warning("No EC2 Capacity Reservations found in any selected region.")
        utils.log_info("Creating empty export file...")

    utils.log_info(f"Total capacity blocks found: {len(all_blocks)}")

    # Create DataFrames
    df_reservations = utils.prepare_dataframe_for_export(pd.DataFrame(all_reservations))
    df_fleets = utils.prepare_dataframe_for_export(pd.DataFrame(all_fleets))
    df_blocks = utils.prepare_dataframe_for_export(pd.DataFrame(all_blocks))

    # Create summary
    summary_data = []
    summary_data.append({'Metric': 'Total Capacity Reservations', 'Value': len(all_reservations)})
    summary_data.append({'Metric': 'Total Capacity Fleets', 'Value': len(all_fleets)})
    summary_data.append({'Metric': 'Total Capacity Blocks', 'Value': len(all_blocks)})
    summary_data.append({'Metric': 'Regions Scanned', 'Value': len(regions)})

    if not df_reservations.empty:
        active_reservations = len(df_reservations[df_reservations['State'] == 'active'])
        expired_reservations = len(df_reservations[df_reservations['State'] == 'expired'])
        pending_reservations = len(df_reservations[df_reservations['State'] == 'pending'])

        summary_data.append({'Metric': 'Active Reservations', 'Value': active_reservations})
        summary_data.append({'Metric': 'Expired Reservations', 'Value': expired_reservations})
        summary_data.append({'Metric': 'Pending Reservations', 'Value': pending_reservations})

        # Calculate total capacity
        total_instances = df_reservations['TotalInstanceCount'].sum() if 'TotalInstanceCount' in df_reservations.columns else 0
        used_instances = df_reservations['UsedInstanceCount'].sum() if 'UsedInstanceCount' in df_reservations.columns else 0

        summary_data.append({'Metric': 'Total Reserved Capacity', 'Value': int(total_instances)})
        summary_data.append({'Metric': 'Total Used Capacity', 'Value': int(used_instances)})

        # Find underutilized reservations
        if 'UtilizationPercent' in df_reservations.columns:
            # Extract numeric value from percentage string
            df_reservations['UtilizationNumeric'] = df_reservations['UtilizationPercent'].str.rstrip('%').astype(float)
            underutilized = len(df_reservations[
                (df_reservations['State'] == 'active') &
                (df_reservations['UtilizationNumeric'] < 50)
            ])
            summary_data.append({'Metric': 'Underutilized Reservations (<50%)', 'Value': underutilized})

    df_summary = utils.prepare_dataframe_for_export(pd.DataFrame(summary_data))

    # Create filtered views
    df_active = pd.DataFrame()
    df_underutilized = pd.DataFrame()

    if not df_reservations.empty:
        df_active = df_reservations[df_reservations['State'] == 'active']

        # Underutilized reservations
        if 'UtilizationNumeric' in df_reservations.columns:
            df_underutilized = df_reservations[
                (df_reservations['State'] == 'active') &
                (df_reservations['UtilizationNumeric'] < 50)
            ][df_reservations.columns.difference(['UtilizationNumeric'])]  # Remove temp column

    # Remove temp column if it exists
    if 'UtilizationNumeric' in df_reservations.columns:
        df_reservations = df_reservations.drop(columns=['UtilizationNumeric'])

    # Export to Excel
    filename = utils.create_export_filename(account_name, 'ec2-capacity-reservations', 'all')

    sheets = {
        'Summary': df_summary,
        'All Reservations': df_reservations,
        'Active Reservations': df_active,
        'Underutilized': df_underutilized,
        'Capacity Fleets': df_fleets,
        'Capacity Blocks': df_blocks,
    }

    utils.save_multiple_dataframes_to_excel(sheets, filename)

    utils.log_info(f"  Capacity Reservations: {len(all_reservations)}")
    utils.log_info(f"  Capacity Fleets: {len(all_fleets)}")
    utils.log_info(f"  Capacity Blocks: {len(all_blocks)}")

    utils.log_success("EC2 Capacity Reservations export completed successfully!")

    # If ANY region failed either capacity-reservation scope, make it loud:
    # write a marker and exit non-zero, even though the workbook (with its
    # always-written Summary sheet) already landed. A partial export that
    # looks complete is exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'ec2-capacity-reservations', failed_regions)
        print(
            "\nERROR: EC2 Capacity Reservations export completed with failures — data is incomplete. "
            "See the *-ec2-capacity-reservations-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    """Main execution function — 3-step state machine (region -> confirm -> export)."""
    try:
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            return
        global pd
        import pandas as pd
        account_id, account_name = utils.print_script_banner("AWS EC2 CAPACITY RESERVATIONS EXPORT")

        step = 1
        regions = None

        while True:
            if step == 1:
                result = utils.prompt_region_selection(service_name="EC2 Capacity Reservations")
                if result == 'back':
                    sys.exit(10)
                if result == 'exit':
                    sys.exit(11)
                regions = result
                step = 2

            elif step == 2:
                region_str = regions[0] if len(regions) == 1 else f"{len(regions)} regions"
                msg = f"Ready to export EC2 Capacity Reservations ({region_str})."
                result = utils.prompt_confirmation(msg)
                if result == 'back':
                    step = 1
                    continue
                if result == 'exit':
                    sys.exit(11)
                step = 3

            elif step == 3:
                _run_export(account_id, account_name, regions)
                break

    except KeyboardInterrupt:
        print("\n\nScript interrupted by user. Exiting...")
        sys.exit(0)
    except SystemExit:
        raise
    except Exception as e:
        utils.log_error("Unexpected error occurred", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
