#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS CloudTrail Export Tool
Date: NOV-16-2025

Description:
This script exports AWS CloudTrail configuration information from all regions into an Excel
file with multiple worksheets. The output includes trails, event selectors, logging
configurations, and insights.

Features:
- CloudTrail trails with logging status and configurations
- Event selectors for management and data events
- Multi-region and organization trails
- S3 bucket configurations and encryption
- CloudWatch Logs integration
- Insight selectors for anomaly detection
- Event data stores for CloudTrail Lake
- Phase 4B: Concurrent region scanning (4x-10x performance improvement)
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
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetEventSelectors",
    "cloudtrail:GetInsightSelectors",
    "cloudtrail:GetTrailStatus",
    "cloudtrail:ListEventDataStores",
    "cloudtrail:ListTrails",
]

args = utils.parse_script_args("Export CloudTrail trails and event history to Excel")


def _build_trail_row(ct_client, trail_summary: dict[str, Any], region: str) -> dict[str, Any]:
    """
    Build the export row for a single CloudTrail trail.

    Extracted so the per-trail processing can be wrapped in try/except by
    the caller: a malformed/inaccessible trail is logged and skipped rather
    than discarding the whole region's results. Every field is read with
    ``.get()`` and a safe default for the same reason.

    Args:
        ct_client: boto3 CloudTrail client for the region.
        trail_summary: A single Trails entry from list_trails.
        region: AWS region name.

    Returns:
        dict: The assembled trail row.
    """
    trail_arn = trail_summary.get('TrailARN', '')
    trail_name = trail_summary.get('Name', '')

    utils.log_info(f"Processing trail: {trail_name} in {region}")

    # Get trail status
    status_response = ct_client.get_trail_status(Name=trail_arn)

    is_logging = status_response.get('IsLogging', False)
    latest_delivery_time = status_response.get('LatestDeliveryTime', '')
    if latest_delivery_time:
        latest_delivery_time = latest_delivery_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(latest_delivery_time, datetime.datetime) else str(latest_delivery_time)

    latest_notification_time = status_response.get('LatestNotificationTime', '')
    if latest_notification_time:
        latest_notification_time = latest_notification_time.strftime('%Y-%m-%d %H:%M:%S') if isinstance(latest_notification_time, datetime.datetime) else str(latest_notification_time)

    # Get trail details
    trail_list = ct_client.describe_trails(trailNameList=[trail_name])
    trail_details = (trail_list.get('trailList') or [{}])[0]

    # S3 bucket
    s3_bucket = trail_details.get('S3BucketName', '')

    # S3 key prefix
    s3_prefix = trail_details.get('S3KeyPrefix', 'N/A')

    # SNS topic
    sns_topic = trail_details.get('SnsTopicARN', 'N/A')

    # CloudWatch Logs
    log_group_arn = trail_details.get('CloudWatchLogsLogGroupArn', 'N/A')
    log_role_arn = trail_details.get('CloudWatchLogsRoleArn', 'N/A')

    # KMS key
    kms_key_id = trail_details.get('KmsKeyId', 'N/A')

    # Multi-region trail
    is_multi_region = trail_details.get('IsMultiRegionTrail', False)

    # Organization trail
    is_organization_trail = trail_details.get('IsOrganizationTrail', False)

    # Home region
    home_region = trail_details.get('HomeRegion', region)

    # Log file validation
    log_file_validation = trail_details.get('LogFileValidationEnabled', False)

    # Include global service events
    include_global_events = trail_details.get('IncludeGlobalServiceEvents', False)

    # Has custom event selectors
    has_custom_selectors = trail_details.get('HasCustomEventSelectors', False)

    # Has insight selectors
    has_insight_selectors = trail_details.get('HasInsightSelectors', False)

    return {
        'Region': region,
        'Trail Name': trail_name,
        'Trail ARN': trail_arn,
        'Home Region': home_region,
        'Is Logging': is_logging,
        'Multi-Region': is_multi_region,
        'Organization Trail': is_organization_trail,
        'S3 Bucket': s3_bucket,
        'S3 Prefix': s3_prefix,
        'Log File Validation': log_file_validation,
        'KMS Encryption': 'Yes' if kms_key_id != 'N/A' else 'No',
        'KMS Key ID': kms_key_id,
        'CloudWatch Logs': 'Yes' if log_group_arn != 'N/A' else 'No',
        'Log Group ARN': log_group_arn,
        'Log Role ARN': log_role_arn,
        'SNS Topic': sns_topic,
        'Include Global Events': include_global_events,
        'Has Custom Selectors': has_custom_selectors,
        'Has Insight Selectors': has_insight_selectors,
        'Latest Delivery': latest_delivery_time if latest_delivery_time else 'Never',
        'Latest Notification': latest_notification_time if latest_notification_time else 'Never'
    }


def collect_trails_from_region(region: str) -> list[dict[str, Any]]:
    """
    Collect CloudTrail trail information from a single AWS region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no CloudTrail trails" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed/inaccessible trails are skipped (logged) rather than
    aborting the whole region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of dictionaries with trail information

    Raises:
        Exception: Any AWS/pagination error for the region (caller records it
            as a failed region and surfaces it; it is never masked as empty).
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    trails_data = []

    ct_client = utils.get_boto3_client('cloudtrail', region_name=region)

    # List trails
    trails = [
        t for page in utils.iter_pages(ct_client, 'list_trails') for t in page.get('Trails', [])
    ]

    for trail_summary in trails:
        trail_name = trail_summary.get('Name', '')

        try:
            trails_data.append(_build_trail_row(ct_client, trail_summary, region))
        except Exception as e:
            # One malformed/inaccessible trail is skipped, not fatal to the region.
            utils.log_warning(f"Could not get details for trail {trail_name}: {e}")
            continue

    utils.log_info(f"Found {len(trails_data)} trails in {region}")
    return trails_data


def collect_trails(regions: list[str]) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    """
    Collect CloudTrail trail information from AWS regions using concurrent scanning.

    Uses ``collect_failures=True``: ``collect_trails_from_region`` raises on a
    region-level failure so that failure is recorded and surfaced by the
    caller, never silently collapsed into "no trails" (see
    .collab/audit/07.16.2026-silent-collection-failure-blast-radius.md).

    Args:
        regions: List of AWS regions to scan

    Returns:
        tuple: (trails, failed_regions) where trails is deduplicated by Trail
            ARN and failed_regions is a list of (region, error_message)
            tuples for regions whose scan raised.
    """
    print("\n=== COLLECTING CLOUDTRAIL TRAILS ===")
    utils.log_info(f"Scanning {len(regions)} regions for CloudTrail trails...")

    # Use concurrent region scanning
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_trails_from_region,
        show_progress=True,
        collect_failures=True,
    )

    # Flatten results and deduplicate by Trail ARN (for multi-region trails)
    all_trails = []
    seen_trail_arns = set()

    for trails_in_region in region_results:
        for trail in trails_in_region:
            trail_arn = trail.get('Trail ARN', '')
            if trail_arn and trail_arn not in seen_trail_arns:
                seen_trail_arns.add(trail_arn)
                all_trails.append(trail)
            elif not trail_arn:
                # If no ARN, include it anyway (shouldn't happen but handle gracefully)
                all_trails.append(trail)

    utils.log_success(f"Total CloudTrail trails collected (deduplicated): {len(all_trails)}")
    return all_trails, failed_regions


@utils.aws_error_handler("Collecting event selectors from region", default_return=[])
def collect_event_selectors_from_region(region: str) -> list[dict[str, Any]]:
    """
    Collect CloudTrail event selector information from a single region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of dictionaries with event selector information
    """
    if not utils.is_aws_region(region):
        return []

    selectors_data = []

    ct_client = utils.get_boto3_client('cloudtrail', region_name=region)

    # List trails
    trails = [
        t for page in utils.iter_pages(ct_client, 'list_trails') for t in page.get('Trails', [])
    ]

    for trail_summary in trails:
        trail_arn = trail_summary.get('TrailARN', '')
        trail_name = trail_summary.get('Name', '')

        try:
            # Get event selectors
            selectors_response = ct_client.get_event_selectors(TrailName=trail_name)

            event_selectors = selectors_response.get('EventSelectors', [])

            for i, selector in enumerate(event_selectors):
                read_write_type = selector.get('ReadWriteType', 'All')
                include_management_events = selector.get('IncludeManagementEvents', True)

                # Data resources
                data_resources = selector.get('DataResources', [])
                data_resource_count = len(data_resources)

                # Exclude management event sources
                exclude_sources = selector.get('ExcludeManagementEventSources', [])
                exclude_sources_str = ', '.join(exclude_sources) if exclude_sources else 'None'

                selectors_data.append({
                    'Region': region,
                    'Trail Name': trail_name,
                    'Trail ARN': trail_arn,
                    'Selector Type': 'Basic',
                    'Selector Index': i,
                    'Read/Write Type': read_write_type,
                    'Include Management Events': include_management_events,
                    'Data Resource Count': data_resource_count,
                    'Exclude Sources': exclude_sources_str
                })

            # A trail uses EventSelectors or AdvancedEventSelectors, never both.
            # Trails configured with advanced selectors (all newer data-event
            # setups) were previously omitted (#325, X-H20). Field selectors are
            # kept with their operators.
            for i, adv in enumerate(selectors_response.get('AdvancedEventSelectors', [])):
                field_parts = []
                for fs in adv.get('FieldSelectors', []):
                    for op in ('Equals', 'NotEquals', 'StartsWith', 'NotStartsWith',
                               'EndsWith', 'NotEndsWith'):
                        if fs.get(op):
                            field_parts.append(f"{fs.get('Field', '')} {op} {','.join(fs[op])}")
                selectors_data.append({
                    'Region': region,
                    'Trail Name': trail_name,
                    'Trail ARN': trail_arn,
                    'Selector Type': 'Advanced',
                    'Selector Index': i,
                    'Selector Name': adv.get('Name', 'N/A'),
                    'Field Selectors': '; '.join(field_parts) if field_parts else 'None',
                })

        except Exception as e:
            utils.log_warning(f"Could not get event selectors for trail {trail_name}: {e}")
            # Keep the trail visible with an unreadable marker instead of dropping it.
            selectors_data.append({
                'Region': region,
                'Trail Name': trail_name,
                'Trail ARN': trail_arn,
                'Selector Type': 'Unreadable',
                'Selector Index': 0,
            })

    utils.log_info(f"Found {len(selectors_data)} event selectors in {region}")
    return selectors_data


def collect_event_selectors(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect CloudTrail event selector information using concurrent scanning.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with event selector information (deduplicated)
    """
    print("\n=== COLLECTING EVENT SELECTORS ===")
    utils.log_info(f"Scanning {len(regions)} regions for event selectors...")

    # Use concurrent region scanning
    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_event_selectors_from_region,
        show_progress=True
    )

    # Flatten results and deduplicate by Trail ARN
    all_selectors = []
    seen_combinations = set()

    for selectors_in_region in region_results:
        for selector in selectors_in_region:
            trail_arn = selector.get('Trail ARN', '')
            selector_idx = selector.get('Selector Index', 0)
            combo_key = f"{trail_arn}:{selector.get('Selector Type', '')}:{selector_idx}"

            if combo_key not in seen_combinations:
                seen_combinations.add(combo_key)
                all_selectors.append(selector)

    utils.log_success(f"Total event selectors collected (deduplicated): {len(all_selectors)}")
    return all_selectors


@utils.aws_error_handler("Collecting insight selectors from region", default_return=[])
def collect_insight_selectors_from_region(region: str) -> list[dict[str, Any]]:
    """
    Collect CloudTrail insight selector information from a single region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of dictionaries with insight selector information
    """
    if not utils.is_aws_region(region):
        return []

    insights_data = []

    ct_client = utils.get_boto3_client('cloudtrail', region_name=region)

    # List trails
    trails = [
        t for page in utils.iter_pages(ct_client, 'list_trails') for t in page.get('Trails', [])
    ]

    for trail_summary in trails:
        trail_arn = trail_summary.get('TrailARN', '')
        trail_name = trail_summary.get('Name', '')

        try:
            # Get insight selectors
            insights_response = ct_client.get_insight_selectors(TrailName=trail_name)

            insight_selectors = insights_response.get('InsightSelectors', [])

            for insight in insight_selectors:
                insight_type = insight.get('InsightType', '')

                insights_data.append({
                    'Region': region,
                    'Trail Name': trail_name,
                    'Trail ARN': trail_arn,
                    'Insight Type': insight_type
                })

        except Exception:
            # Many trails don't have insight selectors, which is normal
            pass

    utils.log_info(f"Found {len(insights_data)} insight selectors in {region}")
    return insights_data


def collect_insight_selectors(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect CloudTrail insight selector information using concurrent scanning.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with insight selector information (deduplicated)
    """
    print("\n=== COLLECTING INSIGHT SELECTORS ===")
    utils.log_info(f"Scanning {len(regions)} regions for insight selectors...")

    # Use concurrent region scanning
    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_insight_selectors_from_region,
        show_progress=True
    )

    # Flatten results and deduplicate by Trail ARN and Insight Type
    all_insights = []
    seen_combinations = set()

    for insights_in_region in region_results:
        for insight in insights_in_region:
            trail_arn = insight.get('Trail ARN', '')
            insight_type = insight.get('Insight Type', '')
            combo_key = f"{trail_arn}:{insight_type}"

            if combo_key not in seen_combinations:
                seen_combinations.add(combo_key)
                all_insights.append(insight)

    utils.log_success(f"Total insight selectors collected (deduplicated): {len(all_insights)}")
    return all_insights


@utils.aws_error_handler("Collecting CloudTrail Lake event data stores from region", default_return=[])
def collect_event_data_stores_from_region(region: str) -> list[dict[str, Any]]:
    """
    Collect CloudTrail Lake event data store information from a single region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of dictionaries with event data store information
    """
    if not utils.is_aws_region(region):
        return []

    stores_data = []

    ct_client = utils.get_boto3_client('cloudtrail', region_name=region)

    next_token = None
    while True:
        params = {}
        params['MaxResults'] = 50
        if next_token:
            params['NextToken'] = next_token
        page = ct_client.list_event_data_stores(**params)
        for store in page.get('EventDataStores', []):
            stores_data.append({
                'Region': region,
                'Name': store.get('Name', ''),
                'ARN': store.get('EventDataStoreArn', ''),
                'Status': store.get('Status', ''),
                'Multi-Region': store.get('MultiRegionEnabled', False),
                'Organization': store.get('OrganizationEnabled', False),
                'Retention (Days)': store.get('RetentionPeriod', ''),
                'Termination Protected': store.get('TerminationProtectionEnabled', False),
                'Created': str(store.get('CreatedTimestamp', '')),
                'Updated': str(store.get('UpdatedTimestamp', '')),
            })
        next_token = page.get('NextToken')
        if not next_token:
            break

    utils.log_info(f"Found {len(stores_data)} event data store(s) in {region}")
    return stores_data


def collect_event_data_stores(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect CloudTrail Lake event data store information using concurrent scanning.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with event data store information
    """
    print("\n=== COLLECTING CLOUDTRAIL LAKE EVENT DATA STORES ===")
    utils.log_info(f"Scanning {len(regions)} regions for event data stores...")

    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_event_data_stores_from_region,
        show_progress=True
    )

    all_stores = [store for stores_in_region in region_results for store in stores_in_region]

    utils.log_success(f"Total event data stores collected: {len(all_stores)}")
    return all_stores


def export_cloudtrail_data(account_id: str, account_name: str):
    """
    Export CloudTrail information to an Excel file.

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

    # STEP 1: Collect trails (primary scope — region failures must propagate
    # as failed_regions, never collapse into "empty").
    trails, failed_regions = collect_trails(regions)
    if trails:
        data_frames['Trails'] = pd.DataFrame(trails)

    # STEP 2: Collect event selectors (enrichment — degrades gracefully; a
    # region-level failure here does not fail the whole export).
    selectors = collect_event_selectors(regions)
    if selectors:
        data_frames['Event Selectors'] = pd.DataFrame(selectors)

    # STEP 3: Collect insight selectors (enrichment — degrades gracefully; a
    # region-level failure here does not fail the whole export).
    insights = collect_insight_selectors(regions)
    if insights:
        data_frames['Insight Selectors'] = pd.DataFrame(insights)

    # STEP 4: Collect CloudTrail Lake event data stores (enrichment —
    # degrades gracefully; a region-level failure here does not fail the
    # whole export).
    event_data_stores = collect_event_data_stores(regions)
    if event_data_stores:
        data_frames['Event Data Stores'] = pd.DataFrame(event_data_stores)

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
            'cloudtrail',
            region_suffix,
            current_date
        )

        # Save using utils module for consistent formatting
        try:
            output_path = utils.save_multiple_dataframes_to_excel(data_frames, final_excel_file)

            if output_path:
                utils.log_success("CloudTrail data exported successfully!")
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
        utils.log_warning("No CloudTrail data was collected. Nothing to export.")
        print("\nNo CloudTrail trails found in the selected region(s).")

    # If ANY region failed the primary Trails scope collection, make it
    # loud: write a marker and exit non-zero, even if some data was exported.
    # A partial export that looks complete is exactly the failure mode this
    # guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'cloudtrail', failed_regions)
        print(
            "\nERROR: CloudTrail export completed with failures — data is incomplete. "
            "See the *-cloudtrail-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    # Initialize logging
    utils.setup_logging("cloudtrail-export")
    SCRIPT_START_TIME = datetime.datetime.now()
    utils.log_script_start("cloudtrail-export.py", "AWS CloudTrail Export Tool")

    try:
        # Print title and get account information
        account_id, account_name = utils.print_script_banner("AWS CLOUDTRAIL EXPORT")

        # Check and install dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Check if account name is unknown
        if account_name == "unknown" and not utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False):
            print("Exiting script...")
            sys.exit(0)

        # Export CloudTrail data
        export_cloudtrail_data(account_id, account_name)

        print("\nCloudTrail export script execution completed.")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        utils.log_info("Script cancelled by user")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
    finally:
        utils.log_script_end("cloudtrail-export.py", SCRIPT_START_TIME)


if __name__ == "__main__":
    main()
