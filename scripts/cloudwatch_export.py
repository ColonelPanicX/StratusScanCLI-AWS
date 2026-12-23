#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS CloudWatch Export Tool
Date: NOV-09-2025

Description:
This script exports AWS CloudWatch information into an Excel file with multiple
worksheets. The output includes alarms, log groups, dashboards, and metric filters.

Features:
- CloudWatch alarms with metric configurations and states
- Log groups with retention policies and metric filters
- CloudWatch dashboards
- Alarm actions (SNS topics, Auto Scaling, etc.)
- Composite alarms with alarm rule expressions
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
    "cloudwatch:DescribeAlarms",
    "cloudwatch:ListDashboards",
    "logs:DescribeLogGroups",
    "logs:DescribeMetricFilters",
]

args = utils.parse_script_args("Export CloudWatch alarms and dashboards to Excel")


def _build_alarm_row(alarm: dict[str, Any], region: str) -> dict[str, Any]:
    """
    Build the export row for a single CloudWatch alarm (metric or composite).

    Extracted so the per-alarm processing can be wrapped in try/except by the
    caller: a malformed alarm entry is logged and skipped rather than
    discarding the whole region's results. Every field is read with ``.get()``
    and a safe default for the same reason (including the ``Dimensions``
    list, which previously used hard subscripts ``d['Name']``/``d['Value']``
    — a confirmed KeyError candidate per the silent-collection-failure audit).

    Args:
        alarm: A single alarm entry from describe_alarms (Metric or Composite).
        region: AWS region name.

    Returns:
        dict: The assembled alarm row.
    """
    alarm_name = alarm.get('AlarmName', 'N/A')
    alarm_type = 'Composite' if 'AlarmRule' in alarm else 'Metric'
    alarm_arn = alarm.get('AlarmArn', 'N/A')
    description = alarm.get('AlarmDescription', 'N/A')
    state = alarm.get('StateValue', 'UNKNOWN')
    state_reason = alarm.get('StateReason', 'N/A')

    state_updated = alarm.get('StateUpdatedTimestamp', '')
    if state_updated:
        state_updated = state_updated.strftime('%Y-%m-%d %H:%M:%S') if isinstance(state_updated, datetime.datetime) else str(state_updated)

    actions_enabled = alarm.get('ActionsEnabled', False)

    if alarm_type == 'Metric':
        metric_name = alarm.get('MetricName', 'N/A')
        namespace = alarm.get('Namespace', 'N/A')
        statistic = alarm.get('Statistic', alarm.get('ExtendedStatistic', 'N/A'))
        comparison_operator = alarm.get('ComparisonOperator', 'N/A')
        threshold = alarm.get('Threshold', 'N/A')
        evaluation_periods = alarm.get('EvaluationPeriods', 'N/A')
        period = alarm.get('Period', 'N/A')
        treat_missing_data = alarm.get('TreatMissingData', 'notBreaching')
        dimensions = alarm.get('Dimensions', [])
        dimensions_str = ', '.join(
            [f"{d.get('Name', 'N/A')}={d.get('Value', 'N/A')}" for d in dimensions]
        ) if dimensions else 'None'

        return {
            'Region': region,
            'Alarm Name': alarm_name,
            'Alarm Type': alarm_type,
            'State': state,
            'State Reason': state_reason,
            'State Updated': state_updated if state_updated else 'N/A',
            'Actions Enabled': actions_enabled,
            'Metric Name': metric_name,
            'Namespace': namespace,
            'Statistic': statistic,
            'Comparison': comparison_operator,
            'Threshold': threshold,
            'Evaluation Periods': evaluation_periods,
            'Period (sec)': period,
            'Treat Missing Data': treat_missing_data,
            'Dimensions': dimensions_str,
            'Description': description,
            'Alarm ARN': alarm_arn
        }
    else:
        alarm_rule = alarm.get('AlarmRule', 'N/A')
        return {
            'Region': region,
            'Alarm Name': alarm_name,
            'Alarm Type': alarm_type,
            'State': state,
            'State Reason': state_reason,
            'State Updated': state_updated if state_updated else 'N/A',
            'Actions Enabled': actions_enabled,
            'Alarm Rule': alarm_rule,
            'Description': description,
            'Alarm ARN': alarm_arn
        }


def _scan_cloudwatch_alarms_region(region: str) -> list[dict[str, Any]]:
    """
    Collect CloudWatch alarms from a single region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no alarms" (the silent-
    collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed alarms are skipped (logged) rather than aborting the
    whole region.
    """
    alarms_data = []

    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return alarms_data

    cw_client = utils.get_boto3_client('cloudwatch', region_name=region)
    paginator = cw_client.get_paginator('describe_alarms')

    for page in paginator.paginate():
        alarms = page.get('MetricAlarms', []) + page.get('CompositeAlarms', [])

        for alarm in alarms:
            try:
                alarms_data.append(_build_alarm_row(alarm, region))
            except Exception as e:
                # One malformed alarm is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed CloudWatch alarm in {region}: "
                    f"{alarm.get('AlarmName', '<unknown>')}",
                    e,
                )
                continue

    return alarms_data


def collect_cloudwatch_alarms(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect CloudWatch alarm information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(alarms, failed_regions)`` where ``failed_regions`` is a list
        of ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING CLOUDWATCH ALARMS ===")

    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_cloudwatch_alarms_region,
        show_progress=True,
        collect_failures=True,
    )
    all_alarms = [alarm for result in region_results for alarm in result]

    utils.log_success(f"Total CloudWatch alarms collected: {len(all_alarms)}")
    return all_alarms, failed_regions


def _scan_log_groups_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for CloudWatch log groups."""
    log_groups_data = []

    if not utils.is_aws_region(region):
        return log_groups_data

    try:
        logs_client = utils.get_boto3_client('logs', region_name=region)
        paginator = logs_client.get_paginator('describe_log_groups')

        for page in paginator.paginate():
            log_groups = page.get('logGroups', [])

            for log_group in log_groups:
                log_group_name = log_group.get('logGroupName', 'N/A')
                log_group_arn = log_group.get('arn', 'N/A')

                creation_time = log_group.get('creationTime', '')
                if creation_time:
                    creation_date = datetime.datetime.fromtimestamp(creation_time / 1000)
                    creation_date_str = creation_date.strftime('%Y-%m-%d %H:%M:%S')
                else:
                    creation_date_str = 'N/A'

                retention_days = log_group.get('retentionInDays', 'Never Expire')
                stored_bytes = log_group.get('storedBytes', 0)
                stored_mb = round(stored_bytes / (1024 * 1024), 2)
                metric_filter_count = log_group.get('metricFilterCount', 0)
                kms_key_id = log_group.get('kmsKeyId', None)
                encrypted = 'Yes' if kms_key_id else 'No'

                log_groups_data.append({
                    'Region': region,
                    'Log Group Name': log_group_name,
                    'Created Date': creation_date_str,
                    'Retention (days)': retention_days,
                    'Stored Size (MB)': stored_mb,
                    'Metric Filter Count': metric_filter_count,
                    'Encrypted': encrypted,
                    'KMS Key ID': kms_key_id if kms_key_id else 'N/A',
                    'Log Group ARN': log_group_arn
                })
    except Exception as e:
        utils.log_error(f"Error scanning log groups in {region}", e)

    return log_groups_data


@utils.aws_error_handler("Collecting CloudWatch log groups", default_return=[])
def collect_log_groups(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect CloudWatch log group information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with log group information
    """
    print("\n=== COLLECTING CLOUDWATCH LOG GROUPS ===")

    # Use concurrent scanning for better performance
    results = utils.scan_regions_concurrent(regions, _scan_log_groups_region)
    all_log_groups = [lg for result in results for lg in result]

    utils.log_success(f"Total log groups collected: {len(all_log_groups)}")
    return all_log_groups


def _scan_dashboards_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for CloudWatch dashboards."""
    dashboards_data = []

    if not utils.is_aws_region(region):
        return dashboards_data

    try:
        cw_client = utils.get_boto3_client('cloudwatch', region_name=region)
        paginator = cw_client.get_paginator('list_dashboards')

        for page in paginator.paginate():
            for dashboard in page.get('DashboardEntries', []):
                dashboards_data.append({
                    'Region': region,
                    'Dashboard Name': dashboard.get('DashboardName', ''),
                    'ARN': dashboard.get('DashboardArn', ''),
                    'Last Modified': str(dashboard.get('LastModified', '')),
                    'Size (bytes)': dashboard.get('Size', ''),
                })
    except Exception as e:
        utils.log_error(f"Error scanning CloudWatch dashboards in {region}", e)

    return dashboards_data


@utils.aws_error_handler("Collecting CloudWatch dashboards", default_return=[])
def collect_dashboards(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect CloudWatch dashboard information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with dashboard information
    """
    print("\n=== COLLECTING CLOUDWATCH DASHBOARDS ===")

    results = utils.scan_regions_concurrent(regions, _scan_dashboards_region)
    all_dashboards = [d for result in results for d in result]

    utils.log_success(f"Total CloudWatch dashboards collected: {len(all_dashboards)}")
    return all_dashboards


def _scan_metric_filters_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for CloudWatch Logs metric filters."""
    filters_data = []

    if not utils.is_aws_region(region):
        return filters_data

    try:
        logs_client = utils.get_boto3_client('logs', region_name=region)
        paginator = logs_client.get_paginator('describe_metric_filters')

        for page in paginator.paginate():
            for f in page.get('metricFilters', []):
                transformations = f.get('metricTransformations', [{}])
                metric_name = transformations[0].get('metricName', '') if transformations else ''
                metric_namespace = transformations[0].get('metricNamespace', '') if transformations else ''
                metric_value = transformations[0].get('metricValue', '') if transformations else ''

                filters_data.append({
                    'Region': region,
                    'Filter Name': f.get('filterName', ''),
                    'Log Group': f.get('logGroupName', ''),
                    'Filter Pattern': f.get('filterPattern', ''),
                    'Metric Name': metric_name,
                    'Metric Namespace': metric_namespace,
                    'Metric Value': metric_value,
                    'Creation Time': str(f.get('creationTime', '')),
                })
    except Exception as e:
        utils.log_error(f"Error scanning metric filters in {region}", e)

    return filters_data


@utils.aws_error_handler("Collecting CloudWatch metric filters", default_return=[])
def collect_metric_filters(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect CloudWatch Logs metric filter information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with metric filter information
    """
    print("\n=== COLLECTING CLOUDWATCH METRIC FILTERS ===")

    results = utils.scan_regions_concurrent(regions, _scan_metric_filters_region)
    all_filters = [f for result in results for f in result]

    utils.log_success(f"Total metric filters collected: {len(all_filters)}")
    return all_filters


def export_cloudwatch_data(account_id: str, account_name: str):
    """
    Export CloudWatch information to an Excel file.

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

    # STEP 1: Collect alarms (primary scope — region failures must propagate
    # as failed_regions, never collapse into "empty").
    alarms, failed_regions = collect_cloudwatch_alarms(regions)
    if alarms:
        data_frames['CloudWatch Alarms'] = pd.DataFrame(alarms)

    # STEP 2: Collect log groups (enrichment — degrades gracefully).
    log_groups = collect_log_groups(regions)
    if log_groups:
        data_frames['Log Groups'] = pd.DataFrame(log_groups)

    # STEP 3: Collect dashboards (enrichment — degrades gracefully).
    dashboards = collect_dashboards(regions)
    if dashboards:
        data_frames['Dashboards'] = pd.DataFrame(dashboards)

    # STEP 4: Collect metric filters (enrichment — degrades gracefully).
    metric_filters = collect_metric_filters(regions)
    if metric_filters:
        data_frames['Metric Filters'] = pd.DataFrame(metric_filters)

    # STEP 5: Create summary. Always written (even when every scope came back
    # empty) so the workbook always lands — this is the Tier-3 forced-Summary
    # behavior that must be preserved. A zero-row/zero-count Summary is not
    # itself a failure signal; the failed_regions check below is.
    summary_data = []

    total_alarms = len(alarms)
    total_log_groups = len(log_groups)

    # Alarm states
    alarm_states = {}
    for alarm in alarms:
        state = alarm.get('State', 'UNKNOWN')
        alarm_states[state] = alarm_states.get(state, 0) + 1

    # Alarm types
    metric_alarms = sum(1 for a in alarms if a.get('Alarm Type') == 'Metric')
    composite_alarms = sum(1 for a in alarms if a.get('Alarm Type') == 'Composite')

    # Log group storage
    total_log_storage_mb = sum(float(lg.get('Stored Size (MB)', 0)) for lg in log_groups)

    summary_data.append({'Metric': 'Total CloudWatch Alarms', 'Value': total_alarms})
    summary_data.append({'Metric': 'Metric Alarms', 'Value': metric_alarms})
    summary_data.append({'Metric': 'Composite Alarms', 'Value': composite_alarms})
    for state, count in alarm_states.items():
        summary_data.append({'Metric': f'Alarms in {state} State', 'Value': count})
    summary_data.append({'Metric': 'Total Log Groups', 'Value': total_log_groups})
    summary_data.append({'Metric': 'Total Log Storage (MB)', 'Value': round(total_log_storage_mb, 2)})
    summary_data.append({'Metric': 'Total Dashboards', 'Value': len(dashboards)})
    summary_data.append({'Metric': 'Total Metric Filters', 'Value': len(metric_filters)})

    data_frames['Summary'] = pd.DataFrame(summary_data)

    # STEP 4: Prepare all DataFrames for export
    for sheet_name in data_frames:
        data_frames[sheet_name] = utils.prepare_dataframe_for_export(data_frames[sheet_name])

    # STEP 5: Create filename and export
    current_date = datetime.datetime.now().strftime("%m.%d.%Y")
    final_excel_file = utils.create_export_filename(
        account_name,
        'cloudwatch',
        region_suffix,
        current_date
    )

    # Save using utils module for consistent formatting
    try:
        output_path = utils.save_multiple_dataframes_to_excel(data_frames, final_excel_file)

        if output_path:
            utils.log_success("CloudWatch data exported successfully!")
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

    # If ANY region failed the CloudWatch Alarms scope collection, make it
    # loud: write a marker and exit non-zero, even though the Summary sheet
    # (and possibly other data) was still exported. A partial export that
    # looks complete is exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'cloudwatch', failed_regions)
        print(
            "\nERROR: CloudWatch export completed with failures — data is incomplete. "
            "See the *-cloudwatch-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    # Initialize logging
    utils.setup_logging("cloudwatch-export")
    SCRIPT_START_TIME = datetime.datetime.now()
    utils.log_script_start("cloudwatch-export.py", "AWS CloudWatch Export Tool")

    try:
        # Print title and get account information
        account_id, account_name = utils.print_script_banner("AWS CLOUDWATCH EXPORT")

        # Check and install dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Check if account name is unknown
        if account_name == "unknown" and not utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False):
            print("Exiting script...")
            sys.exit(0)

        # Export CloudWatch data
        export_cloudwatch_data(account_id, account_name)

        print("\nCloudWatch export script execution completed.")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        utils.log_info("Script cancelled by user")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
    finally:
        utils.log_script_end("cloudwatch-export.py", SCRIPT_START_TIME)


if __name__ == "__main__":
    main()
