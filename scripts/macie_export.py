#!/usr/bin/env python3
"""
AWS Macie Export Script for StratusScan

Date: NOV-16-2025

Description:
Exports comprehensive AWS Macie data security and privacy information including
classification jobs, sensitive data findings, S3 bucket inventory, and custom data identifiers.

Features:
- Macie Status: Account-level Macie configuration and status
- Classification Jobs: Sensitive data discovery jobs
- Findings: Sensitive data and policy violations
- S3 Buckets: Bucket inventory with sensitivity scores
- Custom Data Identifiers: Custom regex patterns for data classification
- Summary: Job counts, finding statistics, and metrics
- Phase 4B: Concurrent region scanning (4x-10x performance improvement)

Output: Excel file with 6 worksheets
"""

import sys
from pathlib import Path
from typing import Any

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
    "macie2:DescribeBuckets",
    "macie2:DescribeClassificationJob",
    "macie2:GetCustomDataIdentifier",
    "macie2:GetFindings",
    "macie2:GetMacieSession",
    "macie2:ListClassificationJobs",
    "macie2:ListCustomDataIdentifiers",
    "macie2:ListFindings",
]

args = utils.parse_script_args("Export Amazon Macie findings and configuration to Excel")

try:
    import pandas as pd
except ImportError:
    utils.log_error("pandas library is required but not installed")
    utils.log_error("Install with: pip install pandas")
    sys.exit(1)

utils.setup_logging("macie-export")


def _build_macie_status_row(status_response: dict, region: str) -> dict[str, Any]:
    """Build a single Macie status export row from a get_macie_session response."""
    status = status_response.get('status', 'N/A')
    finding_publishing_frequency = status_response.get('findingPublishingFrequency', 'N/A')
    service_role = status_response.get('serviceRole', 'N/A')

    # Extract role name
    role_name = 'N/A'
    if service_role != 'N/A' and '/' in service_role:
        role_name = service_role.split('/')[-1]

    # Created and updated timestamps
    created_at = status_response.get('createdAt')
    created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S') if created_at else 'N/A'

    updated_at = status_response.get('updatedAt')
    updated_at_str = updated_at.strftime('%Y-%m-%d %H:%M:%S') if updated_at else 'N/A'

    return {
        'Region': region,
        'Status': status,
        'Finding Publishing Frequency': finding_publishing_frequency,
        'Service Role': role_name,
        'Created': created_at_str,
        'Updated': updated_at_str,
    }


def collect_macie_status_from_region(region: str) -> list[dict[str, Any]]:
    """
    Collect Macie account status from a single AWS region.

    This is the primary scope collector. A real API error (throttling,
    access-denied, etc.) is deliberately NOT swallowed here: it must
    propagate so ``scan_regions_concurrent(..., collect_failures=True)``
    records the region as failed instead of silently reporting "no Macie
    status" (the silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Macie simply not being enabled in a region is a legitimate, non-failure
    state and is reported as a normal 'Not Enabled' row, not a failed scope.
    """
    if not utils.is_aws_region(region):
        return []

    macie_client = utils.get_boto3_client('macie2', region_name=region)

    try:
        status_response = macie_client.get_macie_session()
    except Exception as e:
        error_code = getattr(e, 'response', {}).get('Error', {}).get('Code', '') if hasattr(e, 'response') else ''
        if error_code == 'ResourceNotFoundException':
            # This is the documented GetMacieSession signal for "Macie is not
            # enabled for this account in this region" — a legitimate,
            # non-failure, disabled state. Report it as a normal row.
            utils.log_info(f"Macie not enabled in {region}: {str(e)}")
            return [{
                'Region': region,
                'Status': 'Not Enabled',
                'Finding Publishing Frequency': 'N/A',
                'Service Role': 'N/A',
                'Created': 'N/A',
                'Updated': 'N/A',
            }]
        # A real API error (throttling, access-denied, etc.) — let it
        # propagate so the region is recorded as failed rather than
        # silently reported as empty/disabled.
        raise

    status_data = [_build_macie_status_row(status_response, region)]
    utils.log_info(f"Found {len(status_data)} status entries in {region}")
    return status_data


def collect_macie_status(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect Macie account status across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result. A region where Macie is simply not enabled is NOT a failure —
    it comes back as a normal 'Not Enabled' row from
    ``collect_macie_status_from_region``.

    Returns:
        tuple: ``(status_entries, failed_regions)`` where ``failed_regions``
        is a list of ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING MACIE STATUS ===")
    utils.log_info(f"Scanning {len(regions)} regions for Macie status...")

    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_macie_status_from_region,
        show_progress=True,
        collect_failures=True,
    )

    # Flatten results
    all_status = []
    for status_in_region in region_results:
        all_status.extend(status_in_region)

    utils.log_success(f"Total Macie status entries collected: {len(all_status)}")
    return all_status, failed_regions


@utils.aws_error_handler("Collecting Macie classification jobs from region", default_return=[])
def collect_classification_jobs_from_region(region: str) -> list[dict[str, Any]]:
    """Collect Macie classification job information from a single AWS region."""
    if not utils.is_aws_region(region):
        return []

    jobs_data = []
    macie_client = utils.get_boto3_client('macie2', region_name=region)

    try:
        paginator = macie_client.get_paginator('list_classification_jobs')
        for page in paginator.paginate():
            job_summaries = page.get('items', [])

            for job_summary in job_summaries:
                job_id = job_summary.get('jobId', 'N/A')
                job_name = job_summary.get('name', 'N/A')
                job_type = job_summary.get('jobType', 'N/A')
                job_status = job_summary.get('jobStatus', 'N/A')

                # Get detailed job information
                try:
                    job_response = macie_client.describe_classification_job(jobId=job_id)

                    # Bucket definitions
                    s3_job_definition = job_response.get('s3JobDefinition', {})
                    bucket_definitions = s3_job_definition.get('bucketDefinitions', [])
                    bucket_names = [bd.get('accountId', '') + '/' + bd.get('buckets', [''])[0]
                                   for bd in bucket_definitions if bd.get('buckets')]
                    buckets_str = ', '.join(bucket_names[:3]) if bucket_names else 'N/A'
                    if len(bucket_names) > 3:
                        buckets_str += f' (+{len(bucket_names) - 3} more)'

                    # Schedule
                    schedule_frequency = job_response.get('scheduleFrequency', {})
                    schedule_type = 'One-time' if job_type == 'ONE_TIME' else schedule_frequency.get('weeklySchedule', 'N/A')

                    # Statistics
                    statistics = job_response.get('statistics', {})
                    approximate_objects_to_process = statistics.get('approximateNumberOfObjectsToProcess', 0)
                    objects_processed = statistics.get('numberOfRuns', 0)

                    # Timestamps
                    created_at = job_response.get('createdAt')
                    if created_at:
                        created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        created_at_str = 'N/A'

                    last_run_time = job_response.get('lastRunTime')
                    if last_run_time:
                        last_run_time_str = last_run_time.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        last_run_time_str = 'Never'

                    jobs_data.append({
                        'Region': region,
                        'Job Name': job_name,
                        'Job ID': job_id,
                        'Type': job_type,
                        'Status': job_status,
                        'Schedule': schedule_type,
                        'Buckets': buckets_str,
                        'Objects to Process': approximate_objects_to_process,
                        'Runs': objects_processed,
                        'Created': created_at_str,
                        'Last Run': last_run_time_str,
                    })

                except Exception as e:
                    utils.log_warning(f"Could not get details for job {job_name}: {str(e)}")
                    continue

    except Exception as e:
        utils.log_warning(f"Could not list Macie classification jobs in {region}: {str(e)}")

    utils.log_info(f"Found {len(jobs_data)} classification jobs in {region}")
    return jobs_data


def collect_classification_jobs(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Macie classification job information using concurrent scanning."""
    print("\n=== COLLECTING CLASSIFICATION JOBS ===")
    utils.log_info(f"Scanning {len(regions)} regions for classification jobs...")

    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_classification_jobs_from_region,
        show_progress=True
    )

    # Flatten results
    all_jobs = []
    for jobs_in_region in region_results:
        all_jobs.extend(jobs_in_region)

    utils.log_success(f"Total Macie classification jobs collected: {len(all_jobs)}")
    return all_jobs


@utils.aws_error_handler("Collecting Macie findings from region", default_return=[])
def collect_findings_from_region(region: str) -> list[dict[str, Any]]:
    """Collect Macie finding information from a single AWS region (every finding, all pages)."""
    if not utils.is_aws_region(region):
        return []

    findings_data = []
    macie_client = utils.get_boto3_client('macie2', region_name=region)

    try:
        # List every finding ID (all pages), then fetch details; GetFindings
        # accepts at most 50 IDs per call (botocore service model, #330).
        finding_ids = [
            fid for page in utils.iter_pages(macie_client, 'list_findings')
            for fid in page.get('findingIds', [])
        ]

        if finding_ids:
            findings = []
            for start in range(0, len(finding_ids), 50):
                findings_details = macie_client.get_findings(
                    findingIds=finding_ids[start:start + 50]
                )
                findings.extend(findings_details.get('findings', []))

            for finding in findings:
                finding_id = finding.get('id', 'N/A')
                finding_type = finding.get('type', 'N/A')
                severity = finding.get('severity', {}).get('description', 'N/A')

                # S3 resource
                resources = finding.get('resourcesAffected', {})
                s3_bucket = resources.get('s3Bucket', {})
                bucket_name = s3_bucket.get('name', 'N/A')

                s3_object = resources.get('s3Object', {})
                object_key = s3_object.get('key', 'N/A')

                # Category
                category = finding.get('category', 'N/A')

                # Count (for sensitive data findings)
                count = finding.get('count', 1)

                # Timestamps
                created_at = finding.get('createdAt')
                created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S') if created_at else 'N/A'

                updated_at = finding.get('updatedAt')
                updated_at_str = updated_at.strftime('%Y-%m-%d %H:%M:%S') if updated_at else 'N/A'

                # Description
                description = finding.get('description', 'N/A')

                findings_data.append({
                    'Region': region,
                    'Finding ID': finding_id,
                    'Type': finding_type,
                    'Severity': severity,
                    'Category': category,
                    'Bucket': bucket_name,
                    'Object Key': object_key,
                    'Count': count,
                    'Description': description,
                    'Created': created_at_str,
                    'Updated': updated_at_str,
                })

    except Exception as e:
        utils.log_warning(f"Could not list Macie findings in {region}: {str(e)}")

    utils.log_info(f"Found {len(findings_data)} findings in {region}")
    return findings_data


def collect_findings(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Macie finding information using concurrent scanning."""
    print("\n=== COLLECTING FINDINGS ===")
    utils.log_info(f"Scanning {len(regions)} regions for Macie findings...")

    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_findings_from_region,
        show_progress=True
    )

    # Flatten results
    all_findings = []
    for findings_in_region in region_results:
        all_findings.extend(findings_in_region)

    utils.log_success(f"Total Macie findings collected: {len(all_findings)}")
    return all_findings


@utils.aws_error_handler("Collecting Macie S3 buckets from region", default_return=[])
def collect_s3_buckets_from_region(region: str) -> list[dict[str, Any]]:
    """Collect Macie S3 bucket inventory from a single AWS region."""
    if not utils.is_aws_region(region):
        return []

    buckets_data = []
    macie_client = utils.get_boto3_client('macie2', region_name=region)

    try:
        paginator = macie_client.get_paginator('describe_buckets')
        for page in paginator.paginate():
            buckets = page.get('buckets', [])

            for bucket in buckets:
                bucket_name = bucket.get('bucketName', 'N/A')
                account_id = bucket.get('accountId', 'N/A')

                # Public access
                public_access = bucket.get('publicAccess', {})
                effective_permission = public_access.get('effectivePermission', 'N/A')

                # Encryption
                server_side_encryption = bucket.get('serverSideEncryption', {})
                encryption_type = server_side_encryption.get('type', 'N/A')

                # Object count and size
                object_count = bucket.get('objectCount', 0)
                size_in_bytes = bucket.get('sizeInBytes', 0)
                size_in_gb = round(size_in_bytes / (1024**3), 2) if size_in_bytes else 0

                # Classifiable objects
                classifiable_object_count = bucket.get('classifiableObjectCount', 0)

                # Shared access
                shared_access = bucket.get('sharedAccess', 'N/A')

                # Job details
                job_details = bucket.get('jobDetails', {})
                last_job_id = job_details.get('lastJobId', 'N/A') if job_details else 'N/A'

                buckets_data.append({
                    'Region': region,
                    'Bucket Name': bucket_name,
                    'Account ID': account_id,
                    'Public Access': effective_permission,
                    'Shared Access': shared_access,
                    'Encryption': encryption_type,
                    'Object Count': object_count,
                    'Size (GB)': size_in_gb,
                    'Classifiable Objects': classifiable_object_count,
                    'Last Job ID': last_job_id,
                })

    except Exception as e:
        utils.log_warning(f"Could not describe S3 buckets in Macie for {region}: {str(e)}")

    utils.log_info(f"Found {len(buckets_data)} S3 buckets in {region}")
    return buckets_data


def collect_s3_buckets(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Macie S3 bucket inventory using concurrent scanning."""
    print("\n=== COLLECTING S3 BUCKETS ===")
    utils.log_info(f"Scanning {len(regions)} regions for Macie S3 buckets...")

    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_s3_buckets_from_region,
        show_progress=True
    )

    # Flatten results
    all_buckets = []
    for buckets_in_region in region_results:
        all_buckets.extend(buckets_in_region)

    utils.log_success(f"Total Macie S3 buckets collected: {len(all_buckets)}")
    return all_buckets


@utils.aws_error_handler("Collecting Macie custom data identifiers from region", default_return=[])
def collect_custom_data_identifiers_from_region(region: str) -> list[dict[str, Any]]:
    """Collect Macie custom data identifier information from a single AWS region."""
    if not utils.is_aws_region(region):
        return []

    identifiers_data = []
    macie_client = utils.get_boto3_client('macie2', region_name=region)

    try:
        paginator = macie_client.get_paginator('list_custom_data_identifiers')
        for page in paginator.paginate():
            identifier_summaries = page.get('items', [])

            for identifier in identifier_summaries:
                identifier_id = identifier.get('id', 'N/A')
                name = identifier.get('name', 'N/A')
                description = identifier.get('description', 'N/A')

                # Get detailed information
                try:
                    details_response = macie_client.get_custom_data_identifier(id=identifier_id)

                    regex = details_response.get('regex', 'N/A')
                    keywords = details_response.get('keywords', [])
                    keywords_str = ', '.join(keywords[:5]) if keywords else 'None'
                    if len(keywords) > 5:
                        keywords_str += f' (+{len(keywords) - 5} more)'

                    ignore_words = details_response.get('ignoreWords', [])
                    ignore_words_str = ', '.join(ignore_words[:5]) if ignore_words else 'None'

                    maximum_match_distance = details_response.get('maximumMatchDistance', 'N/A')

                    # Timestamps
                    created_at = details_response.get('createdAt')
                    if created_at:
                        created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        created_at_str = 'N/A'

                    identifiers_data.append({
                        'Region': region,
                        'Name': name,
                        'ID': identifier_id,
                        'Regex Pattern': regex,
                        'Keywords': keywords_str,
                        'Ignore Words': ignore_words_str,
                        'Max Match Distance': maximum_match_distance,
                        'Description': description,
                        'Created': created_at_str,
                    })

                except Exception as e:
                    utils.log_warning(f"Could not get details for identifier {name}: {str(e)}")
                    continue

    except Exception as e:
        utils.log_warning(f"Could not list custom data identifiers in {region}: {str(e)}")

    utils.log_info(f"Found {len(identifiers_data)} custom data identifiers in {region}")
    return identifiers_data


def collect_custom_data_identifiers(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Macie custom data identifier information using concurrent scanning."""
    print("\n=== COLLECTING CUSTOM DATA IDENTIFIERS ===")
    utils.log_info(f"Scanning {len(regions)} regions for custom data identifiers...")

    region_results = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=collect_custom_data_identifiers_from_region,
        show_progress=True
    )

    # Flatten results
    all_identifiers = []
    for identifiers_in_region in region_results:
        all_identifiers.extend(identifiers_in_region)

    utils.log_success(f"Total custom data identifiers collected: {len(all_identifiers)}")
    return all_identifiers


def generate_summary(status: list[dict[str, Any]],
                     jobs: list[dict[str, Any]],
                     findings: list[dict[str, Any]],
                     buckets: list[dict[str, Any]],
                     identifiers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Generate summary statistics for Macie resources."""
    summary = []

    # Macie enabled regions
    enabled_regions = len([s for s in status if s['Status'] != 'Not Enabled'])
    summary.append({
        'Metric': 'Macie Enabled Regions',
        'Count': enabled_regions,
        'Details': f"{enabled_regions}/{len(status)} regions with Macie enabled"
    })

    summary.append({
        'Metric': 'Total Classification Jobs',
        'Count': len(jobs),
        'Details': f"{len([j for j in jobs if j['Status'] == 'RUNNING'])} running, {len([j for j in jobs if j['Status'] == 'COMPLETE'])} complete"
    })

    summary.append({
        'Metric': 'Total Findings',
        'Count': len(findings),
        'Details': "Every finding Macie returned, all pages, no cap"
    })

    summary.append({
        'Metric': 'Total S3 Buckets Monitored',
        'Count': len(buckets),
        'Details': f"{len(buckets)} buckets in Macie inventory"
    })

    summary.append({
        'Metric': 'Custom Data Identifiers',
        'Count': len(identifiers),
        'Details': f"{len(identifiers)} custom regex patterns"
    })

    # Finding severity distribution
    if findings:
        severities = {}
        for finding in findings:
            severity = finding['Severity']
            severities[severity] = severities.get(severity, 0) + 1

        severity_details = ', '.join([f"{sev}: {count}" for sev, count in sorted(severities.items())])
        summary.append({
            'Metric': 'Finding Severity Distribution',
            'Count': len(severities),
            'Details': severity_details
        })

    # Public access buckets
    if buckets:
        public_buckets = len([b for b in buckets if b['Public Access'] in ['PUBLIC', 'UNKNOWN']])
        summary.append({
            'Metric': 'Publicly Accessible Buckets',
            'Count': public_buckets,
            'Details': f"{public_buckets} buckets with public access"
        })

    # Total data monitored
    if buckets:
        total_size_gb = sum(b['Size (GB)'] for b in buckets if isinstance(b['Size (GB)'], (int, float)))
        summary.append({
            'Metric': 'Total Data Monitored',
            'Count': round(total_size_gb, 2),
            'Details': f"{round(total_size_gb, 2)} GB across all buckets"
        })

    return summary


def _run_export(account_id: str, account_name: str, regions: list[str]) -> None:
    """Collect Macie data and write the Excel export."""
    # Check dependencies
    if not utils.ensure_dependencies('pandas', 'openpyxl', 'boto3'):
        utils.log_error("Required dependencies not installed")
        return

    # Collect data
    # STEP 1: Collect Macie status (primary scope — region failures must
    # propagate as failed_regions, never collapse into "empty"/"not enabled").
    print("\n=== Collecting Macie Data ===")
    status, failed_regions = collect_macie_status(regions)
    jobs = collect_classification_jobs(regions)
    findings = collect_findings(regions)
    buckets = collect_s3_buckets(regions)
    identifiers = collect_custom_data_identifiers(regions)

    # Generate summary
    summary = generate_summary(status, jobs, findings, buckets, identifiers)

    # Convert to DataFrames
    status_df = pd.DataFrame(status) if status else pd.DataFrame()
    jobs_df = pd.DataFrame(jobs) if jobs else pd.DataFrame()
    findings_df = pd.DataFrame(findings) if findings else pd.DataFrame()
    buckets_df = pd.DataFrame(buckets) if buckets else pd.DataFrame()
    identifiers_df = pd.DataFrame(identifiers) if identifiers else pd.DataFrame()
    summary_df = pd.DataFrame(summary)

    # Prepare DataFrames for export
    if not status_df.empty:
        status_df = utils.prepare_dataframe_for_export(status_df)
    if not jobs_df.empty:
        jobs_df = utils.prepare_dataframe_for_export(jobs_df)
    if not findings_df.empty:
        findings_df = utils.prepare_dataframe_for_export(findings_df)
    if not buckets_df.empty:
        buckets_df = utils.prepare_dataframe_for_export(buckets_df)
    if not identifiers_df.empty:
        identifiers_df = utils.prepare_dataframe_for_export(identifiers_df)
    if not summary_df.empty:
        summary_df = utils.prepare_dataframe_for_export(summary_df)

    # Create export filename
    region_suffix = regions[0] if len(regions) == 1 else 'all-regions'
    filename = utils.create_export_filename(account_name, 'macie', region_suffix)

    # Save to Excel with multiple sheets
    print("\n=== Exporting to Excel ===")
    dataframes = {
        'Macie Status': status_df,
        'Classification Jobs': jobs_df,
        'Findings': findings_df,
        'S3 Buckets': buckets_df,
        'Custom Data Identifiers': identifiers_df,
        'Summary': summary_df
    }

    utils.save_multiple_dataframes_to_excel(
        utils.with_coverage_notes(dataframes, [
            ('Findings', 'Every finding the list API returns in each region is collected (all pages, details fetched 50 at a time); there is no cap.'),
        ]),
        filename,
    )

    # If ANY region failed the Macie status scope collection, make it loud:
    # write a marker and exit non-zero, even though the Summary sheet always
    # lands. A complete-looking workbook with silently missing regions is
    # exactly the failure mode this guards against. A region where Macie is
    # simply not enabled is NOT in failed_regions (see
    # collect_macie_status_from_region) and does not trigger this path.
    if failed_regions:
        utils.report_collection_failures(account_name, 'macie', failed_regions)
        print(
            "\nERROR: Macie export completed with failures — data is incomplete. "
            "See the *-macie-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    """Main execution function — 3-step state machine (region -> confirm -> export)."""
    try:
        account_id, account_name = utils.print_script_banner("AWS MACIE DATA EXPORT")

        # GovCloud availability guard — Macie is not available in GovCloud
        partition = utils.detect_partition()
        if not utils.is_service_available_in_partition("macie2", partition):
            utils.log_warning("Amazon Macie is not available in AWS GovCloud. Skipping.")
            sys.exit(0)

        step = 1
        regions = None

        while True:
            if step == 1:
                result = utils.prompt_region_selection(service_name="Macie")
                if result == 'back':
                    sys.exit(10)
                if result == 'exit':
                    sys.exit(11)
                regions = result
                step = 2

            elif step == 2:
                region_str = regions[0] if len(regions) == 1 else f"{len(regions)} regions"
                msg = f"Ready to export Macie data ({region_str})."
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
