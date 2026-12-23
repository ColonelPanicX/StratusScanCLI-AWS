#!/usr/bin/env python3
"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS API Gateway Export Tool
Date: NOV-09-2025

Description:
This script exports AWS API Gateway information into an Excel file with multiple
worksheets. The output includes REST APIs, HTTP APIs, stages, routes, integrations,
and domain mappings.

Features:
- REST APIs (v1) with resources, methods, and deployments
- HTTP APIs (v2) with routes and integrations
- API stages with deployment details
- Custom domain names and base path mappings
- API keys and usage plans
- Request validators and models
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
    "apigateway:GET",
]

args = utils.parse_script_args("Export AWS API Gateway REST and HTTP APIs to Excel")


def _build_rest_api_row(item: dict, region: str) -> dict[str, Any]:
    """
    Build a single REST API export row from a get_rest_apis item.

    Extracted so the per-item processing can be wrapped in try/except by the
    caller: a malformed API entry is logged and skipped rather than
    discarding the whole region's results.
    """
    api_id = item.get('id', 'N/A')
    api_name = item.get('name', 'N/A')

    print(f"  Processing REST API: {api_name}")

    # API details
    api_type = 'REST'
    description = item.get('description', 'N/A')
    created_date = item.get('createdDate', '')
    if created_date:
        created_date = created_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(created_date, datetime.datetime) else str(created_date)

    # Endpoint configuration
    endpoint_config = item.get('endpointConfiguration', {})
    endpoint_types = endpoint_config.get('types', [])
    endpoint_types_str = ', '.join(endpoint_types) if endpoint_types else 'EDGE'

    # Policy
    policy = item.get('policy', 'None')

    # Version
    version = item.get('version', 'N/A')

    # Tags
    tags = item.get('tags', {})
    tags_str = ', '.join([f"{k}={v}" for k, v in tags.items()]) if tags else 'None'

    return {
        'Region': region,
        'API ID': api_id,
        'API Name': api_name,
        'API Type': api_type,
        'Description': description,
        'Endpoint Type': endpoint_types_str,
        'Created Date': created_date if created_date else 'N/A',
        'Version': version,
        'Has Policy': 'Yes' if policy != 'None' else 'No',
        'Tags': tags_str
    }


def scan_rest_apis_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan REST APIs in a single AWS region.

    Not wrapped in a broad try/except: a region-level API/permission failure
    here must propagate so ``scan_regions_concurrent(..., collect_failures=True)``
    records the region as failed instead of silently reporting "no REST
    APIs" (the silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed items are skipped (logged) rather than aborting the
    whole region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of REST API dictionaries for this region

    Raises:
        Exception: Any AWS/pagination error for the region (caller records it
            as a failed region and surfaces it; it is never masked as empty).
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    region_apis = []

    apigw_client = utils.get_boto3_client('apigateway', region_name=region)

    paginator = apigw_client.get_paginator('get_rest_apis')
    for page in paginator.paginate():
        apis = page.get('items', [])

        for api in apis:
            try:
                region_apis.append(_build_rest_api_row(api, region))
            except Exception as e:
                # One malformed REST API is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed REST API in {region}: "
                    f"{api.get('id', '<unknown>')}",
                    e,
                )
                continue

    utils.log_info(f"Found {len(region_apis)} REST APIs in {region}")
    return region_apis


def collect_rest_apis(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect REST API (v1) information from AWS regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Args:
        regions: List of AWS regions to scan

    Returns:
        tuple: ``(apis, failed_regions)`` where ``failed_regions`` is a list
        of ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING REST APIs (v1) ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=scan_rest_apis_in_region,
        show_progress=True,
        collect_failures=True,
    )

    # scan_regions_concurrent returns a list-of-lists (one list per region); flatten.
    all_apis = [api for region_apis in region_results for api in region_apis]

    utils.log_success(f"Total REST APIs collected: {len(all_apis)}")
    return all_apis, failed_regions


def scan_http_apis_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan HTTP APIs in a single AWS region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of HTTP API dictionaries for this region
    """
    region_apis = []

    try:
        apigw2_client = utils.get_boto3_client('apigatewayv2', region_name=region)

        paginator = apigw2_client.get_paginator('get_apis')
        for page in paginator.paginate():
            apis = page.get('Items', [])

            for api in apis:
                api_id = api.get('ApiId', 'N/A')
                api_name = api.get('Name', 'N/A')

                print(f"  Processing HTTP API: {api_name}")

                # API details
                protocol_type = api.get('ProtocolType', 'HTTP')
                description = api.get('Description', 'N/A')
                created_date = api.get('CreatedDate', '')
                if created_date:
                    created_date = created_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(created_date, datetime.datetime) else str(created_date)

                # Endpoint
                api_endpoint = api.get('ApiEndpoint', 'N/A')

                # CORS configuration
                cors_config = api.get('CorsConfiguration', {})
                cors_enabled = 'Yes' if cors_config else 'No'

                # Version
                version = api.get('Version', 'N/A')

                # Route selection expression
                route_selection = api.get('RouteSelectionExpression', 'N/A')

                # Tags
                tags = api.get('Tags', {})
                tags_str = ', '.join([f"{k}={v}" for k, v in tags.items()]) if tags else 'None'

                region_apis.append({
                    'Region': region,
                    'API ID': api_id,
                    'API Name': api_name,
                    'API Type': protocol_type,
                    'Description': description,
                    'API Endpoint': api_endpoint,
                    'Created Date': created_date if created_date else 'N/A',
                    'CORS Enabled': cors_enabled,
                    'Version': version,
                    'Route Selection': route_selection,
                    'Tags': tags_str
                })

    except Exception as e:
        utils.log_error(f"Error collecting HTTP APIs in region {region}", e)

    utils.log_info(f"Found {len(region_apis)} HTTP APIs in {region}")
    return region_apis


@utils.aws_error_handler("Collecting HTTP APIs", default_return=[])
def collect_http_apis(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect HTTP API (v2) information from AWS regions.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with HTTP API information
    """
    print("\n=== COLLECTING HTTP APIs (v2) ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    # scan_regions_concurrent returns a list-of-lists (one list per region); flatten.
    all_apis = [
        api
        for region_apis in utils.scan_regions_concurrent(
            regions=regions,
            scan_function=scan_http_apis_in_region,
        )
        for api in region_apis
    ]

    utils.log_success(f"Total HTTP APIs collected: {len(all_apis)}")
    return all_apis


def scan_api_stages_in_region(region: str) -> list[dict[str, Any]]:
    """
    Scan API Gateway stages in a single AWS region.

    Args:
        region: AWS region to scan

    Returns:
        list: List of API stage dictionaries for this region
    """
    region_stages = []

    try:
        apigw_client = utils.get_boto3_client('apigateway', region_name=region)

        # Get REST APIs (paginated)
        apis = []
        paginator = apigw_client.get_paginator('get_rest_apis')
        for page in paginator.paginate():
            apis.extend(page.get('items', []))

        for api in apis:
            api_id = api.get('id', '')
            api_name = api.get('name', 'N/A')

            try:
                # Get stages for this API
                stages_response = apigw_client.get_stages(restApiId=api_id)
                stages = stages_response.get('item', [])

                for stage in stages:
                    stage_name = stage.get('stageName', 'N/A')

                    print(f"  Processing stage: {api_name}/{stage_name}")

                    # Stage details
                    deployment_id = stage.get('deploymentId', 'N/A')
                    description = stage.get('description', 'N/A')
                    created_date = stage.get('createdDate', '')
                    if created_date:
                        created_date = created_date.strftime('%Y-%m-%d %H:%M:%S') if isinstance(created_date, datetime.datetime) else str(created_date)

                    last_updated = stage.get('lastUpdatedDate', '')
                    if last_updated:
                        last_updated = last_updated.strftime('%Y-%m-%d %H:%M:%S') if isinstance(last_updated, datetime.datetime) else str(last_updated)

                    # Caching
                    cache_enabled = stage.get('cacheClusterEnabled', False)
                    cache_size = stage.get('cacheClusterSize', 'N/A')

                    # Logging
                    method_settings = stage.get('methodSettings', {})
                    logging_level = 'OFF'
                    if method_settings:
                        for _key, value in method_settings.items():
                            if 'loggingLevel' in value:
                                logging_level = value.get('loggingLevel', 'OFF')
                                break

                    # Tracing
                    tracing_enabled = stage.get('tracingEnabled', False)

                    # Throttling
                    throttle_burst = method_settings.get('*/*', {}).get('throttlingBurstLimit', 'N/A') if method_settings else 'N/A'
                    throttle_rate = method_settings.get('*/*', {}).get('throttlingRateLimit', 'N/A') if method_settings else 'N/A'

                    # Tags
                    tags = stage.get('tags', {})
                    tags_str = ', '.join([f"{k}={v}" for k, v in tags.items()]) if tags else 'None'

                    region_stages.append({
                        'Region': region,
                        'API ID': api_id,
                        'API Name': api_name,
                        'Stage Name': stage_name,
                        'Deployment ID': deployment_id,
                        'Description': description,
                        'Cache Enabled': cache_enabled,
                        'Cache Size': cache_size if cache_enabled else 'N/A',
                        'Logging Level': logging_level,
                        'X-Ray Tracing': tracing_enabled,
                        'Throttle Burst Limit': throttle_burst,
                        'Throttle Rate Limit': throttle_rate,
                        'Created Date': created_date if created_date else 'N/A',
                        'Last Updated': last_updated if last_updated else 'N/A',
                        'Tags': tags_str
                    })

            except Exception as e:
                utils.log_warning(f"Could not get stages for API {api_name}: {e}")

    except Exception as e:
        utils.log_error(f"Error collecting API stages in region {region}", e)

    utils.log_info(f"Found {len(region_stages)} API stages in {region}")
    return region_stages


@utils.aws_error_handler("Collecting API stages", default_return=[])
def collect_api_stages(regions: list[str]) -> list[dict[str, Any]]:
    """
    Collect API Gateway stage information for REST APIs.

    Args:
        regions: List of AWS regions to scan

    Returns:
        list: List of dictionaries with stage information
    """
    print("\n=== COLLECTING API STAGES ===")
    utils.log_info("Using concurrent region scanning for improved performance")

    # scan_regions_concurrent returns a list-of-lists (one list per region); flatten.
    all_stages = [
        stage
        for region_stages in utils.scan_regions_concurrent(
            regions=regions,
            scan_function=scan_api_stages_in_region,
        )
        for stage in region_stages
    ]

    utils.log_success(f"Total API stages collected: {len(all_stages)}")
    return all_stages


def export_api_gateway_data(account_id: str, account_name: str):
    """
    Export API Gateway information to an Excel file.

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

    # STEP 1: Collect REST APIs (primary scope — region failures must
    # propagate as failed_regions, never collapse into "empty").
    rest_apis, failed_regions = collect_rest_apis(regions)
    if rest_apis:
        data_frames['REST APIs'] = pd.DataFrame(rest_apis)

    # STEP 2: Collect HTTP APIs
    http_apis = collect_http_apis(regions)
    if http_apis:
        data_frames['HTTP APIs'] = pd.DataFrame(http_apis)

    # STEP 3: Collect API stages
    stages = collect_api_stages(regions)
    if stages:
        data_frames['API Stages'] = pd.DataFrame(stages)

    # STEP 4: Create summary
    if rest_apis or http_apis or stages:
        summary_data = []

        total_rest_apis = len(rest_apis)
        total_http_apis = len(http_apis)
        total_stages = len(stages)

        summary_data.append({'Metric': 'Total REST APIs', 'Value': total_rest_apis})
        summary_data.append({'Metric': 'Total HTTP APIs', 'Value': total_http_apis})
        summary_data.append({'Metric': 'Total API Stages', 'Value': total_stages})

        data_frames['Summary'] = pd.DataFrame(summary_data)

    # Export whatever succeeded — a partial export is still produced when
    # some regions failed (see the silent-collection-failure blast-radius
    # audit). KEEP the existing always-written Summary/file logic: a Summary
    # sheet lands whenever any of the three collections found data.
    if data_frames:
        # STEP 5: Prepare all DataFrames for export
        for sheet_name in data_frames:
            data_frames[sheet_name] = utils.prepare_dataframe_for_export(data_frames[sheet_name])

        # STEP 6: Create filename and export
        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        final_excel_file = utils.create_export_filename(
            account_name,
            'api-gateway',
            region_suffix,
            current_date
        )

        # Save using utils module for consistent formatting
        try:
            output_path = utils.save_multiple_dataframes_to_excel(data_frames, final_excel_file)

            if output_path:
                utils.log_success("API Gateway data exported successfully!")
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
        utils.log_warning("No API Gateway data was collected. Nothing to export.")
        print("\nNo API Gateway resources found in the selected region(s).")

    # If ANY region failed the REST APIs scope collection, make it loud: write
    # a marker and exit non-zero, even if some data (from this scope or the
    # HTTP APIs/stages enrichment) was exported. A partial export that looks
    # complete is exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'api-gateway', failed_regions)
        print(
            "\nERROR: API Gateway export completed with failures — data is incomplete. "
            "See the *-api-gateway-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    # Initialize logging
    utils.setup_logging("api-gateway-export")
    SCRIPT_START_TIME = datetime.datetime.now()
    utils.log_script_start("api-gateway-export.py", "AWS API Gateway Export Tool")

    try:
        # Print title and get account information
        account_id, account_name = utils.print_script_banner("AWS API GATEWAY EXPORT")

        # Check and install dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            sys.exit(1)

        # Check if account name is unknown
        if account_name == "unknown" and not utils.prompt_for_confirmation("Unable to determine account name. Proceed anyway?", default=False):
            print("Exiting script...")
            sys.exit(0)

        # Export API Gateway data
        export_api_gateway_data(account_id, account_name)

        print("\nAPI Gateway export script execution completed.")

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        utils.log_info("Script cancelled by user")
        sys.exit(1)
    except Exception as e:
        utils.log_error("An unexpected error occurred", e)
        sys.exit(1)
    finally:
        utils.log_script_end("api-gateway-export.py", SCRIPT_START_TIME)


if __name__ == "__main__":
    main()
