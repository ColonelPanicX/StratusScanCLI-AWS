#!/usr/bin/env python3
"""
AWS App Runner Export Script for StratusScan

Exports comprehensive AWS App Runner service information including web applications,
API services, auto-scaling configurations, and custom domains.

Features:
- App Runner Services: Container and source code based applications
- Auto Scaling Configurations: CPU and memory-based scaling rules
- VPC Connectors: Private VPC connectivity configurations
- Custom Domains: Domain associations and SSL certificates
- Summary: Service counts, status distribution, and metrics

Output: Excel file with 5 worksheets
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
    "apprunner:DescribeAutoScalingConfiguration",
    "apprunner:DescribeCustomDomains",
    "apprunner:DescribeService",
    "apprunner:DescribeVpcConnector",
    "apprunner:ListAutoScalingConfigurations",
    "apprunner:ListServices",
    "apprunner:ListVpcConnectors",
]

args = utils.parse_script_args("Export AWS App Runner services to Excel")

def _build_service_row(service_summary: dict[str, Any], region: str) -> dict[str, Any]:
    """
    Build the export row for a single App Runner service.

    Extracted so the per-service processing can be wrapped in try/except by
    the caller: a malformed service entry is logged and skipped rather than
    discarding the whole region's results.

    Args:
        service_summary: A single ServiceSummaryList entry from list_services.
        region: AWS region name.

    Returns:
        dict: The assembled service row.

    Raises:
        Exception: Any error building this row (caller logs and skips it).
    """
    service_arn = service_summary.get('ServiceArn', 'N/A')
    service_name = service_summary.get('ServiceName', 'N/A')
    service_id = service_summary.get('ServiceId', 'N/A')
    service_url = service_summary.get('ServiceUrl', 'N/A')
    status = service_summary.get('Status', 'N/A')

    apprunner_client = utils.get_boto3_client('apprunner', region_name=region)
    service_response = apprunner_client.describe_service(ServiceArn=service_arn)
    service = service_response.get('Service', {})

    # Source configuration
    source_config = service.get('SourceConfiguration', {})

    # Image repository or code repository
    image_repo = source_config.get('ImageRepository', {})
    code_repo = source_config.get('CodeRepository', {})

    if image_repo:
        source_type = 'Container Image'
        image_identifier = image_repo.get('ImageIdentifier', 'N/A')
        image_repo_type = image_repo.get('ImageRepositoryType', 'N/A')
        source_details = f"{image_repo_type}: {image_identifier}"
    elif code_repo:
        source_type = 'Source Code'
        source_code_version = code_repo.get('SourceCodeVersion', {})
        branch = source_code_version.get('Value', 'N/A')
        source_details = f"Branch: {branch}"
    else:
        source_type = 'Unknown'
        source_details = 'N/A'

    # Auto deployment
    auto_deploy_enabled = source_config.get('AutoDeploymentsEnabled', False)

    # Instance configuration
    instance_config = service.get('InstanceConfiguration', {})
    cpu = instance_config.get('Cpu', 'N/A')
    memory = instance_config.get('Memory', 'N/A')
    instance_role_arn = instance_config.get('InstanceRoleArn', 'N/A')

    # Extract role name
    instance_role = 'N/A'
    if instance_role_arn != 'N/A' and '/' in instance_role_arn:
        instance_role = instance_role_arn.split('/')[-1]

    # Health check configuration
    health_check_config = service.get('HealthCheckConfiguration', {})
    health_check_protocol = health_check_config.get('Protocol', 'N/A')
    health_check_path = health_check_config.get('Path', 'N/A')
    health_check_interval = health_check_config.get('Interval', 'N/A')
    health_check_timeout = health_check_config.get('Timeout', 'N/A')

    # Auto scaling configuration ARN
    auto_scaling_config_name = service.get('AutoScalingConfigurationSummary', {}).get('AutoScalingConfigurationName', 'N/A')

    # Network configuration
    network_config = service.get('NetworkConfiguration', {})
    egress_config = network_config.get('EgressConfiguration', {})
    egress_type = egress_config.get('EgressType', 'DEFAULT')  # DEFAULT or VPC
    vpc_connector_arn = egress_config.get('VpcConnectorArn', 'N/A') if egress_type == 'VPC' else 'N/A'

    # Encryption configuration
    encryption_config = service.get('EncryptionConfiguration', {})
    kms_key = encryption_config.get('KmsKey', 'AWS Managed')

    # Created and updated timestamps
    created_at = service.get('CreatedAt')
    created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S') if created_at else 'N/A'

    updated_at = service.get('UpdatedAt')
    updated_at_str = updated_at.strftime('%Y-%m-%d %H:%M:%S') if updated_at else 'N/A'

    return {
        'Region': region,
        'Service Name': service_name,
        'Service ID': service_id,
        'Status': status,
        'Service URL': service_url,
        'Source Type': source_type,
        'Source Details': source_details,
        'Auto Deploy': 'Enabled' if auto_deploy_enabled else 'Disabled',
        'CPU': cpu,
        'Memory': memory,
        'Instance Role': instance_role,
        'Health Check Protocol': health_check_protocol,
        'Health Check Path': health_check_path,
        'Health Check Interval (s)': health_check_interval,
        'Health Check Timeout (s)': health_check_timeout,
        'Auto Scaling Config': auto_scaling_config_name,
        'Egress Type': egress_type,
        'VPC Connector': vpc_connector_arn if egress_type == 'VPC' else 'N/A',
        'KMS Key': kms_key,
        'Created': created_at_str,
        'Updated': updated_at_str,
        'Service ARN': service_arn,
    }


def _scan_apprunner_services_region(region: str) -> list[dict[str, Any]]:
    """
    Scan App Runner services in a single region.

    This is the primary scope collector. It deliberately does NOT swallow
    region-level errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no App Runner services" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed services are skipped (logged) rather than aborting
    the whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    regional_services = []

    apprunner_client = utils.get_boto3_client('apprunner', region_name=region)
    next_token = None
    while True:
        params = {}
        params['MaxResults'] = 50
        if next_token:
            params['NextToken'] = next_token
        page = apprunner_client.list_services(**params)
        service_summaries = page.get('ServiceSummaryList', [])

        for service_summary in service_summaries:
            service_name = service_summary.get('ServiceName', 'N/A')
            try:
                regional_services.append(_build_service_row(service_summary, region))
            except Exception as e:
                # One malformed service is skipped, not fatal to the region.
                utils.log_warning(f"Could not get details for service {service_name}: {str(e)}")
                continue

        next_token = page.get('NextToken')
        if not next_token:
            break

    return regional_services


def collect_apprunner_services(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect App Runner service information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(services, failed_regions)`` where ``failed_regions`` is a
        list of ``(region, error_message)`` tuples.
    """
    print("\n=== COLLECTING APP RUNNER SERVICES ===")
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions,
        _scan_apprunner_services_region,
        show_progress=True,
        collect_failures=True,
    )
    all_services = [svc for result in region_results for svc in result]
    utils.log_success(f"Total App Runner services collected: {len(all_services)}")
    return all_services, failed_regions


def _scan_auto_scaling_configs_region(region: str) -> list[dict[str, Any]]:
    """Scan App Runner auto scaling configs in a single region."""
    regional_configs = []

    try:
        apprunner_client = utils.get_boto3_client('apprunner', region_name=region)
        next_token = None
        while True:
            params = {}
            params['MaxResults'] = 50
            if next_token:
                params['NextToken'] = next_token
            page = apprunner_client.list_auto_scaling_configurations(**params)
            config_summaries = page.get('AutoScalingConfigurationSummaryList', [])

            for config_summary in config_summaries:
                config_arn = config_summary.get('AutoScalingConfigurationArn', 'N/A')
                config_name = config_summary.get('AutoScalingConfigurationName', 'N/A')
                config_revision = config_summary.get('AutoScalingConfigurationRevision', 'N/A')

                # Get detailed configuration
                try:
                    config_response = apprunner_client.describe_auto_scaling_configuration(
                        AutoScalingConfigurationArn=config_arn
                    )
                    config = config_response.get('AutoScalingConfiguration', {})

                    max_concurrency = config.get('MaxConcurrency', 'N/A')
                    min_size = config.get('MinSize', 'N/A')
                    max_size = config.get('MaxSize', 'N/A')
                    status = config.get('Status', 'N/A')

                    # Creation timestamp
                    created_at = config.get('CreatedAt')
                    if created_at:
                        created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        created_at_str = 'N/A'

                    regional_configs.append({
                        'Region': region,
                        'Config Name': config_name,
                        'Revision': config_revision,
                        'Status': status,
                        'Max Concurrency': max_concurrency,
                        'Min Size': min_size,
                        'Max Size': max_size,
                        'Created': created_at_str,
                        'Config ARN': config_arn,
                    })

                except Exception as e:
                    utils.log_warning(f"Could not get details for auto scaling config {config_name}: {str(e)}")
                    continue

            next_token = page.get('NextToken')
            if not next_token:
                break

    except Exception as e:
        utils.log_error(f"Error collecting App Runner auto scaling configs in {region}", e)

    return regional_configs


@utils.aws_error_handler("Collecting App Runner auto scaling configs", default_return=[])
def collect_auto_scaling_configs(regions: list[str]) -> list[dict[str, Any]]:
    """Collect App Runner auto scaling configuration information from AWS regions."""
    print("\n=== COLLECTING APP RUNNER AUTO SCALING CONFIGS ===")
    results = utils.scan_regions_concurrent(regions, _scan_auto_scaling_configs_region)
    all_configs = [cfg for result in results for cfg in result]
    utils.log_success(f"Total App Runner auto scaling configs collected: {len(all_configs)}")
    return all_configs


def _scan_vpc_connectors_region(region: str) -> list[dict[str, Any]]:
    """Scan App Runner VPC connectors in a single region."""
    regional_connectors = []

    try:
        apprunner_client = utils.get_boto3_client('apprunner', region_name=region)
        next_token = None
        while True:
            params = {}
            params['MaxResults'] = 50
            if next_token:
                params['NextToken'] = next_token
            page = apprunner_client.list_vpc_connectors(**params)
            connector_summaries = page.get('VpcConnectors', [])

            for connector_summary in connector_summaries:
                connector_arn = connector_summary.get('VpcConnectorArn', 'N/A')
                connector_name = connector_summary.get('VpcConnectorName', 'N/A')
                status = connector_summary.get('Status', 'N/A')

                # Get detailed connector information
                try:
                    connector_response = apprunner_client.describe_vpc_connector(
                        VpcConnectorArn=connector_arn
                    )
                    connector = connector_response.get('VpcConnector', {})

                    vpc_connector_revision = connector.get('VpcConnectorRevision', 'N/A')
                    subnets = connector.get('Subnets', [])
                    subnets_str = ', '.join(subnets) if subnets else 'N/A'

                    security_groups = connector.get('SecurityGroups', [])
                    security_groups_str = ', '.join(security_groups) if security_groups else 'N/A'

                    # Creation timestamp
                    created_at = connector.get('CreatedAt')
                    if created_at:
                        created_at_str = created_at.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        created_at_str = 'N/A'

                    regional_connectors.append({
                        'Region': region,
                        'Connector Name': connector_name,
                        'Revision': vpc_connector_revision,
                        'Status': status,
                        'Subnets': subnets_str,
                        'Security Groups': security_groups_str,
                        'Created': created_at_str,
                        'Connector ARN': connector_arn,
                    })

                except Exception as e:
                    utils.log_warning(f"Could not get details for VPC connector {connector_name}: {str(e)}")
                    continue

            next_token = page.get('NextToken')
            if not next_token:
                break

    except Exception as e:
        utils.log_error(f"Error collecting App Runner VPC connectors in {region}", e)

    return regional_connectors


@utils.aws_error_handler("Collecting App Runner VPC connectors", default_return=[])
def collect_vpc_connectors(regions: list[str]) -> list[dict[str, Any]]:
    """Collect App Runner VPC connector information from AWS regions."""
    print("\n=== COLLECTING APP RUNNER VPC CONNECTORS ===")
    results = utils.scan_regions_concurrent(regions, _scan_vpc_connectors_region)
    all_connectors = [conn for result in results for conn in result]
    utils.log_success(f"Total App Runner VPC connectors collected: {len(all_connectors)}")
    return all_connectors


@utils.aws_error_handler("Collecting App Runner custom domains", default_return=[])
def collect_custom_domains(regions: list[str], services: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collect App Runner custom domain associations from AWS regions."""
    all_domains = []

    for region in regions:
        utils.log_info(f"Scanning App Runner custom domains in {region}...")
        apprunner_client = utils.get_boto3_client('apprunner', region_name=region)

        # Get custom domains for each service
        region_services = [s for s in services if s['Region'] == region]

        for service in region_services:
            service_arn = service['Service ARN']
            service_name = service['Service Name']

            try:
                # describe_custom_domains is the real App Runner op (there is no
                # list_custom_domains) and it is not paginatable — page manually
                # via NextToken.
                next_token = None
                while True:
                    kwargs = {'ServiceArn': service_arn}
                    if next_token:
                        kwargs['NextToken'] = next_token
                    response = apprunner_client.describe_custom_domains(**kwargs)
                    custom_domains = response.get('CustomDomains', [])

                    for domain in custom_domains:
                        domain_name = domain.get('DomainName', 'N/A')
                        enable_www_subdomain = domain.get('EnableWWWSubdomain', False)
                        status = domain.get('Status', 'N/A')

                        # Certificate validation records
                        cert_validation_records = domain.get('CertificateValidationRecords', [])
                        cert_records_str = 'N/A'
                        if cert_validation_records:
                            records = [f"{r.get('Name', '')}: {r.get('Value', '')}" for r in cert_validation_records]
                            cert_records_str = ' | '.join(records[:2])  # First 2 records
                            if len(cert_validation_records) > 2:
                                cert_records_str += f" (+{len(cert_validation_records) - 2} more)"

                        all_domains.append({
                            'Region': region,
                            'Service Name': service_name,
                            'Domain Name': domain_name,
                            'WWW Subdomain': 'Enabled' if enable_www_subdomain else 'Disabled',
                            'Status': status,
                            'Certificate Validation': cert_records_str,
                        })

                    next_token = response.get('NextToken')
                    if not next_token:
                        break

            except Exception as e:
                utils.log_warning(f"Could not get custom domains for service {service_name}: {str(e)}")
                continue

        utils.log_success(f"Collected {len([d for d in all_domains if d['Region'] == region])} App Runner custom domains from {region}")

    return all_domains


def generate_summary(services: list[dict[str, Any]],
                     auto_scaling_configs: list[dict[str, Any]],
                     vpc_connectors: list[dict[str, Any]],
                     custom_domains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Generate summary statistics for App Runner resources."""
    summary = []

    # Overall counts
    summary.append({
        'Metric': 'Total App Runner Services',
        'Count': len(services),
        'Details': f"{len([s for s in services if s['Status'] == 'RUNNING'])} running"
    })

    summary.append({
        'Metric': 'Total Auto Scaling Configs',
        'Count': len(auto_scaling_configs),
        'Details': f"{len(auto_scaling_configs)} scaling configurations"
    })

    summary.append({
        'Metric': 'Total VPC Connectors',
        'Count': len(vpc_connectors),
        'Details': f"{len(vpc_connectors)} VPC connectors for private networking"
    })

    summary.append({
        'Metric': 'Total Custom Domains',
        'Count': len(custom_domains),
        'Details': f"{len(custom_domains)} custom domain associations"
    })

    # Source types
    if services:
        source_types = {}
        for service in services:
            source_type = service['Source Type']
            source_types[source_type] = source_types.get(source_type, 0) + 1

        type_details = ', '.join([f"{stype}: {count}" for stype, count in sorted(source_types.items())])
        summary.append({
            'Metric': 'Services by Source Type',
            'Count': len(source_types),
            'Details': type_details
        })

    # Auto deployment
    if services:
        auto_deploy_enabled = len([s for s in services if s['Auto Deploy'] == 'Enabled'])
        summary.append({
            'Metric': 'Auto Deployment Enabled',
            'Count': auto_deploy_enabled,
            'Details': f"{auto_deploy_enabled}/{len(services)} services with auto deployment"
        })

    # VPC connectivity
    if services:
        vpc_connected = len([s for s in services if s['Egress Type'] == 'VPC'])
        summary.append({
            'Metric': 'VPC Connected Services',
            'Count': vpc_connected,
            'Details': f"{vpc_connected}/{len(services)} services connected to VPC"
        })

    # Services by region
    if services:
        regions = {}
        for service in services:
            region = service['Region']
            regions[region] = regions.get(region, 0) + 1

        region_details = ', '.join([f"{region}: {count}" for region, count in sorted(regions.items())])
        summary.append({
            'Metric': 'Services by Region',
            'Count': len(regions),
            'Details': region_details
        })

    return summary


def _run_export(account_id: str, account_name: str, regions: list[str]) -> None:
    """Collect App Runner data and write the Excel export."""
    # Collect data
    print("\n=== Collecting App Runner Data ===")
    # PRIMARY scope: region failures must propagate as failed_regions, never
    # collapse into "empty". Auto-scaling configs / VPC connectors / custom
    # domains below are enrichment and stay graceful.
    services, failed_regions = collect_apprunner_services(regions)
    auto_scaling_configs = collect_auto_scaling_configs(regions)
    vpc_connectors = collect_vpc_connectors(regions)
    custom_domains = collect_custom_domains(regions, services)

    # Generate summary
    summary = generate_summary(services, auto_scaling_configs, vpc_connectors, custom_domains)

    # Convert to DataFrames
    services_df = pd.DataFrame(services) if services else pd.DataFrame()
    auto_scaling_df = pd.DataFrame(auto_scaling_configs) if auto_scaling_configs else pd.DataFrame()
    vpc_connectors_df = pd.DataFrame(vpc_connectors) if vpc_connectors else pd.DataFrame()
    custom_domains_df = pd.DataFrame(custom_domains) if custom_domains else pd.DataFrame()
    summary_df = pd.DataFrame(summary)

    # Prepare DataFrames for export
    if not services_df.empty:
        services_df = utils.prepare_dataframe_for_export(services_df)
    if not auto_scaling_df.empty:
        auto_scaling_df = utils.prepare_dataframe_for_export(auto_scaling_df)
    if not vpc_connectors_df.empty:
        vpc_connectors_df = utils.prepare_dataframe_for_export(vpc_connectors_df)
    if not custom_domains_df.empty:
        custom_domains_df = utils.prepare_dataframe_for_export(custom_domains_df)
    if not summary_df.empty:
        summary_df = utils.prepare_dataframe_for_export(summary_df)

    # Create export filename
    region_suffix = regions[0] if len(regions) == 1 else 'all-regions'
    filename = utils.create_export_filename(account_name, 'apprunner', region_suffix)

    # Save to Excel with multiple sheets
    print("\n=== Exporting to Excel ===")
    dataframes = {
        'App Runner Services': services_df,
        'Auto Scaling Configs': auto_scaling_df,
        'VPC Connectors': vpc_connectors_df,
        'Custom Domains': custom_domains_df,
        'Summary': summary_df
    }

    utils.save_multiple_dataframes_to_excel(dataframes, filename)

    # If ANY region failed the App Runner Services scope collection, make it
    # loud: write a marker and exit non-zero, even though the forced Summary
    # sheet means a workbook always lands. A complete-looking file hiding
    # incomplete data is exactly the failure mode this guards against.
    # Genuinely-empty accounts (no failed_regions) stay exit 0 with no marker.
    if failed_regions:
        utils.report_collection_failures(account_name, 'apprunner', failed_regions)
        print(
            "\nERROR: App Runner export completed with failures — data is incomplete. "
            "See the *-apprunner-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    """Main execution function — 3-step state machine (region -> confirm -> export)."""
    if not utils.ensure_dependencies('pandas', 'openpyxl'):
        return
    global pd
    import pandas as pd
    utils.setup_logging("apprunner-export")

    try:
        account_id, account_name = utils.print_script_banner("AWS APP RUNNER EXPORT")

        step = 1
        regions = None

        while True:
            if step == 1:
                result = utils.prompt_region_selection(service_name="App Runner")
                if result == 'back':
                    sys.exit(10)
                if result == 'exit':
                    sys.exit(11)
                regions = result
                step = 2

            elif step == 2:
                region_str = regions[0] if len(regions) == 1 else f"{len(regions)} regions"
                msg = f"Ready to export App Runner data ({region_str})."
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
