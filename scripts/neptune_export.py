#!/usr/bin/env python3
"""
Neptune Export Script for StratusScan

Exports comprehensive AWS Neptune (Graph Database) cluster and instance information
including cluster details, instances, snapshots, endpoints, and parameter groups.

Features:
- Neptune Clusters: Configuration, encryption, backup retention
- Neptune Instances: Instance details, status, endpoint information
- Cluster Snapshots: Backup information and restore points
- Cluster Endpoints: Custom endpoints for workload routing
- Summary: Resource counts and key metrics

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
    "neptune-graph:ListGraphs",
    "rds:DescribeDBClusterEndpoints",
    "rds:DescribeDBClusterSnapshots",
    "rds:DescribeDBClusters",
    "rds:DescribeDBInstances",
]

args = utils.parse_script_args("Export Amazon Neptune clusters to Excel")

def load_neptune_pricing_data(region: str) -> tuple[dict[str, float], dict[str, Any]]:
    """
    Load the scanned Region's Neptune on-demand monthly rates (Standard storage config).

    Returns ``({instance_class: USD/month}, provenance)``. Only ``region``'s own
    AWS price feed rows are used (#323); a class or Region with no row is absent.
    """
    try:
        blocks, provenance = utils.bundled_record_pricing('neptune', region)
    except Exception as e:
        utils.log_warning(f"Error loading Neptune pricing data: {e}")
        return {}, {"source": "unavailable", "region": region, "region_rows": 0}
    pricing = {
        name: block['on_demand_monthly_usd']
        for name, block in blocks.items()
        if block.get('on_demand_monthly_usd') is not None
    }
    provenance = dict(provenance)
    provenance['region_rows'] = len(pricing)
    return pricing, provenance


def calculate_neptune_instance_monthly_cost(instance_class: str, pricing_data: dict[str, float]):
    """Return monthly on-demand cost for a single Neptune instance, or 'N/A'."""
    monthly = pricing_data.get(instance_class)
    if monthly is None:
        return 'N/A'
    return round(float(monthly), 2)


def _build_cluster_row(cluster: dict[str, Any], region: str) -> dict[str, Any]:
    """Build a single Neptune cluster export row from a describe response."""
    cluster_id = cluster.get('DBClusterIdentifier', 'N/A')

    # Basic cluster information
    engine = cluster.get('Engine', 'N/A')
    engine_version = cluster.get('EngineVersion', 'N/A')
    status = cluster.get('Status', 'unknown')

    # Endpoint information
    endpoint = cluster.get('Endpoint', 'N/A')
    reader_endpoint = cluster.get('ReaderEndpoint', 'N/A')
    port = cluster.get('Port', 0)

    # Member instances
    cluster_members = cluster.get('DBClusterMembers', [])
    member_count = len(cluster_members)

    # Primary instance identifier
    primary_instance = 'N/A'
    for member in cluster_members:
        if member.get('IsClusterWriter', False):
            primary_instance = member.get('DBInstanceIdentifier', 'N/A')
            break

    # Multi-AZ and availability zones
    multi_az = cluster.get('MultiAZ', False)
    availability_zones = cluster.get('AvailabilityZones', [])
    az_list = ', '.join(availability_zones) if availability_zones else 'N/A'

    # Backup configuration
    backup_retention_period = cluster.get('BackupRetentionPeriod', 0)
    preferred_backup_window = cluster.get('PreferredBackupWindow', 'N/A')
    preferred_maintenance_window = cluster.get('PreferredMaintenanceWindow', 'N/A')

    # Encryption
    storage_encrypted = cluster.get('StorageEncrypted', False)
    kms_key_id = cluster.get('KmsKeyId', 'N/A')
    if kms_key_id != 'N/A' and '/' in kms_key_id:
        kms_key_id = kms_key_id.split('/')[-1]  # Extract key ID from ARN

    # IAM database authentication
    iam_database_authentication_enabled = cluster.get('IAMDatabaseAuthenticationEnabled', False)

    # Deletion protection
    deletion_protection = cluster.get('DeletionProtection', False)

    # Cluster creation time
    cluster_create_time = cluster.get('ClusterCreateTime')
    if cluster_create_time:
        cluster_create_time_str = cluster_create_time.strftime('%Y-%m-%d %H:%M:%S')
    else:
        cluster_create_time_str = 'N/A'

    # VPC security groups
    vpc_security_groups = cluster.get('VpcSecurityGroups', [])
    security_group_ids = [sg.get('VpcSecurityGroupId', '') for sg in vpc_security_groups]
    security_groups_str = ', '.join(security_group_ids) if security_group_ids else 'N/A'

    # DB subnet group
    db_subnet_group = cluster.get('DBSubnetGroup', 'N/A')

    # Cluster parameter group
    db_cluster_parameter_group = cluster.get('DBClusterParameterGroup', 'N/A')

    # Enabled CloudWatch logs exports
    enabled_cloudwatch_logs_exports = cluster.get('EnabledCloudwatchLogsExports', [])
    logs_exports_str = ', '.join(enabled_cloudwatch_logs_exports) if enabled_cloudwatch_logs_exports else 'None'

    # Serverless v2 scaling configuration
    serverless_v2_scaling = cluster.get('ServerlessV2ScalingConfiguration', {})
    if serverless_v2_scaling:
        min_capacity = serverless_v2_scaling.get('MinCapacity', 'N/A')
        max_capacity = serverless_v2_scaling.get('MaxCapacity', 'N/A')
        serverless_config = f"Min: {min_capacity}, Max: {max_capacity}"
    else:
        serverless_config = 'N/A'

    return {
        'Region': region,
        'Cluster ID': cluster_id,
        'Engine': engine,
        'Engine Version': engine_version,
        'Status': status,
        'Endpoint': endpoint,
        'Reader Endpoint': reader_endpoint,
        'Port': port,
        'Member Instances': member_count,
        'Primary Instance': primary_instance,
        'Multi-AZ': 'Yes' if multi_az else 'No',
        'Availability Zones': az_list,
        'Backup Retention (Days)': backup_retention_period,
        'Backup Window': preferred_backup_window,
        'Maintenance Window': preferred_maintenance_window,
        'Storage Encrypted': 'Yes' if storage_encrypted else 'No',
        'KMS Key ID': kms_key_id if storage_encrypted else 'N/A',
        'IAM Auth Enabled': 'Yes' if iam_database_authentication_enabled else 'No',
        'Deletion Protection': 'Yes' if deletion_protection else 'No',
        'Serverless v2 Config': serverless_config,
        'Created': cluster_create_time_str,
        'Security Groups': security_groups_str,
        'Subnet Group': db_subnet_group,
        'Parameter Group': db_cluster_parameter_group,
        'CloudWatch Logs': logs_exports_str,
    }


def _scan_neptune_clusters_region(region: str) -> list[dict[str, Any]]:
    """
    Collect Neptune clusters from a single region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no Neptune clusters" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed clusters are skipped (logged) rather than aborting
    the whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    utils.log_info(f"Scanning Neptune clusters in {region}...")
    neptune_client = utils.get_boto3_client('neptune', region_name=region)

    region_clusters = []
    paginator = neptune_client.get_paginator('describe_db_clusters')
    for page in paginator.paginate():
        db_clusters = page.get('DBClusters', [])

        for cluster in db_clusters:
            try:
                region_clusters.append(_build_cluster_row(cluster, region))
            except Exception as e:
                # One malformed cluster is skipped, not fatal to the region.
                utils.log_error(
                    f"Skipping malformed Neptune cluster in {region}: "
                    f"{cluster.get('DBClusterIdentifier', '<unknown>')}",
                    e,
                )
                continue

    utils.log_success(f"Collected {len(region_clusters)} Neptune clusters from {region}")
    return region_clusters


def collect_neptune_clusters(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect Neptune cluster information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(clusters, failed_regions)`` where ``failed_regions`` is a
        list of ``(region, error_message)`` tuples.
    """
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_neptune_clusters_region,
        show_progress=True,
        collect_failures=True,
    )
    all_clusters = [cluster for result in region_results for cluster in result]
    return all_clusters, failed_regions


@utils.aws_error_handler("Collecting Neptune instances", default_return=[])
def collect_neptune_instances(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Neptune instance information from AWS regions."""
    all_instances = []

    for region in regions:
        pricing_data, pricing_provenance = load_neptune_pricing_data(region)
        pricing_note = utils.pricing_cost_note(pricing_provenance)
        utils.log_info(f"Scanning Neptune instances in {region}...")
        neptune_client = utils.get_boto3_client('neptune', region_name=region)

        paginator = neptune_client.get_paginator('describe_db_instances')
        # Filter for Neptune instances only (engine = neptune)
        for page in paginator.paginate(Filters=[{'Name': 'engine', 'Values': ['neptune']}]):
            db_instances = page.get('DBInstances', [])

            for instance in db_instances:
                instance_id = instance.get('DBInstanceIdentifier', 'N/A')

                # Basic instance information
                instance_class = instance.get('DBInstanceClass', 'N/A')
                engine = instance.get('Engine', 'N/A')
                engine_version = instance.get('EngineVersion', 'N/A')
                status = instance.get('DBInstanceStatus', 'unknown')

                # Cluster membership
                cluster_id = instance.get('DBClusterIdentifier', 'N/A')

                # Endpoint information
                endpoint = instance.get('Endpoint', {})
                endpoint_address = endpoint.get('Address', 'N/A') if endpoint else 'N/A'
                endpoint_port = endpoint.get('Port', 0) if endpoint else 0

                # Availability zone
                availability_zone = instance.get('AvailabilityZone', 'N/A')

                # Instance role (writer or reader)
                promotion_tier = instance.get('PromotionTier', 'N/A')

                # Auto minor version upgrade
                auto_minor_version_upgrade = instance.get('AutoMinorVersionUpgrade', False)

                # Preferred maintenance window
                preferred_maintenance_window = instance.get('PreferredMaintenanceWindow', 'N/A')

                # Instance creation time
                instance_create_time = instance.get('InstanceCreateTime')
                if instance_create_time:
                    instance_create_time_str = instance_create_time.strftime('%Y-%m-%d %H:%M:%S')
                else:
                    instance_create_time_str = 'N/A'

                # CA certificate identifier
                ca_certificate_identifier = instance.get('CACertificateIdentifier', 'N/A')

                # Storage type
                storage_type = instance.get('StorageType', 'N/A')

                # Performance Insights
                performance_insights_enabled = instance.get('PerformanceInsightsEnabled', False)

                # Enabled CloudWatch logs exports
                enabled_cloudwatch_logs_exports = instance.get('EnabledCloudwatchLogsExports', [])
                logs_exports_str = ', '.join(enabled_cloudwatch_logs_exports) if enabled_cloudwatch_logs_exports else 'None'

                monthly_cost = calculate_neptune_instance_monthly_cost(instance_class, pricing_data)

                all_instances.append({
                    'Region': region,
                    'Instance ID': instance_id,
                    'Cluster ID': cluster_id,
                    'Instance Class': instance_class,
                    'Engine': engine,
                    'Engine Version': engine_version,
                    'Status': status,
                    'Endpoint': endpoint_address,
                    'Port': endpoint_port,
                    'Availability Zone': availability_zone,
                    'Promotion Tier': promotion_tier,
                    'Storage Type': storage_type,
                    'Auto Minor Version Upgrade': 'Yes' if auto_minor_version_upgrade else 'No',
                    'Performance Insights': 'Enabled' if performance_insights_enabled else 'Disabled',
                    'Maintenance Window': preferred_maintenance_window,
                    'Created': instance_create_time_str,
                    'CA Certificate': ca_certificate_identifier,
                    'CloudWatch Logs': logs_exports_str,
                    'Monthly Cost (On-Demand)': monthly_cost,
                    'Cost Note': (
                        f'Standard storage config; instance only. {pricing_note}'
                        if monthly_cost != 'N/A'
                        else f'No rate for this instance class in {region}. {pricing_note}'
                    ),
                })

        utils.log_success(f"Collected {len([i for i in all_instances if i['Region'] == region])} Neptune instances from {region}")

    return all_instances


@utils.aws_error_handler("Collecting Neptune snapshots", default_return=[])
def collect_neptune_snapshots(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Neptune cluster snapshot information from AWS regions."""
    all_snapshots = []

    for region in regions:
        utils.log_info(f"Scanning Neptune snapshots in {region}...")
        neptune_client = utils.get_boto3_client('neptune', region_name=region)

        paginator = neptune_client.get_paginator('describe_db_cluster_snapshots')
        for page in paginator.paginate():
            db_snapshots = page.get('DBClusterSnapshots', [])

            for snapshot in db_snapshots:
                snapshot_id = snapshot.get('DBClusterSnapshotIdentifier', 'N/A')

                # Basic snapshot information
                cluster_id = snapshot.get('DBClusterIdentifier', 'N/A')
                snapshot_type = snapshot.get('SnapshotType', 'N/A')  # manual or automated
                status = snapshot.get('Status', 'unknown')

                # Snapshot creation time
                snapshot_create_time = snapshot.get('SnapshotCreateTime')
                if snapshot_create_time:
                    snapshot_create_time_str = snapshot_create_time.strftime('%Y-%m-%d %H:%M:%S')
                else:
                    snapshot_create_time_str = 'N/A'

                # Engine information
                engine = snapshot.get('Engine', 'N/A')
                engine_version = snapshot.get('EngineVersion', 'N/A')

                # Storage information
                allocated_storage = snapshot.get('AllocatedStorage', 0)
                storage_encrypted = snapshot.get('StorageEncrypted', False)
                kms_key_id = snapshot.get('KmsKeyId', 'N/A')
                if kms_key_id != 'N/A' and '/' in kms_key_id:
                    kms_key_id = kms_key_id.split('/')[-1]  # Extract key ID from ARN

                # Availability zones
                availability_zones = snapshot.get('AvailabilityZones', [])
                az_list = ', '.join(availability_zones) if availability_zones else 'N/A'

                # VPC ID
                vpc_id = snapshot.get('VpcId', 'N/A')

                # Percent progress
                percent_progress = snapshot.get('PercentProgress', 0)

                # IAM database authentication
                iam_database_authentication_enabled = snapshot.get('IAMDatabaseAuthenticationEnabled', False)

                # Cluster snapshot ARN
                snapshot_arn = snapshot.get('DBClusterSnapshotArn', 'N/A')

                all_snapshots.append({
                    'Region': region,
                    'Snapshot ID': snapshot_id,
                    'Cluster ID': cluster_id,
                    'Snapshot Type': snapshot_type.upper(),
                    'Status': status,
                    'Created': snapshot_create_time_str,
                    'Engine': engine,
                    'Engine Version': engine_version,
                    'Allocated Storage (GB)': allocated_storage,
                    'Storage Encrypted': 'Yes' if storage_encrypted else 'No',
                    'KMS Key ID': kms_key_id if storage_encrypted else 'N/A',
                    'IAM Auth Enabled': 'Yes' if iam_database_authentication_enabled else 'No',
                    'Availability Zones': az_list,
                    'VPC ID': vpc_id,
                    'Progress (%)': percent_progress,
                    'Snapshot ARN': snapshot_arn,
                })

        utils.log_success(f"Collected {len([s for s in all_snapshots if s['Region'] == region])} Neptune snapshots from {region}")

    return all_snapshots


@utils.aws_error_handler("Collecting Neptune cluster endpoints", default_return=[])
def collect_neptune_endpoints(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Neptune cluster custom endpoint information from AWS regions."""
    all_endpoints = []

    for region in regions:
        utils.log_info(f"Scanning Neptune cluster endpoints in {region}...")
        neptune_client = utils.get_boto3_client('neptune', region_name=region)

        # First, get all clusters to retrieve their endpoints
        paginator = neptune_client.get_paginator('describe_db_clusters')
        for page in paginator.paginate():
            db_clusters = page.get('DBClusters', [])

            for cluster in db_clusters:
                cluster_id = cluster.get('DBClusterIdentifier', 'N/A')

                # Try to describe custom endpoints for this cluster
                try:
                    endpoint_paginator = neptune_client.get_paginator('describe_db_cluster_endpoints')
                    for endpoint_page in endpoint_paginator.paginate(
                        DBClusterIdentifier=cluster_id
                    ):
                        db_cluster_endpoints = endpoint_page.get('DBClusterEndpoints', [])

                        for endpoint in db_cluster_endpoints:
                            endpoint_id = endpoint.get('DBClusterEndpointIdentifier', 'N/A')
                            endpoint_type = endpoint.get('EndpointType', 'N/A')
                            custom_endpoint_type = endpoint.get('CustomEndpointType', 'N/A')
                            endpoint_address = endpoint.get('Endpoint', 'N/A')
                            status = endpoint.get('Status', 'unknown')

                            # Static members (instances included in endpoint)
                            static_members = endpoint.get('StaticMembers', [])
                            static_members_str = ', '.join(static_members) if static_members else 'N/A'

                            # Excluded members (instances excluded from endpoint)
                            excluded_members = endpoint.get('ExcludedMembers', [])
                            excluded_members_str = ', '.join(excluded_members) if excluded_members else 'N/A'

                            all_endpoints.append({
                                'Region': region,
                                'Cluster ID': cluster_id,
                                'Endpoint ID': endpoint_id,
                                'Endpoint Type': endpoint_type,
                                'Custom Endpoint Type': custom_endpoint_type,
                                'Endpoint Address': endpoint_address,
                                'Status': status,
                                'Static Members': static_members_str,
                                'Excluded Members': excluded_members_str,
                            })

                except Exception as e:
                    # Some clusters may not have custom endpoints, which is fine
                    utils.log_warning(f"Could not retrieve endpoints for cluster {cluster_id}: {str(e)}")
                    continue

        utils.log_success(f"Collected {len([e for e in all_endpoints if e['Region'] == region])} Neptune cluster endpoints from {region}")

    return all_endpoints


def generate_summary(clusters: list[dict[str, Any]],
                     instances: list[dict[str, Any]],
                     snapshots: list[dict[str, Any]],
                     endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Generate summary statistics for Neptune resources."""
    summary = []

    # Overall counts
    summary.append({
        'Metric': 'Total Neptune Clusters',
        'Count': len(clusters),
        'Details': f"{len([c for c in clusters if c['Status'] == 'available'])} available"
    })

    summary.append({
        'Metric': 'Total Neptune Instances',
        'Count': len(instances),
        'Details': f"{len([i for i in instances if i['Status'] == 'available'])} available"
    })

    summary.append({
        'Metric': 'Total Cluster Snapshots',
        'Count': len(snapshots),
        'Details': f"{len([s for s in snapshots if s['Snapshot Type'] == 'MANUAL'])} manual, {len([s for s in snapshots if s['Snapshot Type'] == 'AUTOMATED'])} automated"
    })

    summary.append({
        'Metric': 'Total Custom Endpoints',
        'Count': len(endpoints),
        'Details': f"{len([e for e in endpoints if e['Status'] == 'available'])} available"
    })

    # Encryption statistics for clusters
    encrypted_clusters = len([c for c in clusters if c['Storage Encrypted'] == 'Yes'])
    summary.append({
        'Metric': 'Encrypted Clusters',
        'Count': encrypted_clusters,
        'Details': f"{encrypted_clusters}/{len(clusters)} clusters encrypted" if clusters else "N/A"
    })

    # IAM database authentication
    iam_auth_clusters = len([c for c in clusters if c['IAM Auth Enabled'] == 'Yes'])
    summary.append({
        'Metric': 'IAM Auth Enabled Clusters',
        'Count': iam_auth_clusters,
        'Details': f"{iam_auth_clusters}/{len(clusters)} clusters with IAM auth" if clusters else "N/A"
    })

    # Deletion protection statistics
    protected_clusters = len([c for c in clusters if c['Deletion Protection'] == 'Yes'])
    summary.append({
        'Metric': 'Deletion Protected Clusters',
        'Count': protected_clusters,
        'Details': f"{protected_clusters}/{len(clusters)} clusters protected" if clusters else "N/A"
    })

    # Multi-AZ statistics
    multi_az_clusters = len([c for c in clusters if c['Multi-AZ'] == 'Yes'])
    summary.append({
        'Metric': 'Multi-AZ Clusters',
        'Count': multi_az_clusters,
        'Details': f"{multi_az_clusters}/{len(clusters)} clusters multi-AZ" if clusters else "N/A"
    })

    # Serverless v2 clusters
    serverless_clusters = len([c for c in clusters if c['Serverless v2 Config'] != 'N/A'])
    summary.append({
        'Metric': 'Serverless v2 Clusters',
        'Count': serverless_clusters,
        'Details': f"{serverless_clusters}/{len(clusters)} using Serverless v2" if clusters else "N/A"
    })

    # Backup retention statistics
    if clusters:
        avg_retention = sum(c['Backup Retention (Days)'] for c in clusters) / len(clusters)
        summary.append({
            'Metric': 'Average Backup Retention',
            'Count': round(avg_retention, 1),
            'Details': f"{round(avg_retention, 1)} days average"
        })

    # Clusters by region
    if clusters:
        regions = {}
        for cluster in clusters:
            region = cluster['Region']
            regions[region] = regions.get(region, 0) + 1

        region_details = ', '.join([f"{region}: {count}" for region, count in sorted(regions.items())])
        summary.append({
            'Metric': 'Clusters by Region',
            'Count': len(regions),
            'Details': region_details
        })

    # Instance classes distribution
    if instances:
        instance_classes = {}
        for instance in instances:
            instance_class = instance['Instance Class']
            instance_classes[instance_class] = instance_classes.get(instance_class, 0) + 1

        top_classes = sorted(instance_classes.items(), key=lambda x: x[1], reverse=True)[:3]
        class_details = ', '.join([f"{cls}: {count}" for cls, count in top_classes])
        summary.append({
            'Metric': 'Top Instance Classes',
            'Count': len(instance_classes),
            'Details': class_details
        })

    # Performance Insights usage
    if instances:
        pi_enabled = len([i for i in instances if i['Performance Insights'] == 'Enabled'])
        summary.append({
            'Metric': 'Performance Insights Enabled',
            'Count': pi_enabled,
            'Details': f"{pi_enabled}/{len(instances)} instances with Performance Insights"
        })

    return summary


@utils.aws_error_handler("Collecting Neptune Analytics graphs", default_return=[])
def collect_neptune_graphs(regions: list[str]) -> list[dict[str, Any]]:
    """Collect Neptune Analytics (neptune-graph) graph information from AWS regions."""
    all_graphs = []

    for region in regions:
        utils.log_info(f"Scanning Neptune Analytics graphs in {region}...")

        try:
            neptune_graph_client = utils.get_boto3_client('neptune-graph', region_name=region)

            paginator = neptune_graph_client.get_paginator('list_graphs')
            for page in paginator.paginate():
                for graph in page.get('graphs', []):
                    create_time = graph.get('createTime')
                    create_time_str = create_time.strftime('%Y-%m-%d %H:%M:%S') if create_time else 'N/A'

                    vector_search = graph.get('vectorSearchConfiguration', {})
                    vector_dimension = vector_search.get('dimension', 'N/A')

                    all_graphs.append({
                        'Region': region,
                        'Graph ID': graph.get('id', 'N/A'),
                        'Graph Name': graph.get('name', 'N/A'),
                        'Status': graph.get('status', 'N/A'),
                        'Endpoint': graph.get('endpoint', 'N/A'),
                        'Provisioned Memory (GB)': graph.get('provisionedMemory', 'N/A'),
                        'Public Connectivity': graph.get('publicConnectivity', False),
                        'Replica Count': graph.get('replicaCount', 0),
                        'KMS Key ID': graph.get('kmsKeyIdentifier', 'N/A'),
                        'Deletion Protection': graph.get('deletionProtection', False),
                        'Vector Search Dimension': vector_dimension,
                        'Created': create_time_str,
                        'Graph ARN': graph.get('arn', 'N/A'),
                    })

        except Exception as e:
            # neptune-graph is not available in all regions
            utils.log_warning(f"Could not collect Neptune Analytics graphs in {region}: {e}")
            continue

    utils.log_success(f"Total Neptune Analytics graphs collected: {len(all_graphs)}")
    return all_graphs


def _run_export(account_id: str, account_name: str, regions: list[str]) -> None:
    """Collect Neptune data and write the Excel export."""
    print("\n=== Collecting Neptune Data ===")
    # PRIMARY scope: region failures must propagate as failed_regions, never
    # collapse into "empty" (see the silent-collection-failure blast-radius audit).
    clusters, failed_regions = collect_neptune_clusters(regions)
    instances = collect_neptune_instances(regions)
    snapshots = collect_neptune_snapshots(regions)
    endpoints = collect_neptune_endpoints(regions)
    graphs = collect_neptune_graphs(regions)

    # Generate summary
    summary = generate_summary(clusters, instances, snapshots, endpoints)

    # Convert to DataFrames
    clusters_df = pd.DataFrame(clusters) if clusters else pd.DataFrame()
    instances_df = pd.DataFrame(instances) if instances else pd.DataFrame()
    snapshots_df = pd.DataFrame(snapshots) if snapshots else pd.DataFrame()
    endpoints_df = pd.DataFrame(endpoints) if endpoints else pd.DataFrame()
    graphs_df = pd.DataFrame(graphs) if graphs else pd.DataFrame()
    summary_df = pd.DataFrame(summary)

    # Prepare DataFrames for export
    if not clusters_df.empty:
        clusters_df = utils.prepare_dataframe_for_export(clusters_df)
    if not instances_df.empty:
        instances_df = utils.prepare_dataframe_for_export(instances_df)
    if not snapshots_df.empty:
        snapshots_df = utils.prepare_dataframe_for_export(snapshots_df)
    if not endpoints_df.empty:
        endpoints_df = utils.prepare_dataframe_for_export(endpoints_df)
    if not graphs_df.empty:
        graphs_df = utils.prepare_dataframe_for_export(graphs_df)
    if not summary_df.empty:
        summary_df = utils.prepare_dataframe_for_export(summary_df)

    # Create export filename
    region_suffix = regions[0] if len(regions) == 1 else 'all-regions'
    filename = utils.create_export_filename(account_name, 'neptune', region_suffix)

    # Save to Excel with multiple sheets — the Summary sheet is always written
    # (even zero-row) so the workbook always lands; PRESERVE that behavior.
    print("\n=== Exporting to Excel ===")
    dataframes = {
        'Neptune Clusters': clusters_df,
        'Neptune Instances': instances_df,
        'Cluster Snapshots': snapshots_df,
        'Cluster Endpoints': endpoints_df,
        'Neptune Analytics': graphs_df,
        'Summary': summary_df
    }

    utils.save_multiple_dataframes_to_excel(dataframes, filename)

    # If ANY region failed the primary Neptune Clusters scope collection,
    # make it loud: write a marker and exit non-zero, even though the
    # workbook was written. A complete-looking file with silently missing
    # cluster data is exactly the failure mode this guards against. A
    # genuinely empty account (no failures, zero clusters) stays exit 0.
    if failed_regions:
        utils.report_collection_failures(account_name, 'neptune', failed_regions)
        print(
            "\nERROR: Neptune export completed with failures — data is incomplete. "
            "See the *-neptune-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    """Main execution function — 3-step state machine (region -> confirm -> export)."""
    try:
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            return
        global pd
        import pandas as pd
        utils.setup_logging('neptune-export')
        account_id, account_name = utils.print_script_banner("AWS NEPTUNE EXPORT")

        utils.log_info(f"Account: {account_name} ({utils.mask_account_id(account_id)})")

        step = 1
        regions = None

        while True:
            if step == 1:
                result = utils.prompt_region_selection(service_name="Neptune")
                if result == 'back':
                    sys.exit(10)
                if result == 'exit':
                    sys.exit(11)
                regions = result
                step = 2

            elif step == 2:
                region_str = regions[0] if len(regions) == 1 else f"{len(regions)} regions"
                msg = f"Ready to export Neptune data ({region_str})."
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
