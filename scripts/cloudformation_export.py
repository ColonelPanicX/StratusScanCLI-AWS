#!/usr/bin/env python3
"""
CloudFormation Export Script

Exports AWS CloudFormation infrastructure-as-code resources:
- CloudFormation stacks (all states)
- Stack parameters and outputs
- Stack resources and dependencies
- StackSets (multi-account/region deployments)
- StackSet instances
- Change sets
- Drift detection status
- Stack events and status history
- Termination protection status

Features:
- Complete stack inventory across regions
- StackSet multi-account deployment tracking
- Drift detection status
- Resource-level details
- Template URL tracking
- IAM role associations
- Tag and parameter extraction
- Multi-worksheet comprehensive export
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
    "cloudformation:DescribeStackSet",
    "cloudformation:DescribeStacks",
    "cloudformation:ListStackInstances",
    "cloudformation:ListStackResources",
    "cloudformation:ListStackSets",
]

args = utils.parse_script_args("Export CloudFormation stacks and resources to Excel")

def _build_stack_row(stack: dict, region: str) -> dict[str, Any]:
    """Build a single CloudFormation stack export row from a describe_stacks entry."""
    # Extract parameters
    # DescribeStacks already masks NoEcho parameter values with asterisks; a
    # parameter whose name says it holds a secret is masked too, because a
    # plaintext one is not NoEcho-protected (X-H27). The name and the fact that
    # it exists stay in the row.
    parameters = []
    for param in stack.get('Parameters', []):
        key = param.get('ParameterKey')
        value = param.get('ParameterValue')
        if utils.is_sensitive_key(key) and value not in (None, ''):
            value = utils.REDACTION_MASK
        parameters.append(f"{key}={value}")

    # Extract outputs (same name-based masking; outputs carry no NoEcho flag)
    outputs = []
    for output in stack.get('Outputs', []):
        key = output.get('OutputKey')
        value = output.get('OutputValue')
        if utils.is_sensitive_key(key) and value not in (None, ''):
            value = utils.REDACTION_MASK
        outputs.append(f"{key}={value}")

    # Extract tags
    tags = []
    for tag in stack.get('Tags', []):
        tags.append(f"{tag.get('Key')}={tag.get('Value')}")

    # Extract capabilities
    capabilities = ', '.join(stack.get('Capabilities', []))

    return {
        'Region': region,
        'StackName': stack.get('StackName', 'N/A'),
        'StackId': stack.get('StackId', 'N/A'),
        'Status': stack.get('StackStatus', 'N/A'),
        'StatusReason': stack.get('StackStatusReason', 'N/A'),
        'CreationTime': stack.get('CreationTime'),
        'LastUpdatedTime': stack.get('LastUpdatedTime', 'N/A'),
        'DriftStatus': stack.get('DriftInformation', {}).get('StackDriftStatus', 'NOT_CHECKED'),
        'LastDriftCheckTime': stack.get('DriftInformation', {}).get('LastCheckTimestamp', 'N/A'),
        'TerminationProtection': stack.get('EnableTerminationProtection', False),
        'RoleARN': stack.get('RoleARN', 'N/A'),
        'TemplateDescription': stack.get('Description', 'N/A'),
        'Capabilities': capabilities if capabilities else 'N/A',
        'Parameters': ', '.join(parameters) if parameters else 'N/A',
        'Outputs': ', '.join(outputs) if outputs else 'N/A',
        'Tags': ', '.join(tags) if tags else 'N/A',
        'DisableRollback': stack.get('DisableRollback', False),
        'NotificationARNs': ', '.join(stack.get('NotificationARNs', [])) if stack.get('NotificationARNs') else 'N/A',
        'TimeoutInMinutes': stack.get('TimeoutInMinutes', 'N/A'),
        'ParentId': stack.get('ParentId', 'N/A'),
        'RootId': stack.get('RootId', 'N/A'),
    }


def _scan_stacks_region(region: str) -> list[dict[str, Any]]:
    """
    Collect CloudFormation stacks from a single region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no stacks" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed stacks are skipped (logged) rather than aborting the
    whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    cfn = utils.get_boto3_client('cloudformation', region_name=region)
    stacks = []

    paginator = cfn.get_paginator('describe_stacks')
    for page in paginator.paginate():
        for stack in page.get('Stacks', []):
            try:
                stacks.append(_build_stack_row(stack, region))
            except Exception as e:
                utils.log_error(
                    f"Skipping malformed CloudFormation stack in {region}: "
                    f"{stack.get('StackName', '<unknown>')}",
                    e,
                )
                continue

    return stacks


def collect_stacks(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect CloudFormation stacks across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(stacks, failed_regions)`` where ``failed_regions`` is a list
        of ``(region, error_message)`` tuples.
    """
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_stacks_region,
        show_progress=True,
        collect_failures=True,
    )
    all_stacks = [stack for result in region_results for stack in result]
    return all_stacks, failed_regions


@utils.aws_error_handler("Collecting stack resources", default_return=[])
def collect_stack_resources(region: str, stack_name: str) -> list[dict[str, Any]]:
    """Collect resources for a specific stack."""
    cfn = utils.get_boto3_client('cloudformation', region_name=region)
    resources = []

    try:
        paginator = cfn.get_paginator('list_stack_resources')
        for page in paginator.paginate(StackName=stack_name):
            for resource in page.get('StackResourceSummaries', []):
                resources.append({
                    'Region': region,
                    'StackName': stack_name,
                    'LogicalResourceId': resource.get('LogicalResourceId', 'N/A'),
                    'PhysicalResourceId': resource.get('PhysicalResourceId', 'N/A'),
                    'ResourceType': resource.get('ResourceType', 'N/A'),
                    'ResourceStatus': resource.get('ResourceStatus', 'N/A'),
                    'ResourceStatusReason': resource.get('ResourceStatusReason', 'N/A'),
                    'LastUpdatedTimestamp': resource.get('LastUpdatedTimestamp', 'N/A'),
                    'DriftStatus': resource.get('DriftInformation', {}).get('StackResourceDriftStatus', 'NOT_CHECKED'),
                })
    except Exception:
        # Stack might be in a state where resources can't be listed
        pass

    return resources


@utils.aws_error_handler("Collecting StackSets", default_return=[])
def collect_stacksets(region: str) -> list[dict[str, Any]]:
    """Collect all StackSets (only from us-east-1 typically, but scanning all regions)."""
    cfn = utils.get_boto3_client('cloudformation', region_name=region)
    stacksets = []

    try:
        paginator = cfn.get_paginator('list_stack_sets')
        for page in paginator.paginate(Status='ACTIVE'):
            for summary in page.get('Summaries', []):
                stackset_name = summary.get('StackSetName')

                # Get detailed info
                try:
                    detail = cfn.describe_stack_set(StackSetName=stackset_name)
                    stackset = detail.get('StackSet', {})

                    stacksets.append({
                        'Region': region,
                        'StackSetName': stackset.get('StackSetName', 'N/A'),
                        'StackSetId': stackset.get('StackSetId', 'N/A'),
                        'Status': stackset.get('Status', 'N/A'),
                        'Description': stackset.get('Description', 'N/A'),
                        'PermissionModel': stackset.get('PermissionModel', 'N/A'),
                        'DriftStatus': stackset.get('StackSetDriftDetectionDetails', {}).get('DriftStatus', 'NOT_CHECKED'),
                        'LastDriftCheckTime': stackset.get('StackSetDriftDetectionDetails', {}).get('LastDriftCheckTimestamp', 'N/A'),
                        'AutoDeployment': 'Enabled' if stackset.get('AutoDeployment', {}).get('Enabled') else 'Disabled',
                        'OrganizationalUnitIds': ', '.join(stackset.get('OrganizationalUnitIds', [])) if stackset.get('OrganizationalUnitIds') else 'N/A',
                        'ExecutionRoleName': stackset.get('ExecutionRoleName', 'N/A'),
                        'AdministrationRoleARN': stackset.get('AdministrationRoleARN', 'N/A'),
                    })
                except Exception:
                    # StackSet might be inaccessible
                    pass
    except Exception:
        # StackSets might not be available in this region
        pass

    return stacksets


@utils.aws_error_handler("Collecting StackSet instances", default_return=[])
def collect_stackset_instances(region: str, stackset_name: str) -> list[dict[str, Any]]:
    """Collect instances for a specific StackSet."""
    cfn = utils.get_boto3_client('cloudformation', region_name=region)
    instances = []

    try:
        paginator = cfn.get_paginator('list_stack_instances')
        for page in paginator.paginate(StackSetName=stackset_name):
            for instance in page.get('Summaries', []):
                instances.append({
                    'Region': region,
                    'StackSetName': stackset_name,
                    'StackInstanceRegion': instance.get('Region', 'N/A'),
                    'Account': instance.get('Account', 'N/A'),
                    'StackId': instance.get('StackId', 'N/A'),
                    'Status': instance.get('Status', 'N/A'),
                    'StatusReason': instance.get('StatusReason', 'N/A'),
                    'DriftStatus': instance.get('DriftStatus', 'NOT_CHECKED'),
                    'LastDriftCheckTime': instance.get('LastDriftCheckTimestamp', 'N/A'),
                    'OrganizationalUnitId': instance.get('OrganizationalUnitId', 'N/A'),
                })
    except Exception:
        # Instances might not be accessible
        pass

    return instances


def _run_export(account_id: str, account_name: str, regions: list) -> None:
    """Collect CloudFormation data and write the Excel export."""
    all_resources = []
    all_stacksets = []
    all_stackset_instances = []

    # PRIMARY scope: CloudFormation stacks (concurrent, failure-tracking — a
    # region whose collection errors must never be reported as "no stacks").
    utils.log_info(f"Collecting CloudFormation stacks across {len(regions)} region(s)...")
    all_stacks, failed_regions = collect_stacks(regions)
    utils.log_info(f"  Found {len(all_stacks)} stack(s) total")

    # Enrichment: resources for each stack (graceful — a stack that can't be
    # enumerated for resources does not invalidate the stack itself).
    for stack in all_stacks:
        region = stack['Region']
        stack_name = stack['StackName']
        resources = collect_stack_resources(region, stack_name)
        all_resources.extend(resources)

    # Collect StackSets and their instances (unaffected by this fix — kept as
    # a graceful, per-region best-effort scan).
    for idx, region in enumerate(regions, 1):
        utils.log_info(f"[{idx}/{len(regions)}] Processing region for StackSets: {region}")

        stacksets = collect_stacksets(region)
        if stacksets:
            utils.log_info(f"  Found {len(stacksets)} StackSet(s)")
            all_stacksets.extend(stacksets)

            # Collect instances for each StackSet
            for stackset in stacksets:
                stackset_name = stackset['StackSetName']
                instances = collect_stackset_instances(region, stackset_name)
                all_stackset_instances.extend(instances)

    if not all_stacks and not all_stacksets:
        utils.log_warning("No CloudFormation stacks or StackSets found in any selected region.")
        utils.log_info("Creating empty export file...")

    utils.log_info(f"Total stacks found: {len(all_stacks)}")
    utils.log_info(f"Total StackSets found: {len(all_stacksets)}")

    # Create DataFrames
    df_stacks = utils.prepare_dataframe_for_export(pd.DataFrame(all_stacks))
    df_resources = utils.prepare_dataframe_for_export(pd.DataFrame(all_resources))
    df_stacksets = utils.prepare_dataframe_for_export(pd.DataFrame(all_stacksets))
    df_instances = utils.prepare_dataframe_for_export(pd.DataFrame(all_stackset_instances))

    # Create summary
    summary_data = []
    summary_data.append({'Metric': 'Total Stacks', 'Value': len(all_stacks)})
    summary_data.append({'Metric': 'Total StackSets', 'Value': len(all_stacksets)})
    summary_data.append({'Metric': 'Total StackSet Instances', 'Value': len(all_stackset_instances)})
    summary_data.append({'Metric': 'Regions Scanned', 'Value': len(regions)})

    if not df_stacks.empty:
        active_stacks = len(df_stacks[df_stacks['Status'].str.contains('COMPLETE', na=False)])
        failed_stacks = len(df_stacks[df_stacks['Status'].str.contains('FAILED', na=False)])
        protected_stacks = len(df_stacks[df_stacks['TerminationProtection']])

        summary_data.append({'Metric': 'Active Stacks (COMPLETE)', 'Value': active_stacks})
        summary_data.append({'Metric': 'Failed Stacks', 'Value': failed_stacks})
        summary_data.append({'Metric': 'Termination Protected', 'Value': protected_stacks})

    df_summary = utils.prepare_dataframe_for_export(pd.DataFrame(summary_data))

    # Create active stacks view
    df_active = pd.DataFrame()
    if not df_stacks.empty:
        df_active = df_stacks[df_stacks['Status'].str.contains('COMPLETE', na=False)]

    # Export to Excel
    filename = utils.create_export_filename(account_name, 'cloudformation', 'all')

    sheets = {
        'Summary': df_summary,
        'All Stacks': df_stacks,
        'Active Stacks': df_active,
        'Stack Resources': df_resources,
        'StackSets': df_stacksets,
        'StackSet Instances': df_instances,
    }

    utils.save_multiple_dataframes_to_excel(sheets, filename)

    # Log summary
    utils.log_info(f"  Stacks: {len(all_stacks)}")
    utils.log_info(f"  StackSets: {len(all_stacksets)}")
    utils.log_info(f"  StackSet Instances: {len(all_stackset_instances)}")

    utils.log_success("CloudFormation export completed successfully!")

    # If ANY region failed the primary stacks scope collection, make it loud:
    # write a marker and exit non-zero, even though the forced Summary sheet
    # means a workbook always lands. A complete-looking file that silently
    # hides missing regions is exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'cloudformation', failed_regions)
        print(
            "\nERROR: CloudFormation export completed with failures — data is incomplete. "
            "See the *-cloudformation-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    """Main function — 3-step state machine with b/x navigation."""
    try:
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            return
        global pd
        import pandas as pd
        utils.setup_logging("cloudformation-export")
        account_id, account_name = utils.print_script_banner("AWS CLOUDFORMATION EXPORT")

        step = 1
        regions = None

        while True:
            if step == 1:
                result = utils.prompt_region_selection(service_name="CloudFormation")
                if result == 'back':
                    sys.exit(10)
                if result == 'exit':
                    sys.exit(11)
                regions = result
                step = 2

            elif step == 2:
                region_str = ', '.join(regions) if len(regions) <= 3 else f"{len(regions)} regions"
                msg = f"Ready to export CloudFormation data ({region_str})."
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
