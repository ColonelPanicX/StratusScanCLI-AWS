#!/usr/bin/env python3
"""
AWS CodePipeline Export Script for StratusScan

Exports comprehensive AWS CodePipeline CI/CD orchestration information including:
- Pipelines with stage and action configurations
- Pipeline executions with status and timing
- Webhooks for automated triggering
- Action type definitions

Output: Multi-worksheet Excel file with CodePipeline resources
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
    "codepipeline:GetPipeline",
    "codepipeline:GetPipelineState",
    "codepipeline:ListPipelineExecutions",
    "codepipeline:ListPipelines",
    "codepipeline:ListWebhooks",
]

args = utils.parse_script_args("Export CodePipeline pipelines to Excel")

def _build_pipeline_row(client, pipeline_summary: dict, region: str) -> dict[str, Any]:
    """
    Build a single CodePipeline pipeline export row, including detail lookups.

    The pipeline-state lookup (latest execution status) is an enrichment
    call and degrades gracefully to 'Unknown' on failure; a failure fetching
    the pipeline itself (``get_pipeline``) propagates so the caller can skip
    just this one malformed/inaccessible pipeline.
    """
    pipeline_name = pipeline_summary.get('name', 'N/A')
    print(f"  Processing pipeline: {pipeline_name}")

    pipeline_response = client.get_pipeline(name=pipeline_name)
    pipeline = pipeline_response.get('pipeline', {})
    metadata = pipeline_response.get('metadata', {})

    # Basic info
    arn = metadata.get('pipelineArn', 'N/A')

    created = pipeline_summary.get('created', metadata.get('created', 'N/A'))
    if created != 'N/A':
        created = created.strftime('%Y-%m-%d %H:%M:%S')

    updated = pipeline_summary.get('updated', metadata.get('updated', 'N/A'))
    if updated != 'N/A':
        updated = updated.strftime('%Y-%m-%d %H:%M:%S')

    # Version
    version = pipeline_summary.get('version', pipeline.get('version', 'N/A'))

    # Role
    role_arn = pipeline.get('roleArn', 'N/A')

    # Artifact store
    artifact_store = pipeline.get('artifactStore', {})
    artifact_type = artifact_store.get('type', 'N/A')
    artifact_location = artifact_store.get('location', 'N/A')

    # Encryption key
    encryption_key = artifact_store.get('encryptionKey', {})
    kms_key_id = encryption_key.get('id', 'None')

    # Stages
    stages = pipeline.get('stages', [])
    stage_count = len(stages)
    stage_names = [s.get('name', 'N/A') for s in stages]
    stages_str = ' → '.join(stage_names)

    # Count actions across all stages
    total_actions = sum(len(stage.get('actions', [])) for stage in stages)

    # Get pipeline state for execution info (enrichment — degrades gracefully)
    try:
        state_response = client.get_pipeline_state(name=pipeline_name)

        # Latest execution
        stage_states = state_response.get('stageStates', [])
        if stage_states:
            latest_execution = stage_states[0].get('latestExecution', {})
            latest_status = latest_execution.get('status', 'N/A')
        else:
            latest_status = 'No Executions'

    except Exception:
        latest_status = 'Unknown'

    return {
        'Region': region,
        'Pipeline Name': pipeline_name,
        'ARN': arn,
        'Version': version,
        'Created': created,
        'Updated': updated,
        'Latest Status': latest_status,
        'Stage Count': stage_count,
        'Total Actions': total_actions,
        'Stages': stages_str,
        'Role ARN': role_arn,
        'Artifact Store Type': artifact_type,
        'Artifact Location': artifact_location,
        'KMS Key ID': kms_key_id
    }


def _scan_pipelines_region(region: str) -> list[dict[str, Any]]:
    """
    Scan a single region for CodePipeline pipelines.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no pipelines" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed/inaccessible pipelines are skipped (logged) rather
    than aborting the whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    print(f"\nProcessing region: {region}")

    pipelines_data = []
    codepipeline_client = utils.get_boto3_client('codepipeline', region_name=region)

    # List all pipelines
    paginator = codepipeline_client.get_paginator('list_pipelines')
    for page in paginator.paginate():
        pipeline_summaries = page.get('pipelines', [])

        for pipeline_summary in pipeline_summaries:
            pipeline_name = pipeline_summary.get('name', 'N/A')
            try:
                pipelines_data.append(
                    _build_pipeline_row(codepipeline_client, pipeline_summary, region)
                )
            except Exception as e:
                # One malformed/inaccessible pipeline is skipped, not fatal
                # to the region.
                utils.log_error(
                    f"Skipping malformed CodePipeline pipeline in {region}: {pipeline_name}",
                    e,
                )
                continue

    return pipelines_data


def collect_pipelines(regions: list[str]) -> tuple[list[dict[str, Any]], list]:
    """
    Collect CodePipeline pipeline information across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(pipelines, failed_regions)`` where ``failed_regions`` is a
        list of ``(region, error_message)`` tuples.
    """
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_pipelines_region,
        show_progress=True,
        collect_failures=True,
    )
    all_pipelines = [pipeline for result in region_results for pipeline in result]
    utils.log_success(f"Collected {len(all_pipelines)} CodePipeline pipelines")
    return all_pipelines, failed_regions


def _scan_executions_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for pipeline executions."""
    executions_data = []

    try:
        codepipeline_client = utils.get_boto3_client('codepipeline', region_name=region)

        # List all pipelines first
        paginator = codepipeline_client.get_paginator('list_pipelines')
        for page in paginator.paginate():
            pipeline_summaries = page.get('pipelines', [])

            for pipeline_summary in pipeline_summaries:
                pipeline_name = pipeline_summary.get('name', 'N/A')

                # Get executions for this pipeline (limit to 10 most recent)
                try:
                    exec_paginator = codepipeline_client.get_paginator('list_pipeline_executions')
                    exec_count = 0
                    for exec_page in exec_paginator.paginate(
                        pipelineName=pipeline_name,
                        PaginationConfig={'MaxItems': 10}
                    ):
                        executions = exec_page.get('pipelineExecutionSummaries', [])

                        for execution in executions:
                            execution_id = execution.get('pipelineExecutionId', 'N/A')
                            status = execution.get('status', 'N/A')

                            start_time = execution.get('startTime', 'N/A')
                            if start_time != 'N/A':
                                start_time = start_time.strftime('%Y-%m-%d %H:%M:%S')

                            last_update = execution.get('lastUpdateTime', 'N/A')
                            if last_update != 'N/A':
                                last_update = last_update.strftime('%Y-%m-%d %H:%M:%S')

                            # Duration
                            if execution.get('startTime') and execution.get('lastUpdateTime'):
                                duration_seconds = (execution.get('lastUpdateTime') - execution.get('startTime')).total_seconds()
                                duration_minutes = duration_seconds / 60
                                duration_str = f"{duration_minutes:.1f} minutes"
                            else:
                                duration_str = 'N/A'

                            # Source revisions
                            source_revisions = execution.get('sourceRevisions', [])
                            source_info = 'N/A'
                            if source_revisions:
                                first_rev = source_revisions[0]
                                action_name = first_rev.get('actionName', 'N/A')
                                revision_id = first_rev.get('revisionId', 'N/A')
                                source_info = f"{action_name}: {revision_id[:8]}" if revision_id != 'N/A' else action_name

                            # Trigger
                            trigger = execution.get('trigger', {})
                            trigger_type = trigger.get('triggerType', 'N/A')
                            trigger_detail = trigger.get('triggerDetail', 'N/A')

                            executions_data.append({
                                'Region': region,
                                'Pipeline Name': pipeline_name,
                                'Execution ID': execution_id,
                                'Status': status,
                                'Start Time': start_time,
                                'Last Update': last_update,
                                'Duration': duration_str,
                                'Source': source_info,
                                'Trigger Type': trigger_type,
                                'Trigger Detail': trigger_detail
                            })

                            exec_count += 1
                            if exec_count >= 10:
                                break

                except Exception as e:
                    utils.log_warning(f"Could not get executions for pipeline {pipeline_name}: {str(e)}")
                    continue

    except Exception as e:
        utils.log_error(f"Error collecting pipeline executions in {region}", e)

    return executions_data


@utils.aws_error_handler("Collecting pipeline executions", default_return=[])
def collect_executions(regions: list[str]) -> list[dict[str, Any]]:
    """Collect recent pipeline execution information (limited to 10 most recent per pipeline)."""
    results = utils.scan_regions_concurrent(regions, _scan_executions_region)
    all_executions = [execution for result in results for execution in result]
    utils.log_success(f"Collected {len(all_executions)} pipeline executions (limited to 10 most recent per pipeline)")
    return all_executions


def _scan_webhooks_region(region: str) -> list[dict[str, Any]]:
    """Scan a single region for pipeline webhooks."""
    webhooks_data = []

    try:
        codepipeline_client = utils.get_boto3_client('codepipeline', region_name=region)

        # List webhooks
        paginator = codepipeline_client.get_paginator('list_webhooks')
        for page in paginator.paginate():
            webhooks = page.get('webhooks', [])

            for webhook in webhooks:
                definition = webhook.get('definition', {})

                webhook_name = definition.get('name', 'N/A')
                target_pipeline = definition.get('targetPipeline', 'N/A')
                target_action = definition.get('targetAction', 'N/A')

                # Filters
                filters = definition.get('filters', [])
                filter_count = len(filters)

                # Authentication
                authentication = definition.get('authentication', 'N/A')

                # URL and ARN
                url = webhook.get('url', 'N/A')
                arn = webhook.get('arn', 'N/A')

                # Error info
                error_message = webhook.get('errorMessage', 'None')
                error_code = webhook.get('errorCode', 'None')

                # Last triggered
                last_triggered = webhook.get('lastTriggered', 'N/A')
                if last_triggered != 'N/A':
                    last_triggered = last_triggered.strftime('%Y-%m-%d %H:%M:%S')

                webhooks_data.append({
                    'Region': region,
                    'Webhook Name': webhook_name,
                    'ARN': arn,
                    'Target Pipeline': target_pipeline,
                    'Target Action': target_action,
                    'Filter Count': filter_count,
                    'Authentication': authentication,
                    'URL': url,
                    'Last Triggered': last_triggered,
                    'Error Code': error_code,
                    'Error Message': error_message
                })

    except Exception as e:
        utils.log_error(f"Error collecting webhooks in {region}", e)

    return webhooks_data


@utils.aws_error_handler("Collecting pipeline webhooks", default_return=[])
def collect_webhooks(regions: list[str]) -> list[dict[str, Any]]:
    """Collect CodePipeline webhook information."""
    results = utils.scan_regions_concurrent(regions, _scan_webhooks_region)
    all_webhooks = [webhook for result in results for webhook in result]
    utils.log_success(f"Collected {len(all_webhooks)} webhooks")
    return all_webhooks


def generate_summary(pipelines: list[dict[str, Any]],
                     executions: list[dict[str, Any]],
                     webhooks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Generate summary statistics for CodePipeline resources."""
    utils.log_info("Generating summary statistics...")

    summary = []

    # Pipelines summary
    total_pipelines = len(pipelines)
    summary.append({
        'Metric': 'Total Pipelines',
        'Count': total_pipelines,
        'Details': 'CodePipeline CI/CD orchestration pipelines'
    })

    # Average stages per pipeline
    if pipelines:
        total_stages = sum(p.get('Stage Count', 0) for p in pipelines)
        avg_stages = total_stages / total_pipelines if total_pipelines > 0 else 0
        summary.append({
            'Metric': 'Average Stages per Pipeline',
            'Count': f"{avg_stages:.1f}",
            'Details': f'Total stages across all pipelines: {total_stages}'
        })

    # Executions summary
    total_executions = len(executions)
    succeeded_execs = sum(1 for e in executions if e.get('Status', '') == 'Succeeded')
    failed_execs = sum(1 for e in executions if e.get('Status', '') == 'Failed')
    in_progress = sum(1 for e in executions if e.get('Status', '') == 'InProgress')

    summary.append({
        'Metric': 'Recent Executions (Sample)',
        'Count': total_executions,
        'Details': f'Succeeded: {succeeded_execs}, Failed: {failed_execs}, In Progress: {in_progress}'
    })

    # Webhooks summary
    total_webhooks = len(webhooks)
    summary.append({
        'Metric': 'Total Webhooks',
        'Count': total_webhooks,
        'Details': 'Automated pipeline triggers from source repositories'
    })

    # Webhook errors
    webhook_errors = sum(1 for w in webhooks if w.get('Error Code', 'None') != 'None')
    if webhook_errors > 0:
        summary.append({
            'Metric': 'Webhooks with Errors',
            'Count': webhook_errors,
            'Details': 'Webhooks experiencing delivery or authentication issues'
        })

    # Regional distribution
    if pipelines:
        df = pd.DataFrame(pipelines)
        regions = df['Region'].value_counts().to_dict()
        for region, count in regions.items():
            summary.append({
                'Metric': f'Pipelines in {region}',
                'Count': count,
                'Details': 'Regional distribution'
            })

    return summary


def main():
    """Main execution function."""
    if not utils.ensure_dependencies('pandas', 'openpyxl'):
        return
    global pd
    import pandas as pd
    script_name = Path(__file__).stem
    utils.setup_logging(script_name)
    utils.log_script_start(script_name)

    account_id, account_name = utils.print_script_banner("AWS CODEPIPELINE EXPORT")
    if not account_id:
        utils.log_error("Unable to determine AWS account ID. Please check your credentials.")
        return

    utils.log_info(f"AWS Account: {account_name} ({utils.mask_account_id(account_id)})")

    # Detect partition for region examples
    regions = utils.prompt_region_selection()
    if regions == 'back':
        sys.exit(10)
    if regions == 'exit':
        sys.exit(11)
    # Collect data
    print("\nCollecting AWS CodePipeline data...")

    # Pipelines are the primary scope: region failures must propagate as
    # failed_regions, never collapse into "empty" (see the silent-collection
    # -failure blast-radius audit).
    pipelines, failed_regions = collect_pipelines(regions)
    executions = collect_executions(regions)
    webhooks = collect_webhooks(regions)
    summary = generate_summary(pipelines, executions, webhooks)

    # Create DataFrames
    utils.log_info("Creating DataFrames...")

    dataframes = {}

    if pipelines:
        df_pipelines = pd.DataFrame(pipelines)
        df_pipelines = utils.prepare_dataframe_for_export(df_pipelines)
        dataframes['Pipelines'] = df_pipelines

    if executions:
        df_executions = pd.DataFrame(executions)
        df_executions = utils.prepare_dataframe_for_export(df_executions)
        dataframes['Recent Executions'] = df_executions

    if webhooks:
        df_webhooks = pd.DataFrame(webhooks)
        df_webhooks = utils.prepare_dataframe_for_export(df_webhooks)
        dataframes['Webhooks'] = df_webhooks

    if summary:
        df_summary = pd.DataFrame(summary)
        df_summary = utils.prepare_dataframe_for_export(df_summary)
        dataframes['Summary'] = df_summary

    # Export to Excel
    if dataframes:
        region_suffix = 'all-regions' if len(regions) > 1 else regions[0]
        filename = utils.create_export_filename(account_name, 'codepipeline', region_suffix)

        utils.log_info(f"Exporting to {filename}...")
        utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(dataframes, [
                ('Recent Executions', 'A sample, not a full history: the 10 most recent executions per pipeline. Older executions are not collected. Pipelines are collected in full.'),
            ]),
            filename,
        )

        # Log summary
    else:
        utils.log_warning("No AWS CodePipeline data found to export")

    utils.log_success("AWS CodePipeline export completed successfully")

    # If ANY region failed the primary Pipelines scope collection, make it
    # loud: write a marker and exit non-zero, even though the Summary sheet
    # always lands (this script forces a non-empty Summary regardless of
    # data). A complete-looking workbook that silently hides a failed region
    # is exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'codepipeline', failed_regions)
        print(
            "\nERROR: CodePipeline export completed with failures — data is incomplete. "
            "See the *-codepipeline-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
