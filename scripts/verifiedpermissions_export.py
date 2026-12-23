#!/usr/bin/env python3
"""
AWS Verified Permissions Export Script

Exports AWS Verified Permissions resources (Cedar-based authorization):
- Policy Stores
- Policies (static and template-linked)
- Policy Templates
- Schemas
- Identity Sources (Cognito User Pools, OIDC)

Features:
- Complete Verified Permissions inventory
- Cedar policy tracking
- Policy template management
- Schema definitions
- Identity source configurations
- Multi-region support
- Comprehensive multi-worksheet export

Note: Requires verifiedpermissions:* permissions
Note: Verified Permissions is a regional service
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
    "verifiedpermissions:GetIdentitySource",
    "verifiedpermissions:GetPolicy",
    "verifiedpermissions:GetPolicyStore",
    "verifiedpermissions:ListIdentitySources",
    "verifiedpermissions:ListPolicies",
    "verifiedpermissions:ListPolicyStores",
    "verifiedpermissions:ListPolicyTemplates",
]

args = utils.parse_script_args("Export Amazon Verified Permissions policy stores to Excel")

utils.setup_logging('verifiedpermissions-export')


def _build_policy_store_row(store: dict[str, Any], region: str, vp: Any) -> dict[str, Any]:
    """
    Build a single policy store export row, enriched with store detail.

    Every field is read with ``.get()`` and a safe default so a divergent
    resource shape cannot raise a ``KeyError`` here; the detail-fetch enrichment
    stays graceful (falls back to 'N/A') rather than failing the whole store.
    """
    policy_store_id = store.get('policyStoreId', 'N/A')

    validation_mode = 'N/A'
    try:
        detail = vp.get_policy_store(policyStoreId=policy_store_id)
        validation_settings = detail.get('validationSettings', {})
        validation_mode = validation_settings.get('mode', 'N/A')
    except Exception:
        pass

    return {
        'Region': region,
        'PolicyStoreId': policy_store_id,
        'PolicyStoreArn': store.get('arn', 'N/A'),
        'Description': store.get('description', 'N/A'),
        'CreatedDate': store.get('createdDate'),
        'LastUpdatedDate': store.get('lastUpdatedDate'),
        'ValidationMode': validation_mode,
    }


def _scan_policy_stores_region(region: str) -> list[dict[str, Any]]:
    """
    Collect Verified Permissions policy stores from a single region.

    This is the primary scope collector. It deliberately does NOT swallow
    errors: an API/permission failure here must propagate so
    ``scan_regions_concurrent(..., collect_failures=True)`` records the region
    as failed instead of silently reporting "no policy stores" (the
    silent-collection-loss bug — see
    ``.collab/audit/07.16.2026-silent-collection-failure-blast-radius.md``).

    Individual malformed policy stores are skipped (logged) rather than
    aborting the whole region.
    """
    if not utils.is_aws_region(region):
        utils.log_error(f"Skipping invalid AWS region: {region}")
        return []

    vp = utils.get_boto3_client('verifiedpermissions', region_name=region)
    stores = []

    paginator = vp.get_paginator('list_policy_stores')
    for page in paginator.paginate():
        for store in page.get('policyStores', []):
            try:
                stores.append(_build_policy_store_row(store, region, vp))
            except Exception as e:
                utils.log_error(
                    f"Skipping malformed policy store in {region}: "
                    f"{store.get('policyStoreId', '<unknown>')}",
                    e,
                )
                continue

    return stores


def collect_policy_stores(regions: list[str]) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    """
    Collect Verified Permissions policy stores across regions, surfacing failures.

    Uses ``collect_failures=True`` so a region whose collection errors is
    reported as a failed scope rather than silently collapsed into an empty
    result.

    Returns:
        tuple: ``(stores, failed_regions)`` where ``failed_regions`` is a list
        of ``(region, error_message)`` tuples.
    """
    region_results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_policy_stores_region,
        show_progress=True,
        collect_failures=True,
    )
    all_stores = [store for result in region_results for store in result]
    return all_stores, failed_regions


@utils.aws_error_handler("Collecting policies", default_return=[])
def collect_policies(region: str, policy_store_id: str) -> list[dict[str, Any]]:
    """Collect policies for a policy store."""
    vp = utils.get_boto3_client('verifiedpermissions', region_name=region)
    policies = []

    try:
        paginator = vp.get_paginator('list_policies')
        for page in paginator.paginate(policyStoreId=policy_store_id):
            for policy in page.get('policies', []):
                policy_id = policy.get('policyId', 'N/A')

                # Get detailed policy information
                try:
                    detail = vp.get_policy(
                        policyStoreId=policy_store_id,
                        policyId=policy_id
                    )

                    definition = detail.get('definition', {})
                    policy_type = list(definition.keys())[0] if definition else 'N/A'

                    policies.append({
                        'Region': region,
                        'PolicyStoreId': policy_store_id,
                        'PolicyId': policy_id,
                        'PolicyType': policy.get('policyType', 'N/A'),
                        'Definition Type': policy_type,
                        'CreatedDate': policy.get('createdDate'),
                        'LastUpdatedDate': policy.get('lastUpdatedDate'),
                    })
                except Exception:
                    policies.append({
                        'Region': region,
                        'PolicyStoreId': policy_store_id,
                        'PolicyId': policy_id,
                        'PolicyType': policy.get('policyType', 'N/A'),
                        'DefinitionType': 'N/A',
                        'CreatedDate': policy.get('createdDate'),
                        'LastUpdatedDate': policy.get('lastUpdatedDate'),
                    })
    except Exception:
        pass

    return policies


@utils.aws_error_handler("Collecting policy templates", default_return=[])
def collect_policy_templates(region: str, policy_store_id: str) -> list[dict[str, Any]]:
    """Collect policy templates for a policy store."""
    vp = utils.get_boto3_client('verifiedpermissions', region_name=region)
    templates = []

    try:
        paginator = vp.get_paginator('list_policy_templates')
        for page in paginator.paginate(policyStoreId=policy_store_id):
            for template in page.get('policyTemplates', []):
                template_id = template.get('policyTemplateId', 'N/A')

                templates.append({
                    'Region': region,
                    'PolicyStoreId': policy_store_id,
                    'PolicyTemplateId': template_id,
                    'Description': template.get('description', 'N/A'),
                    'CreatedDate': template.get('createdDate'),
                    'LastUpdatedDate': template.get('lastUpdatedDate'),
                })
    except Exception:
        pass

    return templates


@utils.aws_error_handler("Collecting identity sources", default_return=[])
def collect_identity_sources(region: str, policy_store_id: str) -> list[dict[str, Any]]:
    """Collect identity sources for a policy store."""
    vp = utils.get_boto3_client('verifiedpermissions', region_name=region)
    sources = []

    try:
        paginator = vp.get_paginator('list_identity_sources')
        for page in paginator.paginate(policyStoreId=policy_store_id):
            for source in page.get('identitySources', []):
                identity_source_id = source.get('identitySourceId', 'N/A')

                # Get detailed source information
                try:
                    detail = vp.get_identity_source(
                        policyStoreId=policy_store_id,
                        identitySourceId=identity_source_id
                    )

                    configuration = detail.get('configuration', {})
                    config_type = list(configuration.keys())[0] if configuration else 'N/A'

                    # Extract configuration details
                    config_details = 'N/A'
                    if config_type == 'cognitoUserPoolConfiguration':
                        cognito_config = configuration.get('cognitoUserPoolConfiguration', {})
                        config_details = f"UserPoolArn: {cognito_config.get('userPoolArn', 'N/A')}"
                    elif config_type == 'openIdConnectConfiguration':
                        oidc_config = configuration.get('openIdConnectConfiguration', {})
                        config_details = f"Issuer: {oidc_config.get('issuer', 'N/A')}"

                    sources.append({
                        'Region': region,
                        'PolicyStoreId': policy_store_id,
                        'IdentitySourceId': identity_source_id,
                        'ConfigurationType': config_type,
                        'ConfigurationDetails': config_details,
                        'CreatedDate': source.get('createdDate'),
                        'LastUpdatedDate': source.get('lastUpdatedDate'),
                    })
                except Exception:
                    sources.append({
                        'Region': region,
                        'PolicyStoreId': policy_store_id,
                        'IdentitySourceId': identity_source_id,
                        'ConfigurationType': 'N/A',
                        'ConfigurationDetails': 'N/A',
                        'CreatedDate': source.get('createdDate'),
                        'LastUpdatedDate': source.get('lastUpdatedDate'),
                    })
    except Exception:
        pass

    return sources


def _run_export(account_id: str, account_name: str, regions: list[str]) -> None:
    """Collect Verified Permissions data and write the Excel export."""
    utils.log_info(f"Exporting Verified Permissions for account: {account_name} ({utils.mask_account_id(account_id)})")

    # STEP 1: Collect policy stores (primary scope — region failures must
    # propagate as failed_regions, never collapse into "empty").
    all_stores, failed_regions = collect_policy_stores(regions)

    all_policies = []
    all_templates = []
    all_identity_sources = []

    if all_stores:
        utils.log_info(f"Found {len(all_stores)} policy store(s) across {len(regions)} region(s)")

        # Collect resources for each policy store (enrichment — degrades
        # gracefully; a failure here does not fail the whole export).
        for store in all_stores:
            region = store.get('Region')
            policy_store_id = store.get('PolicyStoreId', 'N/A')
            if not region or policy_store_id == 'N/A':
                continue

            # Collect policies
            policies = collect_policies(region, policy_store_id)
            if policies:
                utils.log_info(f"    Found {len(policies)} policy(ies) in store {policy_store_id}")
                all_policies.extend(policies)

            # Collect policy templates
            templates = collect_policy_templates(region, policy_store_id)
            if templates:
                utils.log_info(f"    Found {len(templates)} policy template(s) in store {policy_store_id}")
                all_templates.extend(templates)

            # Collect identity sources
            identity_sources = collect_identity_sources(region, policy_store_id)
            if identity_sources:
                utils.log_info(f"    Found {len(identity_sources)} identity source(s) in store {policy_store_id}")
                all_identity_sources.extend(identity_sources)
    elif not failed_regions:
        # Genuinely empty account: every region succeeded and returned nothing.
        utils.log_warning("No Verified Permissions policy stores found in any selected region.")
        utils.log_info("Creating empty export file...")

    utils.log_info(f"Total policy stores found: {len(all_stores)}")
    utils.log_info(f"Total policies found: {len(all_policies)}")
    utils.log_info(f"Total policy templates found: {len(all_templates)}")
    utils.log_info(f"Total identity sources found: {len(all_identity_sources)}")

    # Create DataFrames
    df_stores = utils.prepare_dataframe_for_export(pd.DataFrame(all_stores))
    df_policies = utils.prepare_dataframe_for_export(pd.DataFrame(all_policies))
    df_templates = utils.prepare_dataframe_for_export(pd.DataFrame(all_templates))
    df_identity_sources = utils.prepare_dataframe_for_export(pd.DataFrame(all_identity_sources))

    # Create summary
    summary_data = []
    summary_data.append({'Metric': 'Total Policy Stores', 'Value': len(all_stores)})
    summary_data.append({'Metric': 'Total Policies', 'Value': len(all_policies)})
    summary_data.append({'Metric': 'Total Policy Templates', 'Value': len(all_templates)})
    summary_data.append({'Metric': 'Total Identity Sources', 'Value': len(all_identity_sources)})
    summary_data.append({'Metric': 'Regions Scanned', 'Value': len(regions)})

    if not df_policies.empty:
        static_policies = len(df_policies[df_policies['PolicyType'] == 'STATIC'])
        template_linked = len(df_policies[df_policies['PolicyType'] == 'TEMPLATE_LINKED'])

        summary_data.append({'Metric': 'Static Policies', 'Value': static_policies})
        summary_data.append({'Metric': 'Template-Linked Policies', 'Value': template_linked})

    df_summary = utils.prepare_dataframe_for_export(pd.DataFrame(summary_data))

    # Create filtered views
    df_static_policies = pd.DataFrame()
    df_template_linked = pd.DataFrame()

    if not df_policies.empty:
        df_static_policies = df_policies[df_policies['PolicyType'] == 'STATIC']
        df_template_linked = df_policies[df_policies['PolicyType'] == 'TEMPLATE_LINKED']

    # Export to Excel
    filename = utils.create_export_filename(account_name, 'verifiedpermissions', 'all')

    sheets = {
        'Summary': df_summary,
        'Policy Stores': df_stores,
        'Policies': df_policies,
        'Static Policies': df_static_policies,
        'Template-Linked Policies': df_template_linked,
        'Policy Templates': df_templates,
        'Identity Sources': df_identity_sources,
    }

    utils.save_multiple_dataframes_to_excel(sheets, filename)

    # Log summary
    utils.log_info(f"  Policy Stores: {len(all_stores)}")
    utils.log_info(f"  Policies: {len(all_policies)}")
    utils.log_info(f"  Policy Templates: {len(all_templates)}")
    utils.log_info(f"  Identity Sources: {len(all_identity_sources)}")

    utils.log_success("Verified Permissions export completed successfully!")

    # If ANY region failed the policy-stores scope collection, make it loud:
    # write a marker and exit non-zero, even though the Summary sheet (and any
    # partial data) was still exported. A workbook that looks complete is
    # exactly the failure mode this guards against.
    if failed_regions:
        utils.report_collection_failures(account_name, 'verifiedpermissions', failed_regions)
        print(
            "\nERROR: Verified Permissions export completed with failures — data is incomplete. "
            "See the *-verifiedpermissions-FAILED-*.txt marker in the output directory."
        )
        sys.exit(1)


def main():
    """Main execution function — 3-step state machine (region -> confirm -> export)."""
    try:
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            return
        global pd
        import pandas as pd
        account_id, account_name = utils.print_script_banner("AWS VERIFIED PERMISSIONS EXPORT")

        step = 1
        regions = None

        while True:
            if step == 1:
                result = utils.prompt_region_selection(service_name="Verified Permissions")
                if result == 'back':
                    sys.exit(10)
                if result == 'exit':
                    sys.exit(11)
                regions = result
                step = 2

            elif step == 2:
                region_str = regions[0] if len(regions) == 1 else f"{len(regions)} regions"
                msg = f"Ready to export Verified Permissions data ({region_str})."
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
