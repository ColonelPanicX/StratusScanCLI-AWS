#!/usr/bin/env python3

"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS IAM Roles Anywhere Export Script
Date: NOV-11-2025

Description:
This script performs a comprehensive export of AWS IAM Roles Anywhere resources from AWS environments.
IAM Roles Anywhere enables workloads that run outside of AWS to assume IAM roles using X.509 certificates.
This includes trust anchors, profiles, CRLs (Certificate Revocation Lists), and subject mappings.

Collected information includes: Trust Anchors (with source types and status), Profiles (with role
assumptions and session durations), CRLs (with revocation data), and comprehensive summary analytics.

Note: IAM Roles Anywhere is a Regional service: every resource is regional and must be created in
the same account and Region to be used together (IAM Roles Anywhere User Guide, "What is AWS
Identity and Access Management Roles Anywhere?"). This script scans each requested Region and
adds a Region column to every row.
"""

import datetime
import sys
from pathlib import Path
from typing import Any, Optional

from botocore.exceptions import EndpointConnectionError

# Add path to import utils module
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
    "rolesanywhere:GetCrl",
    "rolesanywhere:GetProfile",
    "rolesanywhere:GetTrustAnchor",
    "rolesanywhere:ListCrls",
    "rolesanywhere:ListProfiles",
    "rolesanywhere:ListTrustAnchors",
]

args = utils.parse_script_args("Export IAM Roles Anywhere profiles and trust anchors to Excel")

# Regions with an IAM Roles Anywhere endpoint, per "AWS Identity and Access Management Roles
# Anywhere endpoints and quotas" (checked 12.23.2026, 36 Regions, GovCloud included):
# https://docs.aws.amazon.com/general/latest/gr/rolesanywhere.html
# This list is NOT used to skip anything. A Region outside it is still tried (a newly
# launched Region is never silently missed); only if that attempt fails with
# EndpointConnectionError is it reported as "Not offered". Inside the list,
# EndpointConnectionError is a real failure and stays FAILED.
DOCUMENTED_REGIONS = frozenset({
    'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'af-south-1', 'ap-east-1',
    'ap-east-2', 'ap-south-1', 'ap-south-2', 'ap-northeast-1', 'ap-northeast-2',
    'ap-northeast-3', 'ap-southeast-1', 'ap-southeast-2', 'ap-southeast-3',
    'ap-southeast-4', 'ap-southeast-5', 'ap-southeast-6', 'ap-southeast-7',
    'ca-central-1', 'ca-west-1', 'eu-central-1', 'eu-central-2', 'eu-north-1',
    'eu-south-1', 'eu-south-2', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'il-central-1',
    'me-central-1', 'me-south-1', 'mx-central-1', 'sa-east-1', 'us-gov-east-1',
    'us-gov-west-1',
})

def format_tags(tags: list[dict[str, str]]) -> str:
    """Format tags for display."""
    if not tags:
        return "None"
    tag_strings = [f"{tag.get('key', 'N/A')}={tag.get('value', 'N/A')}" for tag in tags]
    return ", ".join(tag_strings)


def _fmt_time(value: Any) -> str:
    """Format a datetime from the API, or 'N/A'."""
    if isinstance(value, datetime.datetime):
        return value.strftime('%Y-%m-%d %H:%M:%S UTC')
    return 'N/A'


def _build_trust_anchor_row(rolesanywhere, anchor: dict[str, Any], region: str) -> dict[str, Any]:
    """
    Build the export row for a single IAM Roles Anywhere trust anchor.

    Extracted so per-item processing can be wrapped in try/except by the
    caller: a malformed trust anchor entry must not sink the whole Region.
    Fields are read with ``.get()`` and a safe default for the same reason.

    Args:
        rolesanywhere: The boto3 IAM Roles Anywhere client for ``region``.
        anchor: A single trustAnchors entry from list_trust_anchors.
        region: The Region the trust anchor lives in.

    Returns:
        dict: The assembled trust anchor row.
    """
    trust_anchor_id = anchor.get('trustAnchorId', 'N/A')
    utils.log_info(f"Processing trust anchor in {region}: {anchor.get('name', trust_anchor_id)}")

    detail_response = rolesanywhere.get_trust_anchor(trustAnchorId=trust_anchor_id)
    anchor_detail = detail_response.get('trustAnchor', {})

    source = anchor_detail.get('source', {})
    source_type = source.get('sourceType', 'N/A')
    source_data = source.get('sourceData', {})

    # Extract source ARN for ACM PCA
    if source_type == 'AWS_ACM_PCA':
        source_arn = source_data.get('acmPcaArn', 'N/A')
    elif source_type == 'CERTIFICATE_BUNDLE':
        source_arn = 'Certificate Bundle'
    else:
        source_arn = 'N/A'

    return {
        'Region': region,
        'Trust Anchor ARN': anchor_detail.get('trustAnchorArn', 'N/A'),
        'Trust Anchor ID': trust_anchor_id,
        'Name': anchor_detail.get('name', 'N/A'),
        'Status': 'Enabled' if anchor_detail.get('enabled', False) else 'Disabled',
        'Source Type': source_type,
        'Source ARN/Reference': source_arn,
        'Created At': _fmt_time(anchor_detail.get('createdAt')),
        'Updated At': _fmt_time(anchor_detail.get('updatedAt')),
        'Tags': format_tags(anchor_detail.get('tags', []))
    }


def _build_profile_row(rolesanywhere, profile: dict[str, Any], region: str) -> dict[str, Any]:
    """
    Build the export row for a single IAM Roles Anywhere profile.

    Extracted so per-item processing can be wrapped in try/except by the
    caller: a malformed profile entry must not sink the whole Region. Fields
    are read with ``.get()`` and a safe default for the same reason.

    Args:
        rolesanywhere: The boto3 IAM Roles Anywhere client for ``region``.
        profile: A single profiles entry from list_profiles.
        region: The Region the profile lives in.

    Returns:
        dict: The assembled profile row.
    """
    profile_id = profile.get('profileId', 'N/A')
    utils.log_info(f"Processing profile in {region}: {profile.get('name', profile_id)}")

    detail_response = rolesanywhere.get_profile(profileId=profile_id)
    profile_detail = detail_response.get('profile', {})

    # Extract role ARNs
    role_arns = profile_detail.get('roleArns', [])
    role_arns_str = ", ".join(role_arns) if role_arns else "None"

    # Extract managed policy ARNs
    managed_policies = profile_detail.get('managedPolicyArns', [])
    managed_policies_str = ", ".join(managed_policies) if managed_policies else "None"

    # Count inline policies
    inline_policy_count = len(profile_detail.get('sessionPolicy', ''))

    # Session duration in seconds
    session_duration = profile_detail.get('durationSeconds', 3600)
    session_duration_hours = session_duration / 3600

    return {
        'Region': region,
        'Profile ARN': profile_detail.get('profileArn', 'N/A'),
        'Profile ID': profile_id,
        'Name': profile_detail.get('name', 'N/A'),
        'Status': 'Enabled' if profile_detail.get('enabled', False) else 'Disabled',
        'Session Duration (Hours)': f"{session_duration_hours:.2f}",
        'Session Duration (Seconds)': session_duration,
        'Role ARNs': role_arns_str,
        'Role Count': len(role_arns),
        'Managed Policy ARNs': managed_policies_str,
        'Managed Policy Count': len(managed_policies),
        'Has Inline Policy': 'Yes' if inline_policy_count > 0 else 'No',
        'Require Instance Properties': 'Yes' if profile_detail.get('requireInstanceProperties', False) else 'No',
        'Created At': _fmt_time(profile_detail.get('createdAt')),
        'Updated At': _fmt_time(profile_detail.get('updatedAt')),
        'Tags': format_tags(profile_detail.get('tags', []))
    }


def _build_crl_row(rolesanywhere, crl: dict[str, Any], region: str) -> dict[str, Any]:
    """
    Build the export row for a single CRL. If the detail call fails, the row is
    built from the list entry and the unreadable fields say 'Unknown'.
    """
    crl_id = crl.get('crlId', 'N/A')
    utils.log_info(f"Processing CRL in {region}: {crl.get('name', crl_id)}")

    try:
        crl_detail = rolesanywhere.get_crl(crlId=crl_id).get('crl', {})
    except Exception as e:
        utils.log_warning(f"Could not get details for CRL {crl_id} in {region}: {e}")
        return {
            'Region': region,
            'CRL ARN': crl.get('crlArn', 'N/A'),
            'CRL ID': crl_id,
            'Name': crl.get('name', 'N/A'),
            'Status': 'Enabled' if crl.get('enabled', False) else 'Disabled',
            'CRL Data Source': 'Unknown',
            'Trust Anchor ARN': 'Unknown',
            'Created At': 'Unknown',
            'Updated At': 'Unknown',
            'Tags': 'Unknown'
        }

    crl_data = crl_detail.get('crlData')
    crl_data_display = f"CRL data present (Length: {len(crl_data)} bytes)" if crl_data else "N/A"

    return {
        'Region': region,
        'CRL ARN': crl_detail.get('crlArn', 'N/A'),
        'CRL ID': crl_id,
        'Name': crl_detail.get('name', 'N/A'),
        'Status': 'Enabled' if crl_detail.get('enabled', False) else 'Disabled',
        'CRL Data Source': crl_data_display,
        'Trust Anchor ARN': crl_detail.get('trustAnchorArn', 'N/A'),
        'Created At': _fmt_time(crl_detail.get('createdAt')),
        'Updated At': _fmt_time(crl_detail.get('updatedAt')),
        'Tags': format_tags(crl_detail.get('tags', []))
    }


def _collect_listed(rolesanywhere, operation: str, key: str, builder, region: str, label: str):
    """
    List every page of ``operation`` and build one row per item.

    A list error propagates (a Region that cannot be read is a failed Region,
    never an empty one). A per-item error is logged and counted, and the count
    is returned so the workbook can state it.
    """
    rows: list[dict[str, Any]] = []
    total = 0
    skipped = 0
    for page in utils.iter_pages(rolesanywhere, operation):
        for item in page.get(key, []):
            total += 1
            try:
                rows.append(builder(rolesanywhere, item, region))
            except Exception as e:
                skipped += 1
                utils.log_error(f"Skipping {label} in {region} due to a processing error", e)
    if skipped:
        utils.log_warning(
            f"{skipped} of {total} {label}(s) in {region} were skipped due to processing "
            "errors (see log above); the remaining ones were still collected."
        )
    return rows, skipped


def _scan_region(region: str) -> dict[str, Any]:
    """
    Scan one Region for trust anchors, profiles and CRLs.

    Deliberately does NOT swallow errors: an API/permission failure must
    propagate so ``scan_regions_concurrent(..., collect_failures=True)`` records
    the Region as failed instead of reporting "not configured". The one
    exception is a Region with no IAM Roles Anywhere endpoint, which is returned
    as a 'not offered' note (see DOCUMENTED_REGIONS).
    """
    result: dict[str, Any] = {
        'region': region, 'trust_anchors': [], 'profiles': [], 'crls': [],
        'skipped': 0, 'not_offered': None,
    }
    if not utils.is_aws_region(region):
        raise ValueError(f"Invalid AWS Region: {region}")

    rolesanywhere = utils.get_boto3_client('rolesanywhere', region_name=region)
    try:
        result['trust_anchors'], n1 = _collect_listed(
            rolesanywhere, 'list_trust_anchors', 'trustAnchors',
            _build_trust_anchor_row, region, 'trust anchor')
        result['profiles'], n2 = _collect_listed(
            rolesanywhere, 'list_profiles', 'profiles',
            _build_profile_row, region, 'profile')
        result['crls'], n3 = _collect_listed(
            rolesanywhere, 'list_crls', 'crls', _build_crl_row, region, 'CRL')
    except EndpointConnectionError as e:
        if region in DOCUMENTED_REGIONS:
            raise  # offered here, so an unreachable endpoint is a real failure
        msg = (f"Not offered in {region}: no reachable IAM Roles Anywhere endpoint "
               f"(Region is not in the documented endpoint list): {e}")
        utils.log_warning(msg)
        result.update(trust_anchors=[], profiles=[], crls=[], not_offered=msg)
        return result
    result['skipped'] = n1 + n2 + n3
    utils.log_info(
        f"{region}: {len(result['trust_anchors'])} trust anchors, "
        f"{len(result['profiles'])} profiles, {len(result['crls'])} CRLs"
    )
    return result


def collect_all(regions: list[str]):
    """
    Scan every Region. Returns ``(trust_anchors, profiles, crls, notes, failed_regions)``
    where ``failed_regions`` is a list of ``(region, error)`` tuples.
    """
    results, failed_regions = utils.scan_regions_concurrent(
        regions=regions,
        scan_function=_scan_region,
        show_progress=True,
        collect_failures=True,
    )
    results = sorted(results, key=lambda r: r['region'])
    trust_anchors = [row for r in results for row in r['trust_anchors']]
    profiles = [row for r in results for row in r['profiles']]
    crls = [row for r in results for row in r['crls']]

    notes: list[tuple[str, str]] = [(
        'Regions scanned',
        f"IAM Roles Anywhere is regional; {len(regions)} Region(s) were requested: "
        f"{', '.join(sorted(regions))}. Resources in any other Region are not in this workbook.",
    )]
    for r in results:
        if r['not_offered']:
            notes.append((f"Not offered: {r['region']}", r['not_offered']))
        if r['skipped']:
            notes.append((
                f"Skipped items: {r['region']}",
                f"{r['skipped']} item(s) failed to process and are not in the sheets (see log).",
            ))
    for region, error in sorted(failed_regions):
        notes.append((f"Failed: {region}", f"Not collected: {error}"))
    return trust_anchors, profiles, crls, notes, failed_regions


def create_summary(trust_anchors: list[dict], profiles: list[dict], crls: list[dict]) -> dict[str, Any]:
    """Create summary statistics for IAM Roles Anywhere."""
    summary = {
        'Category': [
            'Trust Anchors',
            'Trust Anchors - Enabled',
            'Trust Anchors - Disabled',
            'Trust Anchors - ACM PCA Source',
            'Trust Anchors - Certificate Bundle Source',
            '',
            'Profiles',
            'Profiles - Enabled',
            'Profiles - Disabled',
            'Profiles - Require Instance Properties',
            'Profiles - Session Duration < 1 Hour',
            'Profiles - Session Duration 1-12 Hours',
            'Profiles - Session Duration > 12 Hours',
            '',
            'CRLs',
            'CRLs - Enabled',
            'CRLs - Disabled',
            '',
            'Configuration Status',
            'Regions With Resources',
        ],
        'Count': [
            len(trust_anchors),
            len([ta for ta in trust_anchors if ta.get('Status') == 'Enabled']),
            len([ta for ta in trust_anchors if ta.get('Status') == 'Disabled']),
            len([ta for ta in trust_anchors if ta.get('Source Type') == 'AWS_ACM_PCA']),
            len([ta for ta in trust_anchors if ta.get('Source Type') == 'CERTIFICATE_BUNDLE']),
            '',
            len(profiles),
            len([p for p in profiles if p.get('Status') == 'Enabled']),
            len([p for p in profiles if p.get('Status') == 'Disabled']),
            len([p for p in profiles if p.get('Require Instance Properties') == 'Yes']),
            len([p for p in profiles if isinstance(p.get('Session Duration (Seconds)'), int) and p.get('Session Duration (Seconds)') < 3600]),
            len([p for p in profiles if isinstance(p.get('Session Duration (Seconds)'), int) and 3600 <= p.get('Session Duration (Seconds)') <= 43200]),
            len([p for p in profiles if isinstance(p.get('Session Duration (Seconds)'), int) and p.get('Session Duration (Seconds)') > 43200]),
            '',
            len(crls),
            len([c for c in crls if c.get('Status') == 'Enabled']),
            len([c for c in crls if c.get('Status') == 'Disabled']),
            '',
            'Configured' if (trust_anchors or profiles or crls) else 'Not Configured',
            len({r.get('Region') for r in trust_anchors + profiles + crls}),
        ]
    }

    return summary

def export_to_excel(trust_anchors: list[dict], profiles: list[dict], crls: list[dict],
                   account_id: str, account_name: str,
                   notes: Optional[list[tuple[str, str]]] = None) -> Optional[str]:
    """Export IAM Roles Anywhere data to Excel with multiple sheets."""
    try:
        import pandas as pd

        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        filename = utils.create_export_filename(account_name, "iam-rolesanywhere", "comprehensive", current_date)

        # Prepare data frames
        data_frames = {}

        # Summary sheet (always include, even if empty)
        summary_data = create_summary(trust_anchors, profiles, crls)
        summary_df = pd.DataFrame(summary_data)
        data_frames['Summary'] = summary_df

        # Trust Anchors sheet
        if trust_anchors:
            trust_anchors_df = pd.DataFrame(trust_anchors)
            trust_anchors_df = utils.prepare_dataframe_for_export(trust_anchors_df)
            data_frames['Trust Anchors'] = trust_anchors_df
        else:
            # Create empty placeholder
            data_frames['Trust Anchors'] = pd.DataFrame({
                'Status': ['No trust anchors configured'],
                'Note': ['IAM Roles Anywhere may not be in use or configured in the selected Regions']
            })

        # Profiles sheet
        if profiles:
            profiles_df = pd.DataFrame(profiles)
            profiles_df = utils.prepare_dataframe_for_export(profiles_df)
            data_frames['Profiles'] = profiles_df
        else:
            data_frames['Profiles'] = pd.DataFrame({
                'Status': ['No profiles configured'],
                'Note': ['IAM Roles Anywhere may not be in use or configured in the selected Regions']
            })

        # CRLs sheet
        if crls:
            crls_df = pd.DataFrame(crls)
            crls_df = utils.prepare_dataframe_for_export(crls_df)
            data_frames['CRLs'] = crls_df
        else:
            data_frames['CRLs'] = pd.DataFrame({
                'Status': ['No CRLs configured'],
                'Note': ['Certificate Revocation Lists are optional for IAM Roles Anywhere']
            })

        # Save using utils function
        output_path = utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(data_frames, notes or []), filename
        )

        if output_path:
            utils.log_success("IAM Roles Anywhere data exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains {len(trust_anchors)} trust anchors, {len(profiles)} profiles, and {len(crls)} CRLs")
            return str(output_path)
        else:
            utils.log_error("Error exporting to Excel")
            return None

    except Exception as e:
        utils.log_error("Error exporting to Excel", e)
        return None

def main():
    """
    Main function to orchestrate IAM Roles Anywhere data collection.

    IAM Roles Anywhere is regional, so every requested Region is scanned with
    ``utils.scan_regions_concurrent(..., collect_failures=True)`` and a Region
    that cannot be read is recorded as a failed scope, never as "not
    configured". This exporter always writes a workbook (a forced Summary sheet
    plus placeholder sheets for empty categories, and Coverage Notes naming the
    Regions covered), but a failed Region is always also surfaced via
    ``utils.report_collection_failures`` + a non-zero exit.
    """
    try:
        # Check dependencies
        if not utils.ensure_dependencies('pandas', 'openpyxl'):
            return

        # Print title and get account info
        utils.setup_logging("iam-rolesanywhere-export")
        account_id, account_name = utils.print_script_banner("AWS IAM ROLES ANYWHERE COMPREHENSIVE EXPORT")

        # Validate AWS credentials
        is_valid, validated_account_id, error_message = utils.validate_aws_credentials()
        if not is_valid:
            utils.log_error(f"AWS credentials validation failed: {error_message}")
            print("\nPlease configure your credentials using:")
            print("  - AWS CLI: aws configure")
            print("  - Environment variables: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
            print("  - IAM role (if running on EC2)")
            return

        utils.log_success("AWS credentials validated")

        regions = utils.prompt_region_selection()
        if regions == 'back':
            sys.exit(10)
        if regions == 'exit':
            sys.exit(11)

        utils.log_info("Starting IAM Roles Anywhere data collection...")
        print("====================================================================")
        print("\nNOTE: IAM Roles Anywhere enables workloads outside AWS to assume")
        print("IAM roles using X.509 certificates. It is a Regional service, so each")
        print("selected Region is scanned. If not configured, this export will create")
        print("a report indicating the service is not in use.")
        print("====================================================================\n")

        trust_anchors, profiles, crls, notes, failed_regions = collect_all(regions)
        failed_scopes = [(f"rolesanywhere ({region})", error) for region, error in failed_regions]

        print("\n====================================================================")
        print("COLLECTION COMPLETE")
        print("====================================================================")

        # Export whatever succeeded -- this exporter always writes a
        # workbook (forced Summary sheet + placeholder sheets), even when a
        # primary scope failed (see
        # .collab/audit/07.16.2026-silent-collection-failure-blast-radius.md).
        filename = export_to_excel(trust_anchors, profiles, crls, account_id, account_name, notes)

        if filename:
            if not trust_anchors and not profiles and not crls and not failed_scopes:
                # Genuinely empty: both primary scopes succeeded and there is
                # simply nothing configured.
                utils.log_info("IAM Roles Anywhere is not configured in the selected Regions")
                utils.log_info("The export file contains informational placeholders")
            else:
                utils.log_info(f"Total trust anchors: {len(trust_anchors)}")
                utils.log_info(f"Total profiles: {len(profiles)}")
                utils.log_info(f"Total CRLs: {len(crls)}")

            print("\nScript execution completed successfully.")
        else:
            utils.log_error("Export failed. Please check the logs.")

        # If a primary scope (trust anchors or profiles) failed, make it
        # loud: write a marker and exit non-zero, even though a workbook
        # (with the forced Summary sheet) was still written. A partial
        # export that looks complete is exactly the failure mode this
        # guards against.
        if failed_scopes:
            utils.report_collection_failures(account_name, 'iam-rolesanywhere', failed_scopes)
            print(
                "\nERROR: IAM Roles Anywhere export completed with failures — data is "
                "incomplete. See the *-iam-rolesanywhere-FAILED-*.txt marker in the "
                "output directory."
            )
            sys.exit(1)

    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user.")
        sys.exit(0)
    except Exception as e:
        utils.log_error("Unexpected error occurred", e)
        sys.exit(1)

if __name__ == "__main__":
    main()
