#!/usr/bin/env python3

"""
===========================
= AWS RESOURCE SCANNER =
===========================

Title: AWS IAM Identity Center Export Script
Date: FEB-22-2026

Description:
This script collects and exports IAM Identity Center (formerly AWS SSO) resources from AWS
environments. It supports exporting Users/Groups/Permission Sets combined, Groups only,
Permission Sets only, or a comprehensive export in a single workbook. All data is exported
to Excel format with AWS-specific naming conventions for security auditing and compliance
reporting.

Menu:
  1. Users
  2. Groups
  3. Permission Sets
  4. All IAM Identity Center Resources (Users + Groups + Permission Sets)
"""

import datetime
import json
import sys
from pathlib import Path
from typing import Optional

from botocore.exceptions import ClientError, ParamValidationError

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
    "identitystore:DescribeGroup",
    "identitystore:DescribeUser",
    "identitystore:ListGroupMemberships",
    "identitystore:ListGroupMembershipsForMember",
    "identitystore:ListGroups",
    "identitystore:ListUsers",
    "organizations:DescribeOrganization",
    "organizations:ListAccounts",
    "sso:DescribePermissionSet",
    "sso:GetInlinePolicyForPermissionSet",
    "sso:GetPermissionsBoundaryForPermissionSet",
    "sso:ListAccountAssignments",
    "sso:ListAccountAssignmentsForPrincipal",
    "sso:ListAccountsForProvisionedPermissionSet",
    "sso:ListApplicationAssignments",
    "sso:ListApplications",
    "sso:ListInstances",
    "sso:ListManagedPoliciesInPermissionSet",
    "sso:ListPermissionSets",
    "sso:ListTagsForResource",
]

args = utils.parse_script_args("Export IAM Identity Center (SSO) configuration to Excel")


# ---------------------------------------------------------------------------
# Instance discovery
# ---------------------------------------------------------------------------

# Region of the instance being read right now, set by _use_instance() (the instances
# are read one after another, never concurrently).
# Every sso-admin / identitystore call must go to this Region: the instance's
# data is stored where it was enabled (IAM Identity Center User Guide, regions.html).
_HOME_REGION: Optional[str] = None


def _identity_center_region() -> str:
    """Home Region found by discovery; raises rather than guess one."""
    if not _HOME_REGION:
        raise RuntimeError(
            "IAM Identity Center home Region was not discovered; "
            "discover_identity_center_instances() must succeed before any collector runs."
        )
    return _HOME_REGION


# Every instance ListInstances returned, with its resolved Region and type; set by
# discover_identity_center_instances() and read by the Coverage Notes / Instances sheet.
_INSTANCES: list = []

def _identity_center_notes():
    """Coverage Notes rows stating which instances and Regions the export read."""
    if not _INSTANCES:
        return [(
            'IAM Identity Center home Region',
            f'Read from {_HOME_REGION}, the instance\'s primary Region as reported by '
            'sso-admin ListInstances (PrimaryRegion).',
        )]
    notes = [(
        'IAM Identity Center instances',
        f'{len(_INSTANCES)} instance(s) visible to the caller in sso-admin ListInstances '
        '(RegionScope=ALL_REGIONS) are listed on the "Identity Center Instances" sheet. '
        'Each instance was read from its own primary Region (PrimaryRegion), and every '
        'row carries the Instance ARN, owner account, primary Region and type columns.',
    ), (
        'IAM Identity Center instance type',
        'The sso-admin ListInstances response has no field that states the instance type '
        '(InstanceMetadata carries OwnerAccountId, not a type), so the type is derived from '
        'the owner account and organizations DescribeOrganization using documented rules. '
        'An organization instance "must be enabled in your management account" '
        '(Organization instances of IAM Identity Center, '
        'https://docs.aws.amazon.com/singlesignon/latest/userguide/'
        'organization-instances-identity-center.html), and delegated administration does not '
        'move it ("your IAM Identity Center instance must always reside in the management '
        'account", Delegated administration, '
        'https://docs.aws.amazon.com/singlesignon/latest/userguide/delegated-admin.html). '
        'An account instance is created from a member account or a standalone account '
        '(Account instances of IAM Identity Center, '
        'https://docs.aws.amazon.com/singlesignon/latest/userguide/'
        'account-instances-identity-center.html). So an instance owned by the management '
        'account is labeled "Organization instance"; an instance owned by any other account, '
        'or any instance when the account is not in an organization, is labeled '
        '"Account instance". If DescribeOrganization is denied the type is "Undetermined". '
        'Undocumented edge case: no AWS page states what happens to an account instance when '
        'its standalone account later creates an organization and becomes the management '
        'account, and no page says a management account cannot hold an account instance. '
        'If that occurs, this export would label the instance "Organization instance".',
    )]
    for inst in _INSTANCES:
        if not _instance_collectable(inst):
            notes.append((
                f"Instance {inst.get('InstanceArn')}",
                f"Listed but not collected: status is {inst.get('Status')}, not ACTIVE.",
            ))
    return notes


def _instance_collectable(instance):
    """Only an ACTIVE instance (or one whose status the API did not report) is read."""
    return instance.get('Status') in (None, '', 'ACTIVE')


def _list_instances(region, all_regions):
    """ListInstances in one Region; ``all_regions`` asks for instances in every Region."""
    client = utils.get_boto3_client('sso-admin', region_name=region)
    extra = {'RegionScope': 'ALL_REGIONS'} if all_regions else {}
    return [
        i for page in utils.iter_pages(client, 'list_instances', **extra)
        for i in page.get('Instances', [])
    ]


def _instance_home_region(instance, probed_region):
    """Primary Region of an instance: the API field, else the Regions list, else the probe."""
    primary = instance.get('PrimaryRegion')
    if primary:
        return primary
    for entry in instance.get('Regions') or []:
        if entry.get('IsPrimaryRegion') and entry.get('RegionName'):
            return entry['RegionName']
    return probed_region


def _management_account_id():
    """
    ``(management_account_id, state)`` from Organizations DescribeOrganization.

    state is ``'in-org'``, ``'no-org'`` (the account is not in an organization) or
    ``'unknown'`` (the call failed, for example AccessDenied). This is a probe whose
    failure is an answer (instance type "Undetermined"), so it stays out of the
    failure ledger.
    """
    try:
        with utils.suppress_failure_ledger():
            client = utils.get_boto3_client('organizations')
            org = client.describe_organization().get('Organization', {})
    except ClientError as e:
        if e.response.get('Error', {}).get('Code') == 'AWSOrganizationsNotInUseException':
            return None, 'no-org'
        return None, 'unknown'
    except Exception:  # noqa: BLE001 - endpoint/connection trouble is also "unknown"
        return None, 'unknown'
    manager = org.get('ManagementAccountId') or org.get('MasterAccountId')
    return (manager, 'in-org') if manager else (None, 'unknown')


def _instance_type(instance, management_account, state):
    """
    Organization or account instance, from the owner account (rules in the notes).

    Documented rules: an organization instance is enabled in the management account;
    an account instance is created from a member or standalone account. The one case
    the docs do not cover (a standalone account's account instance, then the account
    creates an organization) is named in the Coverage Notes entry.
    """
    if state == 'no-org':
        return 'Account instance'
    if state == 'unknown' or not instance.get('OwnerAccountId'):
        return 'Undetermined (organizations:DescribeOrganization unavailable)'
    if instance['OwnerAccountId'] == management_account:
        return 'Organization instance'
    return 'Account instance'


def discover_identity_center_instances():
    """
    Every IAM Identity Center instance visible to the caller, each with the
    Region it must be read from.

    ListInstances is Regional. With ``RegionScope=ALL_REGIONS`` it returns the
    instances visible to the caller across all Regions, each with its
    ``PrimaryRegion`` (sso-admin API Reference, ListInstances), so every home
    Region is read from AWS, not assumed. The partition's default Region is
    asked first. An SDK that predates ``RegionScope`` can only see one Region
    per call, so each configured default Region is probed instead; an empty
    result from that probe cannot prove Identity Center is absent, so it
    raises instead of reporting "not enabled".

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list, which is indistinguishable from IAM Identity Center being
    genuinely disabled. ``[]`` is returned only when an all-Regions
    ListInstances succeeded and listed nothing.

    Returns:
        list[dict]: One dict per instance with InstanceArn, IdentityStoreId,
            OwnerAccountId, PrimaryRegion (resolved), Name, Status, InstanceType.

    Raises:
        RuntimeError: The Regions could not be determined.
        ValueError: An instance lacks InstanceArn/IdentityStoreId.
        Exception: Any other AWS error (never masked as "not enabled").
    """
    global _HOME_REGION, _INSTANCES
    _HOME_REGION = None
    _INSTANCES = []

    probes = [utils.get_partition_default_region()]
    probes += [r for r in utils.get_default_regions() if r not in probes]

    instances, probed_region, errors = [], None, []
    for region in probes:
        try:
            try:
                instances = _list_instances(region, all_regions=True)
            except ParamValidationError:
                # Installed SDK has no RegionScope: this call sees one Region only.
                instances = _list_instances(region, all_regions=False)
                if not instances:
                    errors.append(f"{region}: no instance visible (single-Region SDK call)")
                    continue
        except ClientError as e:
            errors.append(f"{region}: {e.response.get('Error', {}).get('Code', 'ClientError')}")
            continue
        probed_region = region
        break

    if probed_region is None:
        raise RuntimeError(
            "Could not determine the IAM Identity Center home Region (this is not "
            "'not enabled'). Probed: " + "; ".join(errors) + ". "
            f"Upgrade the SDK ({utils.sdk_upgrade_command_str()}) so ListInstances can "
            "search all Regions, or grant sso:ListInstances."
        )

    if not instances:
        utils.log_warning("ListInstances across all Regions returned no IAM Identity Center instances.")
        utils.log_info("IAM Identity Center may not be enabled or configured.")
        return []

    management_account, state = _management_account_id()
    found, seen = [], set()
    for instance in instances:
        instance_arn = instance.get('InstanceArn')
        identity_store_id = instance.get('IdentityStoreId')
        if not instance_arn or not identity_store_id:
            raise ValueError(
                f"IAM Identity Center instance response is missing InstanceArn/IdentityStoreId: {instance}"
            )
        if instance_arn in seen:
            continue
        seen.add(instance_arn)
        found.append({
            'InstanceArn': instance_arn,
            'IdentityStoreId': identity_store_id,
            'OwnerAccountId': instance.get('OwnerAccountId') or '',
            'PrimaryRegion': _instance_home_region(instance, probed_region),
            'Name': instance.get('Name') or '',
            'Status': instance.get('Status') or '',
            'InstanceType': _instance_type(instance, management_account, state),
        })

    _INSTANCES = found
    for inst in found:
        utils.log_success(
            f"Found IAM Identity Center instance: {inst['InstanceArn']} "
            f"(home Region {inst['PrimaryRegion']}, {inst['InstanceType']})"
        )
    return found


def get_identity_center_instance():
    """
    First instance only, as ``(instance_arn, identity_store_id)``; ``(None, None)``
    when none exist. Kept for single-instance callers: it points the module at the
    first instance's Region and warns when others exist. The export run functions
    do not use it; they read every instance (#340).
    """
    global _HOME_REGION
    found = discover_identity_center_instances()
    if not found:
        return None, None
    if len(found) > 1:
        utils.log_warning(
            f"{len(found)} IAM Identity Center instances are visible; "
            "get_identity_center_instance() returns only the first."
        )
    _HOME_REGION = found[0]['PrimaryRegion']
    return found[0]['InstanceArn'], found[0]['IdentityStoreId']


def _use_instance(instance):
    """Point every collector at this instance's Region."""
    global _HOME_REGION
    _HOME_REGION = instance['PrimaryRegion']


def _tag_rows(instance, rows):
    """Prefix each row with the instance identity columns."""
    ident = {
        'Instance ARN': instance['InstanceArn'],
        'Instance Owner Account ID': instance['OwnerAccountId'] or 'N/A',
        'Instance Primary Region': instance['PrimaryRegion'],
        'Instance Type': instance['InstanceType'],
    }
    return [{**ident, **row} for row in rows]


def _collect_per_instance(instances, scope, collector, failed_scopes):
    """
    Run ``collector(instance)`` against every collectable instance, in that
    instance's own Region, and return the rows tagged with the instance.

    A failure in one instance is recorded in ``failed_scopes`` under that
    instance's ARN and does not stop the others.
    """
    rows = []
    for instance in instances:
        if not _instance_collectable(instance):
            utils.log_warning(
                f"Instance {instance['InstanceArn']} is {instance['Status']}, not ACTIVE; "
                "listed on the Instances sheet but not collected."
            )
            continue
        _use_instance(instance)
        try:
            data = collector(instance)
        except Exception as e:
            failed_scopes.append((f"{scope} [{instance['InstanceArn']}]", str(e)))
            continue
        rows.extend(_tag_rows(instance, data))
    return rows


def _discover_for_run(failed_scopes):
    """Discovery for a run function; a failure is recorded, never read as 'not enabled'."""
    try:
        return discover_identity_center_instances()
    except Exception as e:
        failed_scopes.append(("Identity Center Instance Discovery", str(e)))
        return []


def _with_instances_sheet(data_frames):
    """Add the "Identity Center Instances" sheet (one row per instance, collected or not)."""
    import pandas as pd

    rows = [{
        'Instance ARN': i['InstanceArn'],
        'Instance Name': i['Name'] or 'N/A',
        'Instance Owner Account ID': i['OwnerAccountId'] or 'N/A',
        'Instance Primary Region': i['PrimaryRegion'],
        'Instance Type': i['InstanceType'],
        'Identity Store ID': i['IdentityStoreId'],
        'Status': i['Status'] or 'N/A',
        'Collected': 'Yes' if _instance_collectable(i) else 'No',
    } for i in _INSTANCES]
    out = dict(data_frames)
    if rows:
        out['Identity Center Instances'] = utils.sanitize_for_export(
            utils.prepare_dataframe_for_export(pd.DataFrame(rows))
        )
    return out


# ---------------------------------------------------------------------------
# User helper functions (from iam_identity_center_export.py)
# ---------------------------------------------------------------------------

UNREADABLE = 'Unreadable'


def _n(value):
    """Numeric value of a cell for summary math; an unreadable cell counts as 0."""
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _user_status(user):
    """ListUsers/DescribeUser do not return an active flag, so say so rather than
    reporting every user as Active (#325, X-H03)."""
    if 'Active' not in user:
        return 'Not reported by API'
    return 'Active' if user['Active'] else 'Inactive'


def _status_count(users, status):
    """Count users with a status; 'Not reported by API' when no user has one."""
    if not any(u.get('Status') in ('Active', 'Inactive') for u in users):
        return 'Not reported by API'
    return len([u for u in users if u.get('Status') == status])


def _count_items(joined):
    """Count items in a comma-joined cell; an unreadable cell stays unreadable."""
    if joined in (UNREADABLE, 'Unknown', 'Service Not Available'):
        return UNREADABLE
    if joined == 'None':
        return 0
    return len(joined.split(', '))


def get_user_email(user):
    """Extract email from user object."""
    emails = user.get('Emails', [])
    if emails:
        primary_email = next((email['Value'] for email in emails if email.get('Primary', False)), None)
        return primary_email or emails[0].get('Value', 'N/A')
    return 'N/A'


def get_user_external_id(user):
    """Extract external ID from user object."""
    external_ids = user.get('ExternalIds', [])
    if external_ids:
        return external_ids[0].get('Id', 'N/A')
    return 'N/A'


def get_user_email_verified(user):
    """Check if user email is verified (from comprehensive script)."""
    emails = user.get('Emails', [])
    if emails:
        primary_email = next((email for email in emails if email.get('Primary', False)), emails[0])
        return primary_email.get('Verified', False)
    return False


@utils.aws_error_handler("Getting user group memberships", default_return='Unreadable')
def get_user_group_memberships(identitystore_client, identity_store_id, user_id):
    """
    Get group memberships for a user.

    Args:
        identitystore_client: boto3 identitystore client
        identity_store_id: Identity Store ID
        user_id: User ID

    Returns:
        str: Comma-separated list of group names
    """
    paginator = identitystore_client.get_paginator('list_group_memberships_for_member')
    group_names = []

    for page in paginator.paginate(
        IdentityStoreId=identity_store_id,
        MemberId={'UserId': user_id}
    ):
        for membership in page.get('GroupMemberships', []):
            group_id = membership['GroupId']
            try:
                group_response = identitystore_client.describe_group(
                    IdentityStoreId=identity_store_id,
                    GroupId=group_id
                )
                group_name = group_response.get('DisplayName', group_id)
                group_names.append(group_name)
            except Exception:
                group_names.append(group_id)

    return ', '.join(group_names) if group_names else 'None'


@utils.aws_error_handler("Getting user account assignments", default_return='Unreadable')
def get_user_account_assignments(sso_admin_client, instance_arn, user_id):
    """Account assignments for a user ('account:permission_set', comma-joined)."""
    return get_user_account_assignments_for(sso_admin_client, instance_arn, user_id, 'USER')


def get_user_account_assignments_for(sso_admin_client, instance_arn, principal_id, principal_type):
    """
    Get AWS account assignments for a user or group principal.

    Args:
        sso_admin_client: boto3 sso-admin client
        instance_arn: IAM Identity Center instance ARN
        principal_id: User or group ID
        principal_type: 'USER' or 'GROUP'

    Returns:
        str: Comma-separated list of account assignments (account:permission_set format)
    """
    org_client = utils.get_boto3_client('organizations')
    accounts = {}
    try:
        paginator = org_client.get_paginator('list_accounts')
        for page in paginator.paginate():
            for account in page.get('Accounts', []):
                accounts[account['Id']] = account.get('Name', account['Id'])
    except Exception:
        pass

    # Use list_account_assignments_for_principal to fetch all assignments for this
    # user in a single paginated call (O(assignments) instead of O(permission_sets * pages)).
    assignments = []
    ps_name_cache = {}

    # A failure here propagates to the decorator, which records it and returns
    # 'Unreadable'; swallowing it would report a failed lookup as 'None'.
    paginator = sso_admin_client.get_paginator('list_account_assignments_for_principal')
    for page in paginator.paginate(
        InstanceArn=instance_arn,
        PrincipalId=principal_id,
        PrincipalType=principal_type
    ):
        for assignment in page.get('AccountAssignments', []):
            account_id = assignment.get('AccountId', '')
            permission_set_arn = assignment.get('PermissionSetArn', '')
            account_name = accounts.get(account_id, account_id)

            if permission_set_arn not in ps_name_cache:
                try:
                    ps_response = sso_admin_client.describe_permission_set(
                        InstanceArn=instance_arn,
                        PermissionSetArn=permission_set_arn
                    )
                    ps_name_cache[permission_set_arn] = ps_response['PermissionSet'].get('Name', 'Unknown')
                except Exception:
                    ps_name_cache[permission_set_arn] = permission_set_arn.split('/')[-1]

            assignments.append(f"{account_name}:{ps_name_cache[permission_set_arn]}")

    return ', '.join(assignments) if assignments else 'None'


@utils.aws_error_handler("Getting user application assignments", default_return='Service Not Available')
def get_user_application_assignments(sso_admin_client, instance_arn, user_id):
    """
    Get application assignments for a user.

    Args:
        sso_admin_client: boto3 sso-admin client
        instance_arn: IAM Identity Center instance ARN
        user_id: User ID

    Returns:
        str: Comma-separated list of application names
    """
    try:
        apps_paginator = sso_admin_client.get_paginator('list_applications')
        applications = []
        for page in apps_paginator.paginate(InstanceArn=instance_arn):
            applications.extend(page.get('Applications', []))
    except Exception:
        return 'Service Not Available'

    user_applications = []

    for app in applications:
        app_arn = app.get('ApplicationArn')
        app_name = app.get('Name', app_arn.split('/')[-1] if app_arn else 'Unknown')

        try:
            assign_paginator = sso_admin_client.get_paginator('list_application_assignments')
            for page in assign_paginator.paginate(ApplicationArn=app_arn):
                for assignment in page.get('ApplicationAssignments', []):
                    if (assignment.get('PrincipalType') == 'USER' and
                            assignment.get('PrincipalId') == user_id):
                        user_applications.append(app_name)
                        break
        except Exception:
            continue

    return ', '.join(user_applications) if user_applications else 'None'


def _build_identity_center_user_row(identitystore_client, sso_admin_client, identity_store_id, instance_arn, user):
    """
    Build the export row for a single Identity Center user (combined export).

    Extracted so per-user processing can be wrapped in try/except by the
    caller: a malformed user record must not sink the whole account's
    collection. UserId is read via .get() and validated explicitly — the
    group/account/application lookups all require it, so a record missing it
    is treated as malformed and raised for the caller's per-item guard to
    catch and skip.

    Raises:
        ValueError: If the user record is missing UserId.
    """
    user_id = user.get('UserId')
    if not user_id:
        raise ValueError(f"Identity Center user record missing UserId: {user}")

    group_memberships = get_user_group_memberships(identitystore_client, identity_store_id, user_id)
    account_assignments = get_user_account_assignments(sso_admin_client, instance_arn, user_id)
    application_assignments = get_user_application_assignments(sso_admin_client, instance_arn, user_id)

    return {
        'User ID': user_id,
        'User Name': user.get('UserName', 'N/A'),
        'Display Name': user.get('DisplayName', 'N/A'),
        'Given Name': user.get('Name', {}).get('GivenName', 'N/A'),
        'Family Name': user.get('Name', {}).get('FamilyName', 'N/A'),
        'Email': get_user_email(user),
        'Status': _user_status(user),
        'External ID': get_user_external_id(user),
        'Groups': group_memberships,
        'AWS Accounts': account_assignments,
        'Applications': application_assignments,
        'Created Date': user.get('Meta', {}).get('Created', 'N/A'),
        'Last Modified': user.get('Meta', {}).get('LastModified', 'N/A')
    }


def collect_identity_center_users(identity_store_id, instance_arn):
    """
    Collect IAM Identity Center users (combined export).

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    users, producing silent data loss. Account-scope API failures (listing,
    pagination, throttling, access denied) are allowed to raise so the
    caller can record this scope as FAILED. Per-user errors are contained
    internally (logged and skipped) via _build_identity_center_user_row.

    Args:
        identity_store_id: The Identity Store ID
        instance_arn: IAM Identity Center instance ARN

    Returns:
        list: List of user information dictionaries

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not identity_store_id:
        return []

    users_data = []
    home_region = _identity_center_region()
    identitystore_client = utils.get_boto3_client('identitystore', region_name=home_region)
    sso_admin_client = utils.get_boto3_client('sso-admin', region_name=home_region)

    paginator = identitystore_client.get_paginator('list_users')

    total_users = 0
    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        total_users += len(page.get('Users', []))

    if total_users > 0:
        utils.log_info(f"Found {total_users} Identity Center users to process")

    paginator = identitystore_client.get_paginator('list_users')
    processed = 0
    skipped = 0

    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        users = page.get('Users', [])

        for user in users:
            processed += 1
            progress = (processed / total_users) * 100 if total_users > 0 else 0
            user_name = user.get('UserName', 'Unknown')

            utils.log_info(f"[{progress:.1f}%] Processing user {processed}/{total_users}: {user_name}")

            try:
                user_info = _build_identity_center_user_row(
                    identitystore_client, sso_admin_client, identity_store_id, instance_arn, user
                )
            except Exception as e:
                skipped += 1
                utils.log_error(
                    f"Skipping Identity Center user '{user.get('UserId', user_name)}' due to a processing error", e
                )
                continue

            users_data.append(user_info)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_users} Identity Center user(s) were skipped due to processing errors "
            "(see log above); the remaining users were still collected."
        )

    return users_data


# ---------------------------------------------------------------------------
# Group helper functions
# ---------------------------------------------------------------------------

def get_group_external_id(group):
    """Extract external ID from group object."""
    external_ids = group.get('ExternalIds', [])
    if external_ids:
        return external_ids[0].get('Id', 'N/A')
    return 'N/A'


@utils.aws_error_handler("Getting group member count", default_return='Unreadable')
def get_group_member_count(identitystore_client, identity_store_id, group_id):
    """
    Get the number of members in a group.

    Args:
        identitystore_client: boto3 identitystore client
        identity_store_id: Identity Store ID
        group_id: Group ID

    Returns:
        int: Number of members in the group
    """
    paginator = identitystore_client.get_paginator('list_group_memberships')
    member_count = 0

    for page in paginator.paginate(
        IdentityStoreId=identity_store_id,
        GroupId=group_id
    ):
        member_count += len(page.get('GroupMemberships', []))

    return member_count


def _build_identity_center_group_row(identitystore_client, identity_store_id, group):
    """
    Build the export row for a single Identity Center group (simple version).

    Extracted so per-group processing can be wrapped in try/except by the
    caller: a malformed group record must not sink the whole account's
    collection.

    Raises:
        ValueError: If the group record is missing GroupId.
    """
    group_id = group.get('GroupId')
    if not group_id:
        raise ValueError(f"Identity Center group record missing GroupId: {group}")

    member_count = get_group_member_count(identitystore_client, identity_store_id, group_id)

    return {
        'Group ID': group_id,
        'Group Name': group.get('DisplayName', 'N/A'),
        'Description': group.get('Description', 'N/A'),
        'External ID': get_group_external_id(group),
        'Member Count': member_count,
        'Created Date': group.get('Meta', {}).get('Created', 'N/A'),
        'Last Modified': group.get('Meta', {}).get('LastModified', 'N/A')
    }


def collect_identity_center_groups(identity_store_id):
    """
    Collect IAM Identity Center groups (simple version, for combined export option 1).

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    groups. Account-scope API failures are allowed to raise so the caller can
    record this scope as FAILED. Per-group errors are contained internally
    (logged and skipped) via _build_identity_center_group_row.

    Args:
        identity_store_id: The Identity Store ID

    Returns:
        list: List of group information dictionaries

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not identity_store_id:
        return []

    groups_data = []
    home_region = _identity_center_region()
    identitystore_client = utils.get_boto3_client('identitystore', region_name=home_region)

    paginator = identitystore_client.get_paginator('list_groups')

    total_groups = 0
    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        total_groups += len(page.get('Groups', []))

    if total_groups > 0:
        utils.log_info(f"Found {total_groups} Identity Center groups to process")

    paginator = identitystore_client.get_paginator('list_groups')
    processed = 0
    skipped = 0

    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        groups = page.get('Groups', [])

        for group in groups:
            processed += 1
            progress = (processed / total_groups) * 100 if total_groups > 0 else 0
            group_name = group.get('DisplayName', 'Unknown')

            utils.log_info(f"[{progress:.1f}%] Processing group {processed}/{total_groups}: {group_name}")

            try:
                group_info = _build_identity_center_group_row(identitystore_client, identity_store_id, group)
            except Exception as e:
                skipped += 1
                utils.log_error(
                    f"Skipping Identity Center group '{group.get('GroupId', group_name)}' due to a processing error", e
                )
                continue

            groups_data.append(group_info)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_groups} Identity Center group(s) were skipped due to processing errors "
            "(see log above); the remaining groups were still collected."
        )

    return groups_data


@utils.aws_error_handler("Getting group members", default_return=[])
def _get_group_members_detailed(identitystore_client, identity_store_id, group_id):
    """
    Get detailed member information for a group (from iam_identity_center_groups_export.py).

    Args:
        identitystore_client: boto3 identitystore client
        identity_store_id: Identity Store ID
        group_id: Group ID

    Returns:
        list: List of member details
    """
    members = []
    paginator = identitystore_client.get_paginator('list_group_memberships')

    for page in paginator.paginate(
        IdentityStoreId=identity_store_id,
        GroupId=group_id
    ):
        for membership in page.get('GroupMemberships', []):
            member_id = membership['MemberId']

            if 'UserId' in member_id:
                try:
                    user_response = identitystore_client.describe_user(
                        IdentityStoreId=identity_store_id,
                        UserId=member_id['UserId']
                    )
                    member_name = user_response.get('UserName', member_id['UserId'])
                    member_type = 'User'
                    display_name = user_response.get('DisplayName', 'N/A')
                except Exception:
                    member_name = member_id['UserId']
                    member_type = 'User'
                    display_name = 'N/A'
            elif 'GroupId' in member_id:
                try:
                    group_response = identitystore_client.describe_group(
                        IdentityStoreId=identity_store_id,
                        GroupId=member_id['GroupId']
                    )
                    member_name = group_response.get('DisplayName', member_id['GroupId'])
                    member_type = 'Group'
                    display_name = group_response.get('DisplayName', 'N/A')
                except Exception:
                    member_name = member_id['GroupId']
                    member_type = 'Group'
                    display_name = 'N/A'
            else:
                member_name = 'Unknown'
                member_type = 'Unknown'
                display_name = 'N/A'

            members.append({
                'name': member_name,
                'type': member_type,
                'display_name': display_name,
                'membership_id': membership.get('MembershipId', 'N/A')
            })

    return members


def _build_identity_center_group_detailed_row(identitystore_client, identity_store_id, group):
    """
    Build the export row for a single Identity Center group (detailed version).

    Extracted so per-group processing can be wrapped in try/except by the
    caller: a malformed group record must not sink the whole account's
    collection.

    Raises:
        ValueError: If the group record is missing GroupId.
    """
    group_id = group.get('GroupId')
    if not group_id:
        raise ValueError(f"Identity Center group record missing GroupId: {group}")

    members = _get_group_members_detailed(identitystore_client, identity_store_id, group_id)

    member_names = [m['name'] for m in members]
    user_members = [m['name'] for m in members if m['type'] == 'User']
    group_members = [m['name'] for m in members if m['type'] == 'Group']

    external_ids = group.get('ExternalIds', [])
    external_id = external_ids[0].get('Id', 'N/A') if external_ids else 'N/A'

    return {
        'Group ID': group_id,
        'Group Name': group.get('DisplayName', 'N/A'),
        'Description': group.get('Description', 'N/A'),
        'External ID': external_id,
        'Total Members': len(members),
        'User Members': len(user_members),
        'Group Members': len(group_members),
        'Member Names': ', '.join(member_names) if member_names else 'None',
        'User Member Names': ', '.join(user_members) if user_members else 'None',
        'Group Member Names': ', '.join(group_members) if group_members else 'None',
        'Created Date': group.get('Meta', {}).get('Created', 'N/A'),
        'Last Modified': group.get('Meta', {}).get('LastModified', 'N/A'),
        'Resource Version': group.get('Meta', {}).get('ResourceType', 'N/A')
    }


def collect_identity_center_groups_detailed(identity_store_id):
    """
    Collect IAM Identity Center groups with detailed member information.
    Used for Groups-only export (option 2).

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    groups. Account-scope API failures are allowed to raise so the caller can
    record this scope as FAILED. Per-group errors are contained internally
    (logged and skipped) via _build_identity_center_group_detailed_row. The
    zero-groups case below is a legitimate, non-error account state and
    returns [] without raising.

    Args:
        identity_store_id: The Identity Store ID

    Returns:
        list: List of group information dictionaries with member details

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not identity_store_id:
        return []

    groups_data = []
    home_region = _identity_center_region()
    identitystore_client = utils.get_boto3_client('identitystore', region_name=home_region)

    paginator = identitystore_client.get_paginator('list_groups')

    total_groups = 0
    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        total_groups += len(page.get('Groups', []))

    if total_groups > 0:
        utils.log_info(f"Found {total_groups} Identity Center groups to process")
    else:
        utils.log_warning("No Identity Center groups found")
        return []

    paginator = identitystore_client.get_paginator('list_groups')
    processed = 0
    skipped = 0

    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        groups = page.get('Groups', [])

        for group in groups:
            processed += 1
            progress = (processed / total_groups) * 100 if total_groups > 0 else 0
            group_name = group.get('DisplayName', 'Unknown')

            utils.log_info(f"[{progress:.1f}%] Processing group {processed}/{total_groups}: {group_name}")

            try:
                group_info = _build_identity_center_group_detailed_row(
                    identitystore_client, identity_store_id, group
                )
            except Exception as e:
                skipped += 1
                utils.log_error(
                    f"Skipping Identity Center group '{group.get('GroupId', group_name)}' due to a processing error", e
                )
                continue

            groups_data.append(group_info)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_groups} Identity Center group(s) were skipped due to processing errors "
            "(see log above); the remaining groups were still collected."
        )

    return groups_data


# ---------------------------------------------------------------------------
# Permission set helper functions (from iam_identity_center_export.py)
# ---------------------------------------------------------------------------

@utils.aws_error_handler("Getting permission set managed policies", default_return='Unknown')
def get_permission_set_managed_policies(sso_admin_client, instance_arn, permission_set_arn):
    """Get managed policies attached to a permission set."""
    paginator = sso_admin_client.get_paginator('list_managed_policies_in_permission_set')
    policies = []

    for page in paginator.paginate(
        InstanceArn=instance_arn,
        PermissionSetArn=permission_set_arn
    ):
        for policy in page.get('AttachedManagedPolicies', []):
            policies.append(policy.get('Name', policy.get('Arn', 'Unknown')))

    return ', '.join(policies) if policies else 'None'


@utils.aws_error_handler("Getting permission set inline policy", default_return=None)
def get_permission_set_inline_policy(sso_admin_client, instance_arn, permission_set_arn):
    """Check if permission set has an inline policy."""
    response = sso_admin_client.get_inline_policy_for_permission_set(
        InstanceArn=instance_arn,
        PermissionSetArn=permission_set_arn
    )
    return response.get('InlinePolicy', '')


def list_permission_set_assignments(sso_admin_client, instance_arn, permission_set_arn):
    """Return every account assignment of one permission set.

    ListAccountAssignments requires AccountId, so first list the accounts the
    permission set is provisioned to, then list assignments per account. Any
    failure propagates: a partial list would be a wrong count (#325, X-H02).
    """
    account_ids = []
    ids_paginator = sso_admin_client.get_paginator('list_accounts_for_provisioned_permission_set')
    for page in ids_paginator.paginate(
        InstanceArn=instance_arn,
        PermissionSetArn=permission_set_arn
    ):
        account_ids.extend(page.get('AccountIds', []))

    assignments = []
    paginator = sso_admin_client.get_paginator('list_account_assignments')
    for account_id in account_ids:
        for page in paginator.paginate(
            InstanceArn=instance_arn,
            AccountId=account_id,
            PermissionSetArn=permission_set_arn
        ):
            assignments.extend(page.get('AccountAssignments', []))
    return assignments


@utils.aws_error_handler("Getting permission set assignments count", default_return='Unreadable')
def get_permission_set_assignments_count(sso_admin_client, instance_arn, permission_set_arn):
    """Get the number of account assignments for a permission set."""
    return len(list_permission_set_assignments(sso_admin_client, instance_arn, permission_set_arn))


@utils.aws_error_handler("Getting permission set tags", default_return='Unknown')
def get_permission_set_tags(sso_admin_client, instance_arn, permission_set_arn):
    """Get tags for a permission set."""
    tags = [
        t for page in utils.iter_pages(
            sso_admin_client, 'list_tags_for_resource',
            InstanceArn=instance_arn, ResourceArn=permission_set_arn,
        )
        for t in page.get('Tags', [])
    ]
    tag_strings = [f"{tag['Key']}={tag['Value']}" for tag in tags]
    return ', '.join(tag_strings) if tag_strings else 'None'


def collect_permission_sets(instance_arn):
    """
    Collect IAM Identity Center permission sets.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    permission sets. Account-scope API failures (listing, pagination) are
    allowed to raise so the caller can record this scope as FAILED. Per-item
    errors (a single permission set failing to describe) are contained
    internally (logged and skipped) below.

    Args:
        instance_arn: IAM Identity Center instance ARN

    Returns:
        list: List of permission set information dictionaries

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not instance_arn:
        return []

    permission_sets_data = []
    home_region = _identity_center_region()
    sso_admin_client = utils.get_boto3_client('sso-admin', region_name=home_region)

    paginator = sso_admin_client.get_paginator('list_permission_sets')

    total_permission_sets = 0
    for page in paginator.paginate(InstanceArn=instance_arn):
        total_permission_sets += len(page.get('PermissionSets', []))

    if total_permission_sets > 0:
        utils.log_info(f"Found {total_permission_sets} permission sets to process")

    paginator = sso_admin_client.get_paginator('list_permission_sets')
    processed = 0
    skipped = 0

    for page in paginator.paginate(InstanceArn=instance_arn):
        permission_sets = page.get('PermissionSets', [])

        for permission_set_arn in permission_sets:
            processed += 1
            progress = (processed / total_permission_sets) * 100 if total_permission_sets > 0 else 0

            utils.log_info(f"[{progress:.1f}%] Processing permission set {processed}/{total_permission_sets}")

            try:
                ps_response = sso_admin_client.describe_permission_set(
                    InstanceArn=instance_arn,
                    PermissionSetArn=permission_set_arn
                )

                permission_set = ps_response.get('PermissionSet', {})

                managed_policies = get_permission_set_managed_policies(sso_admin_client, instance_arn, permission_set_arn)
                inline_policy = get_permission_set_inline_policy(sso_admin_client, instance_arn, permission_set_arn)
                assignments_count = get_permission_set_assignments_count(sso_admin_client, instance_arn, permission_set_arn)

                permission_set_info = {
                    'Permission Set ARN': permission_set_arn,
                    'Name': permission_set.get('Name', 'N/A'),
                    'Description': permission_set.get('Description', 'N/A'),
                    'Session Duration': permission_set.get('SessionDuration', 'N/A'),
                    'Relay State': permission_set.get('RelayState', 'N/A'),
                    'Managed Policies': managed_policies,
                    'Has Inline Policy': UNREADABLE if inline_policy is None else ('Yes' if inline_policy else 'No'),
                    'Account Assignments': assignments_count,
                    'Created Date': permission_set.get('CreatedDate', 'N/A'),
                    'Tags': get_permission_set_tags(sso_admin_client, instance_arn, permission_set_arn)
                }

                permission_sets_data.append(permission_set_info)

            except Exception as e:
                skipped += 1
                utils.log_error(f"Skipping permission set '{permission_set_arn}' due to a processing error", e)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_permission_sets} permission set(s) were skipped due to processing errors "
            "(see log above); the remaining permission sets were still collected."
        )

    return permission_sets_data


# ---------------------------------------------------------------------------
# Comprehensive collection functions (from iam_identity_center_comprehensive_export.py)
# ---------------------------------------------------------------------------

def _build_comprehensive_user_row(identitystore_client, sso_admin_client, identity_store_id, instance_arn, user):
    """
    Build the export row for a single Identity Center user (comprehensive export).

    Extracted so per-user processing can be wrapped in try/except by the
    caller: a malformed user record must not sink the whole account's
    collection. UserId is read via .get() and validated explicitly — the
    group/account/application lookups all require it.

    Raises:
        ValueError: If the user record is missing UserId.
    """
    user_id = user.get('UserId')
    if not user_id:
        raise ValueError(f"Identity Center user record missing UserId: {user}")

    group_memberships = get_user_group_memberships(identitystore_client, identity_store_id, user_id)
    account_assignments = get_user_account_assignments(sso_admin_client, instance_arn, user_id)
    application_assignments = get_user_application_assignments(sso_admin_client, instance_arn, user_id)

    addresses = user.get('Addresses', [])
    phone_numbers = user.get('PhoneNumbers', [])

    primary_address = 'N/A'
    if addresses:
        primary_addr = next((addr for addr in addresses if addr.get('Primary', False)), addresses[0])
        if primary_addr:
            addr_parts = []
            if primary_addr.get('StreetAddress'):
                addr_parts.append(primary_addr['StreetAddress'])
            if primary_addr.get('Locality'):
                addr_parts.append(primary_addr['Locality'])
            if primary_addr.get('Region'):
                addr_parts.append(primary_addr['Region'])
            if primary_addr.get('PostalCode'):
                addr_parts.append(primary_addr['PostalCode'])
            primary_address = ', '.join(addr_parts)

    primary_phone = 'N/A'
    if phone_numbers:
        primary_ph = next((phone for phone in phone_numbers if phone.get('Primary', False)), phone_numbers[0])
        if primary_ph:
            primary_phone = primary_ph.get('Value', 'N/A')

    return {
        'User ID': user_id,
        'User Name': user.get('UserName', 'N/A'),
        'Display Name': user.get('DisplayName', 'N/A'),
        'Nick Name': user.get('NickName', 'N/A'),
        'Profile URL': user.get('ProfileUrl', 'N/A'),
        'Given Name': user.get('Name', {}).get('GivenName', 'N/A'),
        'Middle Name': user.get('Name', {}).get('MiddleName', 'N/A'),
        'Family Name': user.get('Name', {}).get('FamilyName', 'N/A'),
        'Formatted Name': user.get('Name', {}).get('Formatted', 'N/A'),
        'Honorific Prefix': user.get('Name', {}).get('HonorificPrefix', 'N/A'),
        'Honorific Suffix': user.get('Name', {}).get('HonorificSuffix', 'N/A'),
        'Email': get_user_email(user),
        'Email Verified': 'Yes' if get_user_email_verified(user) else 'No',
        'Primary Phone': primary_phone,
        'Primary Address': primary_address[:200],
        'User Type': user.get('UserType', 'N/A'),
        'Title': user.get('Title', 'N/A'),
        'Preferred Language': user.get('PreferredLanguage', 'N/A'),
        'Locale': user.get('Locale', 'N/A'),
        'Timezone': user.get('Timezone', 'N/A'),
        'Status': _user_status(user),
        'External ID': get_user_external_id(user),
        'Groups': group_memberships,
        'AWS Accounts': account_assignments,
        'Applications': application_assignments,
        'Group Count': len(group_memberships.split(', ')) if group_memberships != 'None' else 0,
        'Account Assignment Count': _count_items(account_assignments),
        'Application Assignment Count': _count_items(application_assignments),
        'Created Date': user.get('Meta', {}).get('Created', 'N/A'),
        'Last Modified': user.get('Meta', {}).get('LastModified', 'N/A'),
        'Resource Type': user.get('Meta', {}).get('ResourceType', 'N/A')
    }


def collect_comprehensive_users(identity_store_id, instance_arn):
    """
    Collect comprehensive IAM Identity Center user information.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    users. Account-scope API failures are allowed to raise so the caller can
    record this scope as FAILED. Per-user errors are contained internally
    (logged and skipped) via _build_comprehensive_user_row.

    Args:
        identity_store_id: The Identity Store ID
        instance_arn: IAM Identity Center instance ARN

    Returns:
        list: List of comprehensive user information dictionaries

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not identity_store_id:
        return []

    users_data = []
    home_region = _identity_center_region()
    identitystore_client = utils.get_boto3_client('identitystore', region_name=home_region)
    sso_admin_client = utils.get_boto3_client('sso-admin', region_name=home_region)

    paginator = identitystore_client.get_paginator('list_users')

    total_users = 0
    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        total_users += len(page.get('Users', []))

    if total_users > 0:
        utils.log_info(f"Found {total_users} Identity Center users to process")

    paginator = identitystore_client.get_paginator('list_users')
    processed = 0
    skipped = 0

    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        users = page.get('Users', [])

        for user in users:
            processed += 1
            progress = (processed / total_users) * 100 if total_users > 0 else 0
            user_name = user.get('UserName', 'Unknown')

            utils.log_info(f"[{progress:.1f}%] Processing user {processed}/{total_users}: {user_name}")

            try:
                user_info = _build_comprehensive_user_row(
                    identitystore_client, sso_admin_client, identity_store_id, instance_arn, user
                )
            except Exception as e:
                skipped += 1
                utils.log_error(
                    f"Skipping Identity Center user '{user.get('UserId', user_name)}' due to a processing error", e
                )
                continue

            users_data.append(user_info)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_users} Identity Center user(s) were skipped due to processing errors "
            "(see log above); the remaining users were still collected."
        )

    return users_data


@utils.aws_error_handler("Getting group member details", default_return='Unknown')
def get_group_member_details(identitystore_client, identity_store_id, group_id):
    """Get detailed member information for a group (comprehensive version)."""
    paginator = identitystore_client.get_paginator('list_group_memberships')
    member_names = []

    for page in paginator.paginate(
        IdentityStoreId=identity_store_id,
        GroupId=group_id
    ):
        for membership in page.get('GroupMemberships', []):
            member_id = membership['MemberId']

            if 'UserId' in member_id:
                try:
                    user_response = identitystore_client.describe_user(
                        IdentityStoreId=identity_store_id,
                        UserId=member_id['UserId']
                    )
                    user_name = user_response.get('UserName', member_id['UserId'])
                    member_names.append(f"User: {user_name}")
                except Exception:
                    member_names.append(f"User: {member_id['UserId']}")

    return ', '.join(member_names) if member_names else 'No Members'


@utils.aws_error_handler("Getting group account assignments", default_return='Unreadable')
def get_group_account_assignments(sso_admin_client, instance_arn, group_id):
    """Get AWS account assignments for a group.

    The earlier version called ListAccountAssignments without AccountId (always
    rejected, then swallowed) and read a TargetId field the API does not return,
    so every group showed 'None' (#325).
    """
    return get_user_account_assignments_for(sso_admin_client, instance_arn, group_id, 'GROUP')


def _build_comprehensive_group_row(identitystore_client, sso_admin_client, identity_store_id, instance_arn, group):
    """
    Build the export row for a single Identity Center group (comprehensive export).

    Extracted so per-group processing can be wrapped in try/except by the
    caller: a malformed group record must not sink the whole account's
    collection.

    Raises:
        ValueError: If the group record is missing GroupId.
    """
    group_id = group.get('GroupId')
    if not group_id:
        raise ValueError(f"Identity Center group record missing GroupId: {group}")

    member_count = get_group_member_count(identitystore_client, identity_store_id, group_id)
    member_details = get_group_member_details(identitystore_client, identity_store_id, group_id)
    account_assignments = get_group_account_assignments(sso_admin_client, instance_arn, group_id)

    return {
        'Group ID': group_id,
        'Group Name': group.get('DisplayName', 'N/A'),
        'Description': group.get('Description', 'N/A'),
        'External ID': get_group_external_id(group),
        'Member Count': member_count,
        'Member Details': member_details[:500],
        'Account Assignments': account_assignments,
        'Assignment Count': _count_items(account_assignments),
        'Created Date': group.get('Meta', {}).get('Created', 'N/A'),
        'Last Modified': group.get('Meta', {}).get('LastModified', 'N/A'),
        'Resource Type': group.get('Meta', {}).get('ResourceType', 'N/A')
    }


def collect_comprehensive_groups(identity_store_id, instance_arn):
    """
    Collect comprehensive IAM Identity Center group information.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    groups. Account-scope API failures are allowed to raise so the caller can
    record this scope as FAILED. Per-group errors are contained internally
    (logged and skipped) via _build_comprehensive_group_row.

    Args:
        identity_store_id: The Identity Store ID
        instance_arn: IAM Identity Center instance ARN

    Returns:
        list: List of comprehensive group information dictionaries

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not identity_store_id:
        return []

    groups_data = []
    home_region = _identity_center_region()
    identitystore_client = utils.get_boto3_client('identitystore', region_name=home_region)
    sso_admin_client = utils.get_boto3_client('sso-admin', region_name=home_region)

    paginator = identitystore_client.get_paginator('list_groups')

    total_groups = 0
    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        total_groups += len(page.get('Groups', []))

    if total_groups > 0:
        utils.log_info(f"Found {total_groups} Identity Center groups to process")

    paginator = identitystore_client.get_paginator('list_groups')
    processed = 0
    skipped = 0

    for page in paginator.paginate(IdentityStoreId=identity_store_id):
        groups = page.get('Groups', [])

        for group in groups:
            processed += 1
            progress = (processed / total_groups) * 100 if total_groups > 0 else 0
            group_name = group.get('DisplayName', 'Unknown')

            utils.log_info(f"[{progress:.1f}%] Processing group {processed}/{total_groups}: {group_name}")

            try:
                group_info = _build_comprehensive_group_row(
                    identitystore_client, sso_admin_client, identity_store_id, instance_arn, group
                )
            except Exception as e:
                skipped += 1
                utils.log_error(
                    f"Skipping Identity Center group '{group.get('GroupId', group_name)}' due to a processing error", e
                )
                continue

            groups_data.append(group_info)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_groups} Identity Center group(s) were skipped due to processing errors "
            "(see log above); the remaining groups were still collected."
        )

    return groups_data


# ---------------------------------------------------------------------------
# Comprehensive permission set collection helpers
# ---------------------------------------------------------------------------

def get_permission_set_managed_policies_detailed(sso_admin_client, instance_arn, permission_set_arn):
    """Get detailed managed policies information for a permission set."""
    try:
        paginator = sso_admin_client.get_paginator('list_managed_policies_in_permission_set')
        policies = []
        aws_managed = []
        customer_managed = []

        for page in paginator.paginate(
            InstanceArn=instance_arn,
            PermissionSetArn=permission_set_arn
        ):
            for policy in page.get('AttachedManagedPolicies', []):
                policy_name = policy.get('Name', policy.get('Arn', 'Unknown'))
                policy_arn = policy.get('Arn', '')

                policies.append(policy_name)

                if 'aws:policy/' in policy_arn:
                    aws_managed.append(policy_name)
                else:
                    customer_managed.append(policy_name)

        return {
            'count': len(policies),
            'names': ', '.join(policies),
            'aws_managed': ', '.join(aws_managed),
            'customer_managed': ', '.join(customer_managed)
        }

    except Exception:
        return {
            'count': 0,
            'names': 'Unknown',
            'aws_managed': 'Unknown',
            'customer_managed': 'Unknown'
        }


@utils.aws_error_handler("Getting permission set inline policy (detailed)", default_return={'exists': UNREADABLE, 'size': UNREADABLE, 'summary': UNREADABLE})
def get_permission_set_inline_policy_detailed(sso_admin_client, instance_arn, permission_set_arn):
    """Get detailed inline policy information for a permission set."""
    try:
        response = sso_admin_client.get_inline_policy_for_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=permission_set_arn
        )
        inline_policy = response.get('InlinePolicy', '')

        if inline_policy:
            try:
                policy_doc = json.loads(inline_policy)
                statements = policy_doc.get('Statement', [])
                if not isinstance(statements, list):
                    statements = [statements]

                statement_count = len(statements)
                actions = []
                resources = []

                for stmt in statements:
                    stmt_actions = stmt.get('Action', [])
                    if isinstance(stmt_actions, str):
                        stmt_actions = [stmt_actions]
                    actions.extend(stmt_actions)

                    stmt_resources = stmt.get('Resource', [])
                    if isinstance(stmt_resources, str):
                        stmt_resources = [stmt_resources]
                    resources.extend(stmt_resources)

                summary = f"Statements: {statement_count}, Actions: {len(set(actions))}, Resources: {len(set(resources))}"

                return {
                    'exists': True,
                    'size': len(inline_policy),
                    'summary': summary
                }
            except json.JSONDecodeError:
                return {
                    'exists': True,
                    'size': len(inline_policy),
                    'summary': f"Policy size: {len(inline_policy)} characters"
                }
        else:
            return {
                'exists': False,
                'size': 0,
                'summary': 'No inline policy'
            }

    except ClientError as e:
        if e.response['Error']['Code'] == 'ResourceNotFoundException':
            return {
                'exists': False,
                'size': 0,
                'summary': 'No inline policy'
            }
        raise


@utils.aws_error_handler("Getting permission set permissions boundary", default_return='Unknown')
def get_permission_set_permissions_boundary(sso_admin_client, instance_arn, permission_set_arn):
    """Get permissions boundary for a permission set."""
    try:
        response = sso_admin_client.get_permissions_boundary_for_permission_set(
            InstanceArn=instance_arn,
            PermissionSetArn=permission_set_arn
        )

        boundary = response.get('PermissionsBoundary', {})
        if boundary:
            boundary_type = boundary.get('ManagedPolicyArn')
            if boundary_type:
                return f"Managed Policy: {boundary_type}"
            else:
                return 'Configured (Unknown Type)'
        else:
            return 'Not Set'

    except ClientError as e:
        if e.response['Error']['Code'] == 'ResourceNotFoundException':
            return 'Not Set'
        raise


def get_permission_set_assignments_detailed(sso_admin_client, instance_arn, permission_set_arn):
    """Get detailed assignment information for a permission set.

    A failed lookup returns Unreadable markers, never zero counts (#325, X-H02).
    """
    try:
        raw = list_permission_set_assignments(sso_admin_client, instance_arn, permission_set_arn)
    except Exception as e:
        utils.record_collection_failure(
            f"sso-admin:ListAccountAssignments ({permission_set_arn.split('/')[-1]})", str(e)
        )
        return {
            'total_assignments': UNREADABLE,
            'user_assignments': UNREADABLE,
            'group_assignments': UNREADABLE,
            'details': UNREADABLE,
        }

    assignments = []
    user_count = 0
    group_count = 0
    for assignment in raw:
        principal_type = assignment.get('PrincipalType')
        principal_id = assignment.get('PrincipalId')
        account_id = assignment.get('AccountId')

        if principal_type == 'USER':
            user_count += 1
        elif principal_type == 'GROUP':
            group_count += 1

        assignments.append(f"{principal_type}: {principal_id} -> Account: {account_id}")

    assignment_details = '; '.join(assignments[:10])
    if len(assignments) > 10:
        assignment_details += f" (and {len(assignments) - 10} more)"

    return {
        'total_assignments': len(assignments),
        'user_assignments': user_count,
        'group_assignments': group_count,
        'details': assignment_details,
    }


def parse_duration_to_hours(duration):
    """Parse ISO 8601 duration to hours."""
    try:
        if duration.startswith('PT') and duration.endswith('H'):
            hours_str = duration[2:-1]
            return float(hours_str)
        elif duration.startswith('PT') and 'M' in duration:
            minutes_str = duration[2:duration.find('M')]
            return float(minutes_str) / 60
        else:
            return 'N/A'
    except Exception:
        return 'N/A'


def get_average_session_duration(permission_sets_data):
    """Calculate average session duration across permission sets."""
    try:
        durations = []
        for ps in permission_sets_data:
            duration = ps.get('Session Duration (Hours)')
            if isinstance(duration, (int, float)) and duration > 0:
                durations.append(duration)

        if durations:
            return round(sum(durations) / len(durations), 2)
        else:
            return 'N/A'
    except Exception:
        return 'N/A'


def collect_comprehensive_permission_sets(instance_arn):
    """
    Collect comprehensive IAM Identity Center permission set information.

    Not wrapped in ``aws_error_handler``: a swallowed error here would return
    an empty list indistinguishable from an account genuinely having zero
    permission sets. Account-scope API failures (listing, pagination) are
    allowed to raise so the caller can record this scope as FAILED. Per-item
    errors (a single permission set failing to describe) are contained
    internally (logged and skipped) below.

    Args:
        instance_arn: IAM Identity Center instance ARN

    Returns:
        list: List of comprehensive permission set information dictionaries

    Raises:
        Exception: Any AWS/pagination error for this scope.
    """
    if not instance_arn:
        return []

    permission_sets_data = []
    home_region = _identity_center_region()
    sso_admin_client = utils.get_boto3_client('sso-admin', region_name=home_region)

    paginator = sso_admin_client.get_paginator('list_permission_sets')

    total_permission_sets = 0
    for page in paginator.paginate(InstanceArn=instance_arn):
        total_permission_sets += len(page.get('PermissionSets', []))

    if total_permission_sets > 0:
        utils.log_info(f"Found {total_permission_sets} permission sets to process")

    paginator = sso_admin_client.get_paginator('list_permission_sets')
    processed = 0
    skipped = 0

    for page in paginator.paginate(InstanceArn=instance_arn):
        permission_sets = page.get('PermissionSets', [])

        for permission_set_arn in permission_sets:
            processed += 1
            progress = (processed / total_permission_sets) * 100 if total_permission_sets > 0 else 0

            utils.log_info(f"[{progress:.1f}%] Processing permission set {processed}/{total_permission_sets}")

            try:
                ps_response = sso_admin_client.describe_permission_set(
                    InstanceArn=instance_arn,
                    PermissionSetArn=permission_set_arn
                )

                permission_set = ps_response.get('PermissionSet', {})

                managed_policies = get_permission_set_managed_policies_detailed(sso_admin_client, instance_arn, permission_set_arn)
                inline_policy = get_permission_set_inline_policy_detailed(sso_admin_client, instance_arn, permission_set_arn)
                permissions_boundary = get_permission_set_permissions_boundary(sso_admin_client, instance_arn, permission_set_arn)
                assignments_details = get_permission_set_assignments_detailed(sso_admin_client, instance_arn, permission_set_arn)
                tags = get_permission_set_tags(sso_admin_client, instance_arn, permission_set_arn)

                session_duration = permission_set.get('SessionDuration', 'PT1H')
                session_hours = parse_duration_to_hours(session_duration)

                permission_set_info = {
                    'Permission Set ARN': permission_set_arn,
                    'Name': permission_set.get('Name', 'N/A'),
                    'Description': permission_set.get('Description', 'N/A'),
                    'Session Duration': session_duration,
                    'Session Duration (Hours)': session_hours,
                    'Relay State': permission_set.get('RelayState', 'N/A'),
                    'Managed Policies Count': managed_policies['count'],
                    'Managed Policies': managed_policies['names'][:500],
                    'AWS Managed Policies': managed_policies['aws_managed'][:300],
                    'Customer Managed Policies': managed_policies['customer_managed'][:300],
                    'Has Inline Policy': (
                        UNREADABLE if inline_policy['exists'] == UNREADABLE
                        else ('Yes' if inline_policy['exists'] else 'No')
                    ),
                    'Inline Policy Size (Chars)': inline_policy['size'],
                    'Inline Policy Summary': inline_policy['summary'][:200],
                    'Permissions Boundary': permissions_boundary,
                    'Total Account Assignments': assignments_details['total_assignments'],
                    'User Assignments': assignments_details['user_assignments'],
                    'Group Assignments': assignments_details['group_assignments'],
                    'Assignment Details': assignments_details['details'][:500],
                    'Created Date': permission_set.get('CreatedDate', 'N/A'),
                    'Tags': tags[:300]
                }

                permission_sets_data.append(permission_set_info)

            except Exception as e:
                skipped += 1
                utils.log_error(f"Skipping permission set '{permission_set_arn}' due to a processing error", e)

    if skipped:
        utils.log_warning(
            f"{skipped} of {total_permission_sets} permission set(s) were skipped due to processing errors "
            "(see log above); the remaining permission sets were still collected."
        )

    return permission_sets_data


# ---------------------------------------------------------------------------
# Export functions (private, prefixed with _)
# ---------------------------------------------------------------------------

def _export_users_to_excel(users_data, account_id, account_name):
    """
    Export Identity Center users data to Excel file.

    Args:
        users_data: List of user information dictionaries
        account_id: AWS account ID
        account_name: AWS account name

    Returns:
        str: Filename of exported file or None if failed
    """
    if not users_data:
        utils.log_warning("No Identity Center users data to export.")
        return None

    try:
        import pandas as pd

        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        filename = utils.create_export_filename(account_name, "iam-identity-center-users", "", current_date)

        users_df = pd.DataFrame(users_data)
        users_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(users_df))

        total_users = len(users_data)
        active_users = _status_count(users_data, 'Active')
        inactive_users = _status_count(users_data, 'Inactive')
        users_with_groups = len([u for u in users_data if u.get('Groups', 'None') not in ('None', 'Unreadable')])
        users_with_accounts = len([u for u in users_data if u.get('AWS Accounts', 'None') not in ['None', 'Unknown', 'Unreadable']])

        summary_data = {
            'Metric': [
                'Total Users',
                'Active Users',
                'Inactive Users',
                'Users with Group Memberships',
                'Users with AWS Account Assignments',
            ],
            'Count': [
                total_users,
                active_users,
                inactive_users,
                users_with_groups,
                users_with_accounts,
            ]
        }

        summary_df = pd.DataFrame(summary_data)
        summary_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(summary_df))

        data_frames = {
            'Users Summary': summary_df,
            'Identity Center Users': users_df,
        }

        output_path = utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(_with_instances_sheet(data_frames), _identity_center_notes()), filename
        )

        if output_path:
            utils.log_success("AWS IAM Identity Center users exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains {total_users} users ({active_users} active, {inactive_users} inactive)")
            return str(output_path)
        else:
            utils.log_error("Error exporting to Excel. Please check the logs.")
            return None

    except Exception as e:
        utils.log_error("Error exporting to Excel", e)
        return None


def _export_combined_to_excel(users_data, groups_data, permission_sets_data, account_id, account_name):
    """
    Export combined Identity Center data (users, groups, permission sets) to Excel.

    Args:
        users_data: List of user information dictionaries
        groups_data: List of group information dictionaries
        permission_sets_data: List of permission set information dictionaries
        account_id: AWS account ID
        account_name: AWS account name

    Returns:
        str: Filename of exported file or None if failed
    """
    if not users_data and not groups_data and not permission_sets_data:
        utils.log_warning("No Identity Center data to export.")
        return None

    try:
        import pandas as pd

        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        filename = utils.create_export_filename(account_name, "iam-identity-center", "", current_date)

        data_frames = {}

        if users_data:
            users_df = pd.DataFrame(users_data)
            users_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(users_df))
            data_frames['Identity Center Users'] = users_df

        if groups_data:
            groups_df = pd.DataFrame(groups_data)
            groups_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(groups_df))
            data_frames['Identity Center Groups'] = groups_df

        if permission_sets_data:
            permission_sets_df = pd.DataFrame(permission_sets_data)
            permission_sets_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(permission_sets_df))
            data_frames['Permission Sets'] = permission_sets_df

        summary_data = {
            'Metric': [
                'Total Users',
                'Active Users',
                'Inactive Users',
                'Total Groups',
                'Total Permission Sets',
                'Users with Groups',
                'Users with AWS Account Assignments',
                'Users with Application Assignments',
                'Permission Sets with Managed Policies',
                'Permission Sets with Inline Policies'
            ],
            'Count': [
                len(users_data),
                _status_count(users_data, 'Active'),
                _status_count(users_data, 'Inactive'),
                len(groups_data),
                len(permission_sets_data),
                len([u for u in users_data if u.get('Groups', 'None') not in ('None', 'Unreadable')]),
                len([u for u in users_data if u.get('AWS Accounts', 'None') not in ['None', 'Unknown', 'Unreadable']]),
                len([u for u in users_data if u.get('Applications', 'None') not in ['None', 'Unknown', 'Service Not Available']]),
                len([p for p in permission_sets_data if p.get('Managed Policies', 'None') != 'None']),
                len([p for p in permission_sets_data if p.get('Has Inline Policy') == 'Yes'])
            ]
        }

        summary_df = pd.DataFrame(summary_data)
        data_frames['Summary'] = summary_df

        output_path = utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(_with_instances_sheet(data_frames), _identity_center_notes()), filename
        )

        if output_path:
            utils.log_success("AWS IAM Identity Center data exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains {len(users_data)} users, {len(groups_data)} groups, and {len(permission_sets_data)} permission sets")
            return str(output_path)
        else:
            utils.log_error("Error exporting to Excel. Please check the logs.")
            return None

    except Exception as e:
        utils.log_error("Error exporting to Excel", e)
        return None


def _export_groups_to_excel(groups_data, account_id, account_name):
    """
    Export Identity Center groups data to Excel file.

    Args:
        groups_data: List of group information dictionaries
        account_id: AWS account ID
        account_name: AWS account name

    Returns:
        str: Filename of exported file or None if failed
    """
    if not groups_data:
        utils.log_warning("No Identity Center groups data to export.")
        return None

    try:
        import pandas as pd

        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        filename = utils.create_export_filename(account_name, "iam-identity-center-groups", "", current_date)

        groups_df = pd.DataFrame(groups_data)
        groups_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(groups_df))

        total_groups = len(groups_data)
        total_members = sum(group.get('Total Members', 0) for group in groups_data)
        groups_with_users = len([g for g in groups_data if g.get('User Members', 0) > 0])
        groups_with_nested_groups = len([g for g in groups_data if g.get('Group Members', 0) > 0])
        groups_with_external_ids = len([g for g in groups_data if g.get('External ID', 'N/A') != 'N/A'])

        summary_data = {
            'Metric': [
                'Total Groups',
                'Total Members (All Types)',
                'Groups with User Members',
                'Groups with Nested Groups',
                'Groups with External IDs',
                'Empty Groups',
                'Largest Group Size',
                'Average Group Size'
            ],
            'Count': [
                total_groups,
                total_members,
                groups_with_users,
                groups_with_nested_groups,
                groups_with_external_ids,
                len([g for g in groups_data if g.get('Total Members', 0) == 0]),
                max([g.get('Total Members', 0) for g in groups_data]) if groups_data else 0,
                round(total_members / total_groups, 2) if total_groups > 0 else 0
            ]
        }

        summary_df = pd.DataFrame(summary_data)
        summary_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(summary_df))

        data_frames = {
            'Groups Summary': summary_df,
            'Groups Details': groups_df
        }

        output_path = utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(_with_instances_sheet(data_frames), _identity_center_notes()), filename
        )

        if output_path:
            utils.log_success("AWS IAM Identity Center groups data exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains {total_groups} groups with {total_members} total members")
            return str(output_path)
        else:
            utils.log_error("Error exporting to Excel. Please check the logs.")
            return None

    except Exception as e:
        utils.log_error("Error exporting to Excel", e)
        return None


def _export_permission_sets_to_excel(permission_sets_data, account_id, account_name):
    """
    Export Identity Center permission sets data to Excel file.

    Args:
        permission_sets_data: List of permission set information dictionaries
        account_id: AWS account ID
        account_name: AWS account name

    Returns:
        str: Filename of exported file or None if failed
    """
    if not permission_sets_data:
        utils.log_warning("No Identity Center permission sets data to export.")
        return None

    try:
        import pandas as pd

        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        filename = utils.create_export_filename(account_name, "iam-identity-center-permission-sets", "", current_date)

        ps_df = pd.DataFrame(permission_sets_data)
        ps_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(ps_df))

        total_ps = len(permission_sets_data)
        ps_with_managed = len([p for p in permission_sets_data if p.get('Managed Policies', 'None') != 'None'])
        ps_with_inline = len([p for p in permission_sets_data if p.get('Has Inline Policy') == 'Yes'])
        total_assignments = sum(_n(p.get('Account Assignments', 0)) for p in permission_sets_data)

        summary_data = {
            'Metric': [
                'Total Permission Sets',
                'With Managed Policies',
                'With Inline Policies',
                'Total Account Assignments'
            ],
            'Count': [
                total_ps,
                ps_with_managed,
                ps_with_inline,
                total_assignments
            ]
        }

        summary_df = pd.DataFrame(summary_data)
        summary_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(summary_df))

        data_frames = {
            'Permission Sets': ps_df,
            'Summary': summary_df
        }

        output_path = utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(_with_instances_sheet(data_frames), _identity_center_notes()), filename
        )

        if output_path:
            utils.log_success("AWS IAM Identity Center permission sets exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains {total_ps} permission sets")
            return str(output_path)
        else:
            utils.log_error("Error exporting to Excel. Please check the logs.")
            return None

    except Exception as e:
        utils.log_error("Error exporting to Excel", e)
        return None


def _export_comprehensive_to_excel(users_data, groups_data, permission_sets_data, account_id, account_name):
    """
    Export comprehensive IAM Identity Center data to Excel.

    Args:
        users_data: List of comprehensive user information dictionaries
        groups_data: List of comprehensive group information dictionaries
        permission_sets_data: List of comprehensive permission set information dictionaries
        account_id: AWS account ID
        account_name: AWS account name

    Returns:
        str: Filename of exported file or None if failed
    """
    if not users_data and not groups_data and not permission_sets_data:
        utils.log_warning("No IAM Identity Center data to export.")
        return None

    try:
        import pandas as pd

        current_date = datetime.datetime.now().strftime("%m.%d.%Y")
        filename = utils.create_export_filename(account_name, "iam-identity-center-comprehensive", "", current_date)

        data_frames = {}

        if users_data:
            users_df = pd.DataFrame(users_data)
            users_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(users_df))
            data_frames['Users'] = users_df

        if groups_data:
            groups_df = pd.DataFrame(groups_data)
            groups_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(groups_df))
            data_frames['Groups'] = groups_df

        if permission_sets_data:
            permission_sets_df = pd.DataFrame(permission_sets_data)
            permission_sets_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(permission_sets_df))
            data_frames['Permission Sets'] = permission_sets_df

        summary_data = {
            'Category': [
                'Total Users',
                'Active Users',
                'Inactive Users',
                'Users with Groups',
                'Users with Account Access',
                'Users with Application Access',
                'Total Groups',
                'Groups with Members',
                'Groups with Account Assignments',
                'Total Permission Sets',
                'Permission Sets with Managed Policies',
                'Permission Sets with Inline Policies',
                'Permission Sets with Permissions Boundaries',
                'Average Session Duration (Hours)',
                'Total Account Assignments',
                'User-Based Assignments',
                'Group-Based Assignments'
            ],
            'Count': [
                len(users_data),
                _status_count(users_data, 'Active'),
                _status_count(users_data, 'Inactive'),
                len([u for u in users_data if u.get('Group Count', 0) > 0]),
                len([u for u in users_data if _n(u.get('Account Assignment Count', 0)) > 0]),
                len([u for u in users_data if _n(u.get('Application Assignment Count', 0)) > 0]),
                len(groups_data),
                len([g for g in groups_data if _n(g.get('Member Count', 0)) > 0]),
                len([g for g in groups_data if _n(g.get('Assignment Count', 0)) > 0]),
                len(permission_sets_data),
                len([p for p in permission_sets_data if p.get('Managed Policies Count', 0) > 0]),
                len([p for p in permission_sets_data if p.get('Has Inline Policy') == 'Yes']),
                len([p for p in permission_sets_data if p.get('Permissions Boundary', 'Not Set') != 'Not Set']),
                get_average_session_duration(permission_sets_data),
                sum([p.get('Total Account Assignments', 0) for p in permission_sets_data]),
                sum([p.get('User Assignments', 0) for p in permission_sets_data]),
                sum([p.get('Group Assignments', 0) for p in permission_sets_data])
            ]
        }

        summary_df = pd.DataFrame(summary_data)
        summary_df = utils.sanitize_for_export(utils.prepare_dataframe_for_export(summary_df))
        data_frames['Summary'] = summary_df

        output_path = utils.save_multiple_dataframes_to_excel(
            utils.with_coverage_notes(_with_instances_sheet(data_frames), _identity_center_notes()), filename
        )

        if output_path:
            utils.log_success("AWS IAM Identity Center comprehensive data exported successfully!")
            utils.log_success(f"File location: {output_path}")
            utils.log_info(f"Export contains {len(users_data)} users, {len(groups_data)} groups, and {len(permission_sets_data)} permission sets")
            return str(output_path)
        else:
            utils.log_error("Error exporting to Excel. Please check the logs.")
            return None

    except Exception as e:
        utils.log_error("Error exporting to Excel", e)
        return None


# ---------------------------------------------------------------------------
# Run functions
# ---------------------------------------------------------------------------

def _report_and_exit_if_failed(account_name, resource_type, failed_scopes):
    """
    If any account-scope collector failed, write a failure marker and exit(1).

    Shared by all _run_*_export functions so a failed collection is never
    silently indistinguishable from a genuinely empty (or not-enabled)
    account. Does nothing if failed_scopes is empty.
    """
    if not failed_scopes:
        return
    utils.report_collection_failures(account_name, resource_type, failed_scopes)
    print(
        "\nERROR: IAM Identity Center export completed with failures — data is incomplete. "
        f"See the *-{resource_type}-FAILED-*.txt marker in the output directory."
    )
    sys.exit(1)


def _run_users_export(account_id, account_name):
    """Collect Identity Center users from every instance; export users-only workbook."""
    failed_scopes = []
    resource_type = "iam-identity-center-users"

    instances = _discover_for_run(failed_scopes)

    users_data = []
    if instances:
        utils.log_info("Collecting Identity Center users...")
        users_data = _collect_per_instance(
            instances, "Identity Center Users",
            lambda i: collect_identity_center_users(i['IdentityStoreId'], i['InstanceArn']),
            failed_scopes,
        )
    elif not failed_scopes:
        utils.log_warning("IAM Identity Center is not enabled/configured in this account. Nothing to export.")

    if users_data:
        _export_users_to_excel(users_data, account_id, account_name)
    elif not failed_scopes:
        utils.log_warning("No Identity Center users collected.")

    _report_and_exit_if_failed(account_name, resource_type, failed_scopes)


def _run_combined_export(account_id, account_name):
    """Collect users, groups and permission sets from every instance; export combined workbook."""
    failed_scopes = []
    resource_type = "iam-identity-center"

    instances = _discover_for_run(failed_scopes)

    users_data, groups_data, permission_sets_data = [], [], []

    if instances:
        utils.log_info("Collecting Identity Center users...")
        users_data = _collect_per_instance(
            instances, "Identity Center Users",
            lambda i: collect_identity_center_users(i['IdentityStoreId'], i['InstanceArn']),
            failed_scopes,
        )

        utils.log_info("Collecting Identity Center groups...")
        groups_data = _collect_per_instance(
            instances, "Identity Center Groups",
            lambda i: collect_identity_center_groups(i['IdentityStoreId']),
            failed_scopes,
        )

        utils.log_info("Collecting permission sets...")
        permission_sets_data = _collect_per_instance(
            instances, "Identity Center Permission Sets",
            lambda i: collect_permission_sets(i['InstanceArn']),
            failed_scopes,
        )
    elif not failed_scopes:
        utils.log_warning("IAM Identity Center is not enabled/configured in this account. Nothing to export.")

    if users_data or groups_data or permission_sets_data:
        _export_combined_to_excel(users_data, groups_data, permission_sets_data, account_id, account_name)
    elif not failed_scopes:
        utils.log_warning("No Identity Center data collected.")

    _report_and_exit_if_failed(account_name, resource_type, failed_scopes)


def _run_groups_export(account_id, account_name):
    """Collect groups (with member details) from every instance; export groups workbook."""
    failed_scopes = []
    resource_type = "iam-identity-center-groups"

    instances = _discover_for_run(failed_scopes)

    groups_data = []
    if instances:
        utils.log_info("Collecting Identity Center groups (detailed)...")
        groups_data = _collect_per_instance(
            instances, "Identity Center Groups",
            lambda i: collect_identity_center_groups_detailed(i['IdentityStoreId']),
            failed_scopes,
        )
    elif not failed_scopes:
        utils.log_warning("IAM Identity Center is not enabled/configured in this account. Nothing to export.")

    if groups_data:
        _export_groups_to_excel(groups_data, account_id, account_name)
    elif not failed_scopes:
        utils.log_warning("No Identity Center groups collected.")

    _report_and_exit_if_failed(account_name, resource_type, failed_scopes)


def _run_permission_sets_export(account_id, account_name):
    """Collect permission sets from every instance; export permission sets workbook."""
    failed_scopes = []
    resource_type = "iam-identity-center-permission-sets"

    instances = _discover_for_run(failed_scopes)

    permission_sets_data = []
    if instances:
        utils.log_info("Collecting permission sets...")
        permission_sets_data = _collect_per_instance(
            instances, "Identity Center Permission Sets",
            lambda i: collect_permission_sets(i['InstanceArn']),
            failed_scopes,
        )
    elif not failed_scopes:
        utils.log_warning("IAM Identity Center is not enabled/configured in this account. Nothing to export.")

    if permission_sets_data:
        _export_permission_sets_to_excel(permission_sets_data, account_id, account_name)
    elif not failed_scopes:
        utils.log_warning("No permission sets collected.")

    _report_and_exit_if_failed(account_name, resource_type, failed_scopes)


def _run_comprehensive_export(account_id, account_name):
    """Collect all resources from every instance; export comprehensive workbook."""
    failed_scopes = []
    resource_type = "iam-identity-center-comprehensive"

    instances = _discover_for_run(failed_scopes)

    users_data, groups_data, permission_sets_data = [], [], []

    if instances:
        utils.log_info("Collecting comprehensive Identity Center users...")
        users_data = _collect_per_instance(
            instances, "Identity Center Users",
            lambda i: collect_comprehensive_users(i['IdentityStoreId'], i['InstanceArn']),
            failed_scopes,
        )

        utils.log_info("Collecting comprehensive Identity Center groups...")
        groups_data = _collect_per_instance(
            instances, "Identity Center Groups",
            lambda i: collect_comprehensive_groups(i['IdentityStoreId'], i['InstanceArn']),
            failed_scopes,
        )

        utils.log_info("Collecting comprehensive permission sets...")
        permission_sets_data = _collect_per_instance(
            instances, "Identity Center Permission Sets",
            lambda i: collect_comprehensive_permission_sets(i['InstanceArn']),
            failed_scopes,
        )
    elif not failed_scopes:
        utils.log_warning("IAM Identity Center is not enabled/configured in this account. Nothing to export.")

    if users_data or groups_data or permission_sets_data:
        _export_comprehensive_to_excel(users_data, groups_data, permission_sets_data, account_id, account_name)
    elif not failed_scopes:
        utils.log_warning("No Identity Center data collected.")

    _report_and_exit_if_failed(account_name, resource_type, failed_scopes)


# ---------------------------------------------------------------------------
# Main — state machine with b/x navigation (simpler: step 1 → confirm → execute)
# ---------------------------------------------------------------------------

def main():
    """Main function — state machine with b/x navigation and internal Identity Center menu."""
    try:
        if not utils.ensure_dependencies('pandas', 'openpyxl', 'boto3'):
            return

        utils.setup_logging("iam-identity-center-export")
        account_id, account_name = utils.print_script_banner("AWS IAM IDENTITY CENTER EXPORT")

        step = 1
        choice = None

        if utils.is_auto_run():
            # prompt_menu() answers 1 (Users only) when unattended, which would
            # silently drop groups and permission sets (#325, X-H04).
            choice = 4
            step = 3

        while True:
            if step == 1:
                try:
                    result = utils.prompt_menu(
                        "IAM IDENTITY CENTER EXPORT OPTIONS",
                        [
                            "Users",
                            "Groups",
                            "Permission Sets",
                            "All IAM Identity Center Resources (Users + Groups + Permission Sets)",
                        ],
                    )
                except utils.BackSignal:
                    sys.exit(10)
                except (utils.ExitToMainSignal, utils.QuitSignal):
                    sys.exit(11)
                choice = result
                step = 2

            elif step == 2:
                choice_labels = {
                    1: "Users",
                    2: "Groups (with member details)",
                    3: "Permission Sets",
                    4: "All IAM Identity Center Resources (Users + Groups + Permission Sets)",
                }
                msg = f"Ready to export: {choice_labels[choice]}."
                result = utils.prompt_confirmation(msg)
                if result == 'back':
                    step = 1
                    continue
                if result == 'exit':
                    sys.exit(11)
                step = 3

            elif step == 3:
                if choice == 1:
                    _run_users_export(account_id, account_name)
                elif choice == 2:
                    _run_groups_export(account_id, account_name)
                elif choice == 3:
                    _run_permission_sets_export(account_id, account_name)
                elif choice == 4:
                    _run_combined_export(account_id, account_name)

                print("\nScript execution completed.")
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
