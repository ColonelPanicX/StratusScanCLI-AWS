# StratusScan IAM Policies

This directory holds the IAM policies for StratusScan on AWS Commercial and GovCloud, and the table of
which exporter needs which permission.

**The policy files are generated, not hand-edited.** Every module that calls AWS declares the IAM actions
its calls need in a module-level `REQUIRED_ACTIONS` list (Issue #318). A test
(`tests/test_iam_actions_318.py`) scans each module's code for AWS calls and fails when a call's action is
missing from the list or a listed action is never called. `tools/build_policies.py` turns the lists into
the files below, and a second test fails when the committed files differ from what it generates.

```bash
python tools/build_policies.py --suggest   # after changing an exporter: what its list should say
python tools/build_policies.py --write     # regenerate everything in policies/
python tools/build_policies.py --check     # exit 1 if policies/ is stale (what the test asserts)
```

## Which exporter needs which action

**[EXPORTER-PERMISSIONS.md](EXPORTER-PERMISSIONS.md)** lists every exporter, every action it calls, and
whether the AWS managed policies `SecurityAudit`, `ViewOnlyAccess` and `ReadOnlyAccess` grant it. Its first
section lists the actions a role limited to `SecurityAudit` + `ViewOnlyAccess` is missing.
The managed-policy contents come from a dated snapshot of the AWS Managed Policy Reference
(`data/managed-policies.json`, with source URL and policy version); wildcards are matched with IAM rules,
not guessed.

## Policy Files

| File | Contents |
|---|---|
| `commercial-required-permissions-part1.json` ... `-part3.json` | Every action the core exporters call, for the `aws` partition. Create each part as its own customer managed policy and attach all of them. |
| `commercial-optional-permissions.json` | Paid, opt-in or support-plan-dependent services: Cost Explorer (billed per request), Budgets, Savings Plans, Reserved Instance utilization, Compute Optimizer, Cost Optimization Hub, Trusted Advisor, Health, ML/AI, CloudFront, Global Accelerator, Pinpoint, Marketplace. |
| `govcloud-required-permissions-part1.json` ... `-part3.json` | The same for `aws-us-gov`, without actions of services that have no GovCloud endpoint (`utils.GOVCLOUD_UNAVAILABLE_SERVICES`: Cost Explorer, Global Accelerator, Trusted Advisor, Cost Optimization Hub, App Runner, AppSync, CloudFront, Marketplace Agreement). |
| `govcloud-optional-permissions.json` | The GovCloud counterpart of the optional policy. |
| `commercial-required-permissions.json`, `govcloud-required-permissions.json` | The complete required list in one document, for review and diffing. **Too long to deploy**: IAM limits a managed policy to 6,144 characters, not counting white space ([IAM and STS quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)). Deploy the numbered parts instead. |
| `s3-upload-permissions.json` | Write access to one bucket and prefix for S3 delivery of exports. Hand-scoped (it needs your bucket name); `utils.S3_DELIVERY_ACTIONS` is checked against it by the tests. |

The parts are filled in alphabetical order to 6,000 characters each. Required parts and the optional policy
together take four of the managed policies a role may have attached; check the quota in your account before
adding more. The statements use exact action names and `"Resource": "*"`, no wildcards.

Not in any generated policy, on purpose:

- `sts:AssumeRole` for org-scan (`--org`): it must be scoped to the member-account role ARNs, which only
  you know. Grant it on those ARNs. `organizations:ListAccounts` is in the optional policy.
- `sts:GetCallerIdentity`: it requires no permission.

### Deprecated files

These predate the generator and are no longer maintained. They stay in the repository for existing users and
do not match the current exporters; use the files above.

- `stratusscan-required-permissions.json` - deprecated, combined policy (Commercial-focused, hand-written)
- `stratusscan-optional-permissions.json` - deprecated, combined optional policy (Commercial-focused, hand-written)

## AWS Managed Policies

`SecurityAudit` and `ViewOnlyAccess` cover most exporters; [EXPORTER-PERMISSIONS.md](EXPORTER-PERMISSIONS.md)
lists the exact remainder. See [AWS-MANAGED-POLICIES.md](AWS-MANAGED-POLICIES.md) for the managed-policy
approach.

## IAM vs IAM Identity Center

The same JSON works with IAM users and roles and with IAM Identity Center permission sets. Because the
required policy is several documents, attach the parts to a permission set as customer managed policies
(by name; the policies must exist in each target account) rather than pasting them inline: inline policies
are subject to their own, separate size limits.

## Usage

**Core functionality** (create each file as a customer managed policy, then attach all parts):

```bash
for n in 1 2 3; do
  aws iam create-policy \
    --policy-name "StratusScanCommercialRequired-$n" \
    --policy-document "file://policies/commercial-required-permissions-part$n.json"
done
# then: aws iam attach-role-policy --role-name StratusScanRole --policy-arn <arn of each policy>
```

**Full functionality**: also create and attach `commercial-optional-permissions.json`.

For GovCloud use the `govcloud-*` files and `arn:aws-us-gov:iam::<account>:policy/...` ARNs.

If the generator ever produces a different number of parts, use the files it wrote
(`ls policies/<partition>-required-permissions-part*.json`).

## Key Differences: Commercial vs GovCloud

### Services NOT Available in GovCloud

1. **AWS Global Accelerator** - Not available in GovCloud, not expanding to GovCloud
   - Alternative: Use Route 53 with health checks and latency-based routing

2. **Amazon CloudFront** - Operates outside GovCloud boundary
   - Status: Being Planned for GovCloud regions
   - Current: Can be used with GovCloud origins but operates in commercial regions
   - ITAR Concern: CloudFront processes data outside GovCloud boundary
   - Recommendation: Exclude for ITAR-controlled data

### GovCloud Service Limitations

**Amazon S3**:
- No S3 Transfer Acceleration
- No S3 Storage Lens
- No S3 Express One Zone
- No S3 Tables, S3 Metadata
- No MFA Delete
- Limited Multi-Region Access Points functionality

**Amazon CloudWatch**:
- No Transaction Search
- No GetMetricWidgetImage API
- No dashboard sharing
- No Trusted Advisor metrics alarms
- No cross-account observability

**AWS Marketplace**:
- Limited catalog (fewer products than commercial)
- No container products
- No ML products
- Cannot launch from AWS Marketplace website with GovCloud account
- No Service Catalog integration

**AWS Trusted Advisor**:
- Limited checks compared to commercial regions
- Cannot change severity of existing support cases

### Services Available in GovCloud

**Amazon Bedrock** (as of November 2024):
- Available in us-gov-west-1 and us-gov-east-1
- FedRAMP High authorized
- DoD IL-4/5 authorized
- Models: Claude 3.5 Sonnet, Claude 3 (Sonnet/Haiku/Opus), Llama 3/3.1/3.2, Amazon Titan

All other services in the required permissions are fully available in GovCloud.

## Compliance Notes

### AWS GovCloud Compliance

- **FedRAMP High**: All services support FedRAMP High baseline
- **DoD SRG**: Many services have DoD Cloud Computing SRG Impact Level 2, 4, and 5 authorization
- **FIPS 140-3**: All service endpoints use FIPS 140-3 approved cryptographic modules
- **ITAR**: All services operate within GovCloud boundary (except CloudFront/Global Accelerator which are excluded)

### Best Practices

1. **Least Privilege**: Start with required permissions only, add optional as needed
2. **Partition Awareness**: Always use partition-specific policies (commercial vs govcloud)
3. **Regular Audits**: Review permissions quarterly for unused services
4. **Compliance**: For ITAR workloads in GovCloud, do NOT add CloudFront permissions
5. **Testing**: Validate permissions in non-production environments first

## Policy Validation

All policies have been validated for:
- Valid JSON syntax
- Correct IAM action names
- Service prefix accuracy
- Compatibility with IAM and IAM Identity Center

## Support

For issues or questions:
1. Review GovCloud service availability: https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-services.html
2. Check GovCloud service analysis: `.collab/reference/govcloud-service-analysis.json`
3. Open an issue in the StratusScan repository

## Version History

- **2025-11-19**: Created partition-specific policies (commercial vs govcloud)
  - Split required vs optional permissions
  - Added GovCloud compliance metadata
  - Documented service availability differences
  - Added Bedrock support for GovCloud (Nov 2024 release)

