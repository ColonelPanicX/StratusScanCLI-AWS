# StratusScan IAM Permissions - Quick Start Guide

## 1. Check Your Current Permissions

```bash
python configure.py --perms
```

This will:
- Test your AWS credentials
- Check which permissions you have
- Show which permissions are missing
- Provide recommendations

## 2. Apply Required Permissions

### Option A: Custom Policy (Recommended - Least Privilege)

1. **Pick the files for your partition** (`commercial-*` or `govcloud-*`). The required policy is
   several numbered parts because IAM limits a managed policy to 6,144 characters:
   ```bash
   ls policies/commercial-required-permissions-part*.json
   ```

2. **Create one IAM policy per part**:
   - Go to [IAM Policies Console](https://console.aws.amazon.com/iam/home#/policies)
   - Click "Create policy" > "JSON" tab
   - Paste one part's JSON content
   - Name it: `StratusScanCommercialRequired-1` (then `-2`, `-3`)
   - Click "Create policy"; repeat for each part

3. **Attach all parts to your user/role**:
   - Go to your IAM user or role
   - Click "Add permissions" > "Attach policies directly"
   - Search for `StratusScanCommercialRequired` and tick every part
   - Click "Add permissions"

### Option B: AWS Managed Policy (Simpler but broader)

Attach the `ReadOnlyAccess` managed policy to your user/role, or `SecurityAudit` + `ViewOnlyAccess`
plus the actions `policies/EXPORTER-PERMISSIONS.md` lists as missing from them.

## 3. (Optional) Add Advanced Features

If you need Cost Explorer, Budgets, Savings Plans, Compute Optimizer, Trusted Advisor, Health or the ML/AI exporters:

1. Copy `policies/commercial-optional-permissions.json` (or `govcloud-optional-permissions.json`)
2. Create policy named `StratusScanOptionalPermissions`
3. Attach to your user/role

## 4. Verify Permissions

```bash
python configure.py --perms
```

Should show: `[SUCCESS] All required permissions are available!`

## 5. Start Using StratusScan

```bash
python stratusscan.py
```

## Troubleshooting

### "No AWS credentials found"
```bash
# Configure credentials
aws configure

# Or for IAM Identity Center
aws configure sso
aws sso login
```

### "Access Denied" errors
- Make sure the policy is attached to your user/role
- Check if SCPs are blocking access at organization level
- Verify you're using the correct AWS profile

### Still having issues?
See the complete documentation in `policies/README.md`
