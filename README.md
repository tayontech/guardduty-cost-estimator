# GuardDuty Cost Estimator

AWS makes it surprisingly difficult to estimate GuardDuty costs during a free trial — the process involves manually pulling CloudWatch metrics per region, then plugging numbers into the AWS Pricing Calculator. For multi-account AWS Organizations setups this becomes extremely tedious.

This script automates the entire process from the Delegated Admin account, pulling org-aggregated usage metrics across all active regions and all member accounts, and produces a cost estimate without touching the AWS console.

Built by [@tayontech](https://github.com/tayontech).

---

## Features

- **Auto-discovers** all AWS regions with an active GuardDuty detector — no hardcoded region lists
- **Org-aggregated CloudWatch metrics** — pulled from the Delegated Admin account, covering all member accounts
- **Per-account cost breakdown** via `GetUsageStatistics` — identify your top spending accounts across 180+ accounts
- **Tiered pricing applied automatically** for all GuardDuty protection plans
- **Extrapolates to monthly cost** regardless of how many days of data you pull
- **Two CSV exports** — regional/data-source detail and per-account breakdown
- Works during the **30-day free trial** so you know what to expect before you're billed

## Supported Protection Plans

| Protection Plan | Data Source | Metric |
|---|---|---|
| Foundational Threat Detection | VPC Flow Logs + DNS Logs | GB analyzed |
| Foundational Threat Detection | CloudTrail Management Events | Events analyzed |
| S3 Protection | S3 Data Events | Events analyzed |
| EKS Protection | EKS Audit Logs | Events analyzed |
| Lambda Protection | Lambda Network Logs | GB analyzed |
| Runtime Monitoring | EC2 / EKS / Fargate | vCPU-hours monitored |
| Malware Protection for EC2 | EBS Scans | GB scanned |

---

## Prerequisites

- Python 3.10+
- boto3 and tabulate

```bash
pip install boto3 tabulate
```

- AWS credentials configured for your **Delegated Admin account** (via `aws configure`, environment variables, or instance profile)

---

## IAM Permissions

The following permissions are required on the **Delegated Admin account**:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "account:ListRegions",
        "cloudwatch:GetMetricStatistics",
        "guardduty:ListDetectors",
        "guardduty:GetUsageStatistics"
      ],
      "Resource": "*"
    }
  ]
}
```

No cross-account roles are needed. The Delegated Admin account receives org-aggregated metrics automatically.

---

## Usage

```bash
# Basic — pulls last 30 days, auto-discovers all active regions
python guardduty_cost_estimator.py

# Pull last 14 days of data
python guardduty_cost_estimator.py --days 14

# Target specific regions only
python guardduty_cost_estimator.py --regions us-east-1 us-west-2 eu-west-1

# Custom CSV output path
python guardduty_cost_estimator.py --output /tmp/my_report.csv
```

### Arguments

| Argument | Default | Description |
|---|---|---|
| `--days` | `30` | Number of days of CloudWatch data to pull |
| `--regions` | auto-discover | Specific regions to check (skips auto-discovery) |
| `--output` | `guardduty_cost_report.csv` | Path for the regional CSV output |

---

## Output

### Console Summary

```
Running as:  arn:aws:iam::123456789012:role/AdminRole
Account:     123456789012
Pulling last 30 days of org-aggregated GuardDuty metrics...

  Checking 28 AWS regions for active GuardDuty detectors...
    [+] ap-northeast-1
    [+] eu-central-1
    [+] us-east-1
    [+] us-east-2
    [+] us-west-2
  Found GuardDuty enabled in 5 region(s).

  us-east-1            scanning... found data  (est. $XXX.XX/mo)
  us-west-2            scanning... found data  (est. $XXX.XX/mo)
  ...

================================================================
  GUARDDUTY ESTIMATED COST SUMMARY  (org-aggregated)
================================================================

By Region:
Region          Est. Monthly Cost (USD)
----------      -----------------------
us-east-1       $XXX.XX
us-west-2       $XXX.XX
...
TOTAL EST. MONTHLY COST .................. $X,XXX.XX

By Protection Plan / Data Source:
Protection Plan                   Est. Monthly Cost (USD)
------------------------------    -----------------------
VPC Flow Logs + DNS Logs          $XXX.XX
CloudTrail Management Events      $XXX.XX
...

By Account (GuardDuty reported costs):
Account ID        Est. Monthly Cost (USD)
------------      -----------------------
123456789012      $XXX.XX
234567890123      $XXX.XX
...
TOTAL (by account) ...................... $X,XXX.XX
```

### Understanding the Two Totals

You will notice the **by-region total** and **by-account total** differ. This is expected:

| View | Total | Why |
|---|---|---|
| By Region (CloudWatch) | Lower | Tiering applied at the **org level** — all usage pooled together, benefiting from volume discounts |
| By Account (GetUsageStatistics) | Higher | Tiering applied **per account individually** — each account starts at the highest per-unit rate |

**AWS bills at the org level**, so the CloudWatch-derived regional total is the more accurate reflection of what you will actually be charged. The per-account breakdown is best used for understanding *which accounts drive the most cost*, not as a total bill estimate.

### CSV Exports

Two files are saved after each run:

- **`guardduty_cost_report.csv`** — full detail by region and protection plan (raw volume, unit, estimated cost, extrapolated monthly cost)
- **`guardduty_cost_report_by_account.csv`** — per-account cost breakdown as reported by GuardDuty

---

## How It Works

1. Calls `account:ListRegions` to get all opted-in AWS regions
2. Checks each region for an active GuardDuty detector via `guardduty:ListDetectors`
3. Pulls daily `AWS/GuardDuty` CloudWatch metrics per active region using the `DataSource` dimension (org-aggregated on the Delegated Admin account)
4. Converts raw bytes/counts to GB or millions of events and applies GuardDuty's published tiered pricing
5. Calls `guardduty:GetUsageStatistics` with `SUM_BY_ACCOUNT` on each region's detector to get the per-account breakdown
6. Extrapolates observed usage to a 30-day month if fewer than 30 days of data were pulled

---

## Pricing Reference

Pricing tiers are hardcoded based on the [AWS GuardDuty pricing page](https://aws.amazon.com/guardduty/pricing/). AWS may update pricing — verify the tiers in the `PRICING` dict at the top of the script before use.

---

## Metric Reference

CloudWatch metric names and dimensions are based on the [AWS GuardDuty monitoring costs documentation](https://docs.aws.amazon.com/guardduty/latest/ug/monitoring_costs.html).

---

## License

MIT License — see [LICENSE](LICENSE) for details.
