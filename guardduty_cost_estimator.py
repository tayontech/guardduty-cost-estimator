#!/usr/bin/env python3
"""
GuardDuty Cost Estimator - Multi-Account (Delegated Admin / AWS Organizations)
-------------------------------------------------------------------------------
Run this from your Delegated Admin account. Metrics are published to the
Delegated Admin account aggregated across the entire org — no need to hop
into member accounts for usage data.

What this does:
  1. Auto-discovers all regions with an active GuardDuty detector
  2. Pulls GuardDuty CloudWatch usage metrics (org-aggregated) per region
  3. Pulls per-account cost breakdown via guardduty:GetUsageStatistics
  4. Applies GuardDuty tiered pricing to estimate monthly cost
  5. Prints a summary (by region, by data source, by account) and saves two CSVs

Requirements:
    pip install boto3 tabulate

IAM permissions needed (on the Delegated Admin account):
    account:ListRegions
    cloudwatch:GetMetricStatistics
    guardduty:ListDetectors
    guardduty:GetUsageStatistics

Usage:
    python guardduty_cost_estimator.py
    python guardduty_cost_estimator.py --days 14
    python guardduty_cost_estimator.py --regions us-east-1 us-west-2
    python guardduty_cost_estimator.py --output my_report.csv

Pricing reference: https://aws.amazon.com/guardduty/pricing/
Metric reference:  https://docs.aws.amazon.com/guardduty/latest/ug/monitoring_costs.html
"""

import argparse
import csv
import sys
from datetime import datetime, timedelta, timezone

import boto3

# ---------------------------------------------------------------------------
# Metric definitions — matches current AWS/GuardDuty CloudWatch namespace
# Delegated Admin org-aggregated metrics use DataSource dimension only
# Ref: https://docs.aws.amazon.com/guardduty/latest/ug/monitoring_costs.html
# ---------------------------------------------------------------------------
METRICS = [
    {
        "data_source": "VPCFlowLogDNSLogEvents",
        "metric_name": "AnalyzedBytes",
        "unit":        "Bytes",
        "label":       "VPC Flow Logs + DNS Logs",
        "pricing":     "vpc_dns",
        "scale":       1 / 1_073_741_824,   # Bytes -> GB
        "scale_label": "GB",
    },
    {
        "data_source": "CloudTrailEvents",
        "metric_name": "AnalyzedCount",
        "unit":        "Count",
        "label":       "CloudTrail Management Events",
        "pricing":     "cloudtrail_mgmt",
        "scale":       1,
        "scale_label": "Events",
    },
    {
        "data_source": "S3DataEvents",
        "metric_name": "AnalyzedCount",
        "unit":        "Count",
        "label":       "S3 Data Events",
        "pricing":     "cloudtrail_s3",
        "scale":       1,
        "scale_label": "Events",
    },
    {
        "data_source": "KubernetesAuditLogs",
        "metric_name": "AnalyzedCount",
        "unit":        "Count",
        "label":       "EKS Audit Logs",
        "pricing":     "eks",
        "scale":       1,
        "scale_label": "Events",
    },
    {
        "data_source": "LambdaNetworkLogs",
        "metric_name": "AnalyzedBytes",
        "unit":        "Bytes",
        "label":       "Lambda Network Logs",
        "pricing":     "lambda",
        "scale":       1 / 1_073_741_824,
        "scale_label": "GB",
    },
    {
        "data_source": "RuntimeMonitoringEC2",
        "metric_name": "MonitoredVcpuHours",
        "unit":        "Count",
        "label":       "Runtime Monitoring - EC2",
        "pricing":     "runtime",
        "scale":       1,
        "scale_label": "vCPU-Hours",
    },
    {
        "data_source": "RuntimeMonitoringEKS",
        "metric_name": "MonitoredVcpuHours",
        "unit":        "Count",
        "label":       "Runtime Monitoring - EKS",
        "pricing":     "runtime",
        "scale":       1,
        "scale_label": "vCPU-Hours",
    },
    {
        "data_source": "RuntimeMonitoringFargate",
        "metric_name": "MonitoredVcpuHours",
        "unit":        "Count",
        "label":       "Runtime Monitoring - Fargate",
        "pricing":     "runtime",
        "scale":       1,
        "scale_label": "vCPU-Hours",
    },
    {
        "data_source": "MalwareProtectionEBS",
        "metric_name": "ScannedBytes",
        "unit":        "Bytes",
        "label":       "Malware Protection - EBS",
        "pricing":     "malware_ebs",
        "scale":       1 / 1_073_741_824,
        "scale_label": "GB",
    },
]

# ---------------------------------------------------------------------------
# Pricing tiers — verify at https://aws.amazon.com/guardduty/pricing/
# ---------------------------------------------------------------------------
PRICING = {
    # VPC Flow Logs + DNS Logs: per GB
    "vpc_dns": {
        "type": "tiered_gb",
        "tiers": [
            {"up_to": 500,          "price": 1.00},
            {"up_to": 2_000,        "price": 0.50},
            {"up_to": float("inf"), "price": 0.25},
        ],
    },
    # CloudTrail Management Events: per 1M events
    "cloudtrail_mgmt": {
        "type": "tiered_million",
        "tiers": [
            {"up_to": 500,          "price": 4.00},
            {"up_to": float("inf"), "price": 2.00},
        ],
    },
    # S3 Data Events: per 1M events
    "cloudtrail_s3": {
        "type": "tiered_million",
        "tiers": [
            {"up_to": 500,          "price": 0.80},
            {"up_to": float("inf"), "price": 0.40},
        ],
    },
    # EKS Audit Logs: per 1M events
    "eks": {
        "type": "tiered_million",
        "tiers": [
            {"up_to": 500,          "price": 0.60},
            {"up_to": float("inf"), "price": 0.30},
        ],
    },
    # Lambda Network Activity Logs: per GB
    "lambda": {
        "type": "tiered_gb",
        "tiers": [
            {"up_to": 500,          "price": 1.00},
            {"up_to": 2_000,        "price": 0.50},
            {"up_to": float("inf"), "price": 0.25},
        ],
    },
    # Runtime Monitoring: per vCPU-hour (~$0.55/vCPU/month at 730 hrs)
    "runtime": {
        "type": "flat_per_unit",
        "price": 0.00076,
    },
    # Malware Protection for EC2: per GB scanned
    "malware_ebs": {
        "type": "tiered_gb",
        "tiers": [
            {"up_to": 1_000,        "price": 0.32},
            {"up_to": float("inf"), "price": 0.16},
        ],
    },
}

def get_all_guardduty_regions(session) -> list:
    """
    Auto-discover every AWS region that has an active GuardDuty detector.
    Uses EC2 describe_regions to get the full region list, then checks each one.
    This ensures no regions are missed regardless of where GD was deployed.
    """
    account = session.client("account", region_name="us-east-1")
    all_regions = [
        r["RegionName"]
        for r in account.list_regions(RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"])["Regions"]
    ]

    print(f"  Checking {len(all_regions)} AWS regions for active GuardDuty detectors...")
    active = []
    for region in sorted(all_regions):
        try:
            gd = session.client("guardduty", region_name=region)
            if gd.list_detectors().get("DetectorIds"):
                active.append(region)
                print(f"    [+] {region}")
        except Exception:
            pass  # region not accessible or GD not available

    print(f"  Found GuardDuty enabled in {len(active)} region(s).\n")
    return active


# ---------------------------------------------------------------------------
# Cost calculation
# ---------------------------------------------------------------------------
def tiered_cost(value: float, tiers: list, per_million: bool = False) -> float:
    units = value / 1_000_000 if per_million else value
    cost, prev = 0.0, 0.0
    for tier in tiers:
        band = min(units - prev, tier["up_to"] - prev)
        if band <= 0:
            break
        cost += band * tier["price"]
        prev = tier["up_to"]
        if units <= tier["up_to"]:
            break
    return cost


def calc_cost(pricing_key: str, scaled_value: float) -> float:
    p = PRICING[pricing_key]
    if p["type"] == "tiered_gb":
        return tiered_cost(scaled_value, p["tiers"], per_million=False)
    elif p["type"] == "tiered_million":
        return tiered_cost(scaled_value, p["tiers"], per_million=True)
    elif p["type"] == "flat_per_unit":
        return scaled_value * p["price"]
    return 0.0


# ---------------------------------------------------------------------------
# CloudWatch fetch
# ---------------------------------------------------------------------------
def fetch_metric_sum(cw_client, metric: dict, days: int) -> float:
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    try:
        resp = cw_client.get_metric_statistics(
            Namespace="AWS/GuardDuty",
            MetricName=metric["metric_name"],
            Dimensions=[{"Name": "DataSource", "Value": metric["data_source"]}],
            StartTime=start,
            EndTime=end,
            Period=86400,
            Statistics=["Sum"],
            Unit=metric["unit"],
        )
        return sum(dp["Sum"] for dp in resp.get("Datapoints", []))
    except Exception as e:
        print(f"    [WARN] {metric['data_source']}: {e}", file=sys.stderr)
        return 0.0



# ---------------------------------------------------------------------------
# Per-account breakdown via GuardDuty GetUsageStatistics API
# This is called on the Delegated Admin detector in each region and returns
# cost estimates broken down by member AccountId natively.
# ---------------------------------------------------------------------------
def collect_account_usage(session, active_regions: list, days: int) -> list:
    """
    Calls guardduty:GetUsageStatistics with unit=BY_ACCOUNT on the Delegated
    Admin detector in each active region. Returns cost estimates per account
    as reported directly by GuardDuty (USD, already tiered by AWS).
    """
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    start_str = start.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_str   = end.strftime("%Y-%m-%dT%H:%M:%SZ")

    rows = []

    for region in active_regions:
        try:
            gd = session.client("guardduty", region_name=region)
            detector_ids = gd.list_detectors().get("DetectorIds", [])
            if not detector_ids:
                continue
            detector_id = detector_ids[0]

            kwargs = dict(
                DetectorId=detector_id,
                UsageStatisticType="SUM_BY_ACCOUNT",
                UsageCriteria={
                    "DataSources": [
                        "FLOW_LOGS",
                        "CLOUD_TRAIL",
                        "DNS_LOGS",
                        "S3_LOGS",
                        "KUBERNETES_AUDIT_LOGS",
                        "EC2_MALWARE_SCAN",
                    ]
                },
                Unit="USD",
                MaxResults=50,
            )

            while True:
                page = gd.get_usage_statistics(**kwargs)
                for record in page.get("UsageStatistics", {}).get("SumByAccount", []):
                    account_id = record.get("AccountId", "unknown")
                    amount     = float(record.get("Total", {}).get("Amount", 0.0))
                    if amount == 0:
                        continue
                    rows.append({
                        "region":          region,
                        "account_id":      account_id,
                        "est_cost_usd":    round(amount, 4),
                        "est_monthly_usd": round(extrapolate_to_month(amount, days), 4),
                        "period_days":     days,
                        "note":            "Cost as reported by GuardDuty GetUsageStatistics",
                    })

                next_token = page.get("NextToken")
                if not next_token:
                    break
                kwargs["NextToken"] = next_token

        except Exception as e:
            print(f"  [WARN] GetUsageStatistics failed for {region}: {e}", file=sys.stderr)

    return rows


def collect(regions: list, days: int, region_override: bool = False) -> tuple:
    """Returns (cw_rows, active_regions)"""
    session = boto3.session.Session()
    sts = session.client("sts")

    caller = sts.get_caller_identity()
    print(f"\nRunning as:  {caller['Arn']}")
    print(f"Account:     {caller['Account']}")
    print(f"Pulling last {days} days of org-aggregated GuardDuty metrics...\n")

    # Auto-discover all regions with GuardDuty enabled (or use --regions override)
    active_regions = regions if regions else get_all_guardduty_regions(session)

    rows = []

    for region in active_regions:
        print(f"  {region:<20} scanning...", end=" ", flush=True)
        cw = session.client("cloudwatch", region_name=region)

        region_rows = []
        for metric in METRICS:
            raw = fetch_metric_sum(cw, metric, days)
            if raw == 0:
                continue

            scaled = raw * metric["scale"]
            cost   = calc_cost(metric["pricing"], scaled)

            region_rows.append({
                "region":             region,
                "protection_plan":    metric["label"],
                "data_source":        metric["data_source"],
                "raw_value":          round(raw, 2),
                "raw_unit":           metric["unit"],
                "scaled_value":       round(scaled, 4),
                "scaled_unit":        metric["scale_label"],
                "est_monthly_usd":    round(cost, 4),
            })

        if region_rows:
            region_cost = sum(r["est_monthly_usd"] for r in region_rows)
            print(f"found data  (est. ${region_cost:,.2f}/mo)")
            rows.extend(region_rows)
        else:
            print("no usage data")

    return rows, active_regions, session


def extrapolate_to_month(value: float, days: int) -> float:
    return value * (30 / days) if days != 30 else value


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def print_summary(rows: list, days: int):
    if not rows:
        print("\nNo GuardDuty usage data found across any region.")
        return

    by_region = {}
    by_source  = {}

    for r in rows:
        monthly = extrapolate_to_month(r["est_monthly_usd"], days)
        by_region[r["region"]] = by_region.get(r["region"], 0.0) + monthly
        by_source[r["protection_plan"]] = by_source.get(r["protection_plan"], 0.0) + monthly

    total = sum(by_region.values())
    extrap_note = f", extrapolated to 30-day month" if days != 30 else ""

    try:
        from tabulate import tabulate

        print("\n" + "=" * 64)
        print("  GUARDDUTY ESTIMATED COST SUMMARY  (org-aggregated)")
        print("=" * 64)
        print(f"\nBased on {days} days of data{extrap_note}:\n")

        print("By Region:")
        print(tabulate(
            [(r, f"${c:,.2f}") for r, c in sorted(by_region.items(), key=lambda x: x[1], reverse=True)],
            headers=["Region", "Est. Monthly Cost (USD)"],
            tablefmt="simple",
        ))

        print("\nBy Protection Plan / Data Source:")
        print(tabulate(
            [(s, f"${c:,.4f}") for s, c in sorted(by_source.items(), key=lambda x: x[1], reverse=True)],
            headers=["Protection Plan", "Est. Monthly Cost (USD)"],
            tablefmt="simple",
        ))

        print(f"\n{'TOTAL EST. MONTHLY COST':.<48} ${total:,.2f}")
        print("=" * 64)

    except ImportError:
        print(f"\nBased on {days} days of data{extrap_note}:")
        print("\n=== BY REGION ===")
        for region, cost in sorted(by_region.items(), key=lambda x: x[1], reverse=True):
            print(f"  {region:<25} ${cost:,.2f}")
        print(f"\n  TOTAL: ${total:,.2f}")

    print(f"\nNote: Metrics are org-aggregated — Delegated Admin account sees all member accounts.")
    print("Pricing reference: https://aws.amazon.com/guardduty/pricing/")


def print_account_summary(account_rows: list, days: int):
    if not account_rows:
        print("\n  No per-account data returned from GetUsageStatistics.")
        return

    extrap_note = ", extrapolated to 30-day month" if days != 30 else ""

    # Roll up across regions per account (accounts can appear in multiple regions)
    by_account = {}
    for r in account_rows:
        acct = r["account_id"]
        by_account[acct] = by_account.get(acct, 0.0) + r["est_monthly_usd"]

    total = sum(by_account.values())

    try:
        from tabulate import tabulate
        print(f"\nBy Account (GuardDuty reported costs{extrap_note}):")
        print(tabulate(
            [(a, f"${c:,.2f}") for a, c in sorted(by_account.items(), key=lambda x: x[1], reverse=True)],
            headers=["Account ID", "Est. Monthly Cost (USD)"],
            tablefmt="simple",
        ))
        print(f"\n{'TOTAL (by account)':.<48} ${total:,.2f}")
    except ImportError:
        print(f"\n=== BY ACCOUNT (GuardDuty reported{extrap_note}) ===")
        for acct, cost in sorted(by_account.items(), key=lambda x: x[1], reverse=True):
            print(f"  {acct:<20} ${cost:,.2f}")
        print(f"\n  TOTAL: ${total:,.2f}")

    print("\nNote: Per-account costs are as reported by GuardDuty GetUsageStatistics")
    print("      and may differ slightly from CloudWatch-derived estimates above due")
    print("      to tiering being calculated at the org level vs. per account.")


def write_csv(cw_rows: list, account_rows: list, path: str, days: int):
    # Regional/data-source detail CSV
    if cw_rows:
        out_rows = []
        for r in cw_rows:
            row = dict(r)
            row["est_monthly_usd_extrap"] = round(extrapolate_to_month(r["est_monthly_usd"], days), 4)
            out_rows.append(row)
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=out_rows[0].keys())
            writer.writeheader()
            writer.writerows(out_rows)
        print(f"\nRegional detail CSV saved to:  {path}")

    # Per-account CSV
    if account_rows:
        acct_path = path.replace(".csv", "_by_account.csv")
        with open(acct_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=account_rows[0].keys())
            writer.writeheader()
            writer.writerows(account_rows)
        print(f"Per-account CSV saved to:      {acct_path}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Estimate GuardDuty costs from the Delegated Admin account using org-aggregated CloudWatch metrics."
    )
    parser.add_argument("--days",    default=30,  type=int,   help="Days of data to pull (default: 30)")
    parser.add_argument("--regions", default=None, nargs="+", help="AWS regions to check (default: auto-discover all regions with an active GuardDuty detector)")
    parser.add_argument("--output",  default="guardduty_cost_report.csv", help="CSV output file (default: guardduty_cost_report.csv)")
    args = parser.parse_args()

    # Phase 1: CloudWatch regional/data-source metrics (org-aggregated)
    cw_rows, active_regions, session = collect(regions=args.regions, days=args.days)

    # Phase 2: Per-account breakdown via GetUsageStatistics
    print(f"\nPulling per-account breakdown via GetUsageStatistics...")
    account_rows = collect_account_usage(session, active_regions, args.days)
    unique_accounts = len({r["account_id"] for r in account_rows})
    print(f"  Retrieved data for {unique_accounts} unique account(s).\n")

    # Print combined summary
    print_summary(cw_rows, days=args.days)
    print_account_summary(account_rows, days=args.days)

    # Write both CSVs
    write_csv(cw_rows, account_rows, args.output, days=args.days)


if __name__ == "__main__":
    main()
