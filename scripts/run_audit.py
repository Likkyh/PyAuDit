"""
CLI entry point for pyAudit.
Usage:
  python scripts/run_audit.py --mode [ad|cmdb|all] [--live] [--db data/audit.db]
"""
import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config


def main():
    parser = argparse.ArgumentParser(description="pyAudit — Security Auditing Toolkit")
    parser.add_argument(
        "--mode",
        choices=["ad", "cmdb", "all"],
        default="all",
        help="Which module to run (default: all)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Use live LDAP connection for AD audit (requires config.py credentials)",
    )
    parser.add_argument(
        "--db",
        default=config.DB_PATH,
        help=f"Path to SQLite database (default: {config.DB_PATH})",
    )
    parser.add_argument(
        "--csv",
        default=config.CMDB_CSV_PATH,
        help=f"Path to CMDB CSV file (default: {config.CMDB_CSV_PATH})",
    )
    parser.add_argument(
        "--nvd",
        action="store_true",
        help="Query NVD API for live CVE enrichment (slow, rate-limited)",
    )
    args = parser.parse_args()

    if args.mode in ("ad", "all"):
        print("=" * 60)
        print("Running AD Audit...")
        print("=" * 60)
        from modules.ad_auditor import run_audit
        kpis = run_audit(db_path=args.db, live=args.live)
        if kpis:
            print("\nAD KPI Summary:")
            for k, v in kpis.items():
                print(f"  {k}: {v}")

    if args.mode in ("cmdb", "all"):
        print("=" * 60)
        print("Running CMDB Scan...")
        print("=" * 60)
        from modules.cmdb_monitor import run_cmdb_scan

        if not os.path.exists(args.csv):
            print(f"[ERROR] CMDB CSV not found at {args.csv}")
            print("Run: python scripts/generate_cmdb_dummy.py")
            sys.exit(1)

        kpis = run_cmdb_scan(db_path=args.db, csv_path=args.csv, use_nvd_api=args.nvd)
        if kpis:
            print("\nCMDB KPI Summary:")
            for k, v in kpis.items():
                print(f"  {k}: {v}")

    print("\nAudit complete.")


if __name__ == "__main__":
    main()
