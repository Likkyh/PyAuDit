"""
CMDB Monitor module.
Loads a CSV export, checks EOL status, queries NVD for CVEs,
and persists results to SQLite.
"""
import uuid
import time
from datetime import datetime
from typing import Optional

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from db.schema import (
    get_connection, init_db,
    insert_cmdb_snapshot, insert_cmdb_assets,
)

try:
    import pandas as pd
except ImportError:
    pd = None

try:
    import requests
except ImportError:
    requests = None


# ---------------------------------------------------------------------------
# Load & EOL check
# ---------------------------------------------------------------------------

def load_cmdb(csv_path: str):
    """Load CMDB CSV into a pandas DataFrame."""
    if pd is None:
        raise ImportError("pandas is required: pip install pandas")
    df = pd.read_csv(csv_path)
    return df


def check_eol(df, eol_reference: dict = None) -> object:
    """Add is_eol column based on EOL reference dict."""
    if eol_reference is None:
        eol_reference = config.EOL_REFERENCE

    today = datetime.now().date()

    def _is_eol(row):
        # Check by product+version key first, then by product key alone
        product = str(row.get("product", ""))
        version = str(row.get("version", ""))
        full_key = f"{product} {version}".strip()

        for key, eol_date_str in eol_reference.items():
            if key.lower() in full_key.lower() or full_key.lower() in key.lower():
                try:
                    eol_date = datetime.strptime(eol_date_str, "%Y-%m-%d").date()
                    return 1 if eol_date < today else 0
                except ValueError:
                    pass

        # Check eol_date column if present
        eol_col = str(row.get("eol_date", ""))
        if eol_col and eol_col not in ("", "nan", "None"):
            try:
                eol_date = datetime.strptime(eol_col, "%Y-%m-%d").date()
                return 1 if eol_date < today else 0
            except ValueError:
                pass

        return 0

    df = df.copy()
    df["is_eol"] = df.apply(_is_eol, axis=1)
    return df


# ---------------------------------------------------------------------------
# NVD CVE lookup
# ---------------------------------------------------------------------------

def query_nvd_cves(product: str, version: str) -> list[dict]:
    """
    Query NVD REST API v2 for CVEs matching product+version.
    Returns list of dicts with cve_id, severity, cvss_score.
    """
    if requests is None:
        return []

    params = {
        "keywordSearch": f"{product} {version}".strip(),
        "resultsPerPage": 5,
    }
    headers = {}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY

    try:
        resp = requests.get(
            config.NVD_API_BASE_URL,
            params=params,
            headers=headers,
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        print(f"[CMDB] NVD query failed for {product} {version}: {e}")
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        metrics = cve.get("metrics", {})

        # Try CVSS v3.1 first, then v3.0, then v2
        cvss_score = None
        severity = "UNKNOWN"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key, [])
            if entries:
                cvss_data = entries[0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                severity = cvss_data.get("baseSeverity", "UNKNOWN")
                break

        if cve_id:
            results.append({
                "cve_id": cve_id,
                "severity": severity,
                "cvss_score": cvss_score,
            })

    return results


def enrich_with_cves(df, use_api: bool = True) -> object:
    """
    Add cve_ids, severity, cvss_score columns to DataFrame.
    Handles NVD rate limiting.
    """
    df = df.copy()
    cve_ids_list = []
    severity_list = []
    cvss_list = []

    delay = config.NVD_RATE_LIMIT_DELAY if not config.NVD_API_KEY else 0.6

    for _, row in df.iterrows():
        product = str(row.get("product", ""))
        version = str(row.get("version", ""))

        if use_api and product and product != "nan":
            cves = query_nvd_cves(product, version)
            time.sleep(delay)
        else:
            cves = []

        if cves:
            cve_ids_list.append(",".join(c["cve_id"] for c in cves))
            # Pick highest severity
            severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
            top = max(cves, key=lambda c: severity_order.get(c["severity"], 0))
            severity_list.append(top["severity"])
            cvss_list.append(top["cvss_score"])
        else:
            cve_ids_list.append("")
            severity_list.append("NONE")
            cvss_list.append(None)

    df["cve_ids"] = cve_ids_list
    df["severity"] = severity_list
    df["cvss_score"] = cvss_list
    return df


# ---------------------------------------------------------------------------
# KPI computation
# ---------------------------------------------------------------------------

def compute_vuln_kpis(df) -> dict:
    severity_col = df.get("severity", df["severity"] if "severity" in df.columns else None)
    if severity_col is None:
        return {}

    counts = df["severity"].value_counts().to_dict()
    return {
        "vuln_critical": int(counts.get("CRITICAL", 0)),
        "vuln_high": int(counts.get("HIGH", 0)),
        "vuln_medium": int(counts.get("MEDIUM", 0)),
        "vuln_low": int(counts.get("LOW", 0)),
        "eol_hardware": int(df[df.get("asset_type", pd.Series()) == "hardware"]["is_eol"].sum()) if "asset_type" in df.columns and "is_eol" in df.columns else 0,
        "eos_software": int(df[df.get("asset_type", pd.Series()) == "software"]["is_eol"].sum()) if "asset_type" in df.columns and "is_eol" in df.columns else 0,
        "total_assets": len(df),
    }


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_cmdb_scan(db_path: str, csv_path: str, use_nvd_api: bool = False) -> dict:
    """
    Load CMDB CSV, enrich with EOL/CVE data, and save to DB.
    use_nvd_api=False skips live NVD queries (uses pre-populated severity from CSV).
    """
    init_db(db_path)
    conn = get_connection(db_path)

    df = load_cmdb(csv_path)
    df = check_eol(df)

    if use_nvd_api:
        print("[CMDB] Querying NVD API (this may take a while due to rate limits)...")
        df = enrich_with_cves(df, use_api=True)
    else:
        # Use severity already present in CSV (generated by dummy script)
        if "severity" not in df.columns:
            df["severity"] = "NONE"
        if "cve_ids" not in df.columns:
            df["cve_ids"] = ""
        if "cvss_score" not in df.columns:
            df["cvss_score"] = None

    kpis = compute_vuln_kpis(df)

    scan_id = str(uuid.uuid4())
    scan_date = datetime.now().strftime("%Y-%m-%d")

    snapshot = {"scan_id": scan_id, "scan_date": scan_date, **kpis}
    insert_cmdb_snapshot(conn, snapshot)

    rows = []
    for _, row in df.iterrows():
        rows.append({
            "scan_id": scan_id,
            "asset_name": str(row.get("asset_name", "")),
            "asset_type": str(row.get("asset_type", "")),
            "vendor": str(row.get("vendor", "")),
            "product": str(row.get("product", "")),
            "version": str(row.get("version", "")),
            "eol_date": str(row.get("eol_date", "")) if str(row.get("eol_date", "")) != "nan" else None,
            "is_eol": int(row.get("is_eol", 0)),
            "cve_ids": str(row.get("cve_ids", "")),
            "severity": str(row.get("severity", "NONE")),
            "cvss_score": float(row["cvss_score"]) if row.get("cvss_score") and str(row.get("cvss_score")) != "nan" else None,
        })

    insert_cmdb_assets(conn, rows)
    conn.close()

    print(f"[CMDB Monitor] Scan {scan_id} saved. KPIs: {kpis}")
    return kpis
