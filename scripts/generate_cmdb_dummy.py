"""
Generate synthetic CMDB CSV export and insert 6 historical snapshots into SQLite.
Run: python scripts/generate_cmdb_dummy.py
"""
import sys
import os
import uuid
import random
import csv
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from db.schema import init_db, get_connection, insert_cmdb_snapshot, insert_cmdb_assets

random.seed(42)

# Asset definitions: (asset_name, asset_type, vendor, product, version, eol_date, severity, cve_ids, cvss_score)
ASSETS = [
    # --- EOL Windows Servers ---
    ("SRV-DC01", "server", "Microsoft", "Windows Server 2012 R2", "6.3", "2023-10-10", "HIGH", "CVE-2023-44487", 7.5),
    ("SRV-DC02", "server", "Microsoft", "Windows Server 2012 R2", "6.3", "2023-10-10", "HIGH", "CVE-2023-44487", 7.5),
    ("SRV-FILE01", "server", "Microsoft", "Windows Server 2008 R2", "6.1", "2020-01-14", "CRITICAL", "CVE-2020-0796,CVE-2017-0144", 9.8),
    ("SRV-PRINT01", "server", "Microsoft", "Windows Server 2016", "10.0", "2027-01-12", "MEDIUM", "CVE-2021-34527", 8.8),
    ("SRV-WEB01", "server", "Microsoft", "Windows Server 2019", "10.0", "2029-01-09", "LOW", "", 3.1),
    ("SRV-WEB02", "server", "Microsoft", "Windows Server 2022", "21H2", "2031-10-14", "NONE", "", None),
    ("SRV-APP01", "server", "Microsoft", "Windows Server 2019", "10.0", "2029-01-09", "NONE", "", None),
    ("SRV-SQL01", "server", "Microsoft", "Windows Server 2022", "21H2", "2031-10-14", "NONE", "", None),

    # --- Linux servers ---
    ("SRV-LIN01", "server", "CentOS", "CentOS 7", "7.9", "2024-06-30", "HIGH", "CVE-2021-3156", 7.8),
    ("SRV-LIN02", "server", "CentOS", "CentOS 6", "6.10", "2020-11-30", "CRITICAL", "CVE-2021-3156,CVE-2020-14352", 9.8),
    ("SRV-LIN03", "server", "Ubuntu", "Ubuntu 18.04", "18.04", "2023-04-30", "MEDIUM", "CVE-2022-1292", 9.8),
    ("SRV-LIN04", "server", "Ubuntu", "Ubuntu 20.04", "20.04", "2025-04-30", "LOW", "CVE-2022-0847", 7.8),
    ("SRV-LIN05", "server", "Ubuntu", "Ubuntu 22.04", "22.04", "2027-04-30", "NONE", "", None),
    ("SRV-LIN06", "server", "Debian", "Debian 10", "10.13", "2024-06-30", "MEDIUM", "CVE-2021-33910", 5.5),
    ("SRV-LIN07", "server", "Debian", "Debian 11", "11.7", "2026-06-30", "NONE", "", None),

    # --- Vulnerable web/app software ---
    ("WEB-APACHE01", "software", "Apache", "Apache", "2.4.49", "2021-10-04", "CRITICAL", "CVE-2021-41773,CVE-2021-42013", 9.8),
    ("WEB-APACHE02", "software", "Apache", "Apache", "2.4.50", "2021-10-07", "CRITICAL", "CVE-2021-42013", 9.8),
    ("WEB-APACHE03", "software", "Apache", "Apache", "2.4.54", "2025-12-31", "LOW", "CVE-2022-36760", 6.5),
    ("APP-LOG4J01", "software", "Apache", "Log4j", "2.14.1", "2021-12-10", "CRITICAL", "CVE-2021-44228,CVE-2021-45046", 10.0),
    ("APP-LOG4J02", "software", "Apache", "Log4j", "2.17.1", "2026-12-31", "NONE", "", None),
    ("WEB-TOMCAT01", "software", "Apache", "Tomcat", "9.0.56", "2026-12-31", "MEDIUM", "CVE-2022-25762", 8.1),
    ("WEB-NGINX01", "software", "Nginx", "nginx", "1.20.1", "2026-12-31", "LOW", "CVE-2021-23017", 7.7),
    ("WEB-NGINX02", "software", "Nginx", "nginx", "1.24.0", "2027-12-31", "NONE", "", None),

    # --- SSL/TLS ---
    ("SSL-OLD01", "software", "OpenSSL", "OpenSSL", "1.0.2", "2019-12-31", "CRITICAL", "CVE-2022-0778,CVE-2021-3711", 9.8),
    ("SSL-OLD02", "software", "OpenSSL", "OpenSSL", "1.1.0", "2019-09-11", "HIGH", "CVE-2022-0778", 7.5),
    ("SSL-OK01", "software", "OpenSSL", "OpenSSL", "3.0.7", "2028-09-01", "NONE", "", None),
    ("SSL-OK02", "software", "OpenSSL", "OpenSSL", "3.1.1", "2029-03-14", "NONE", "", None),

    # --- PHP ---
    ("PHP-OLD01", "software", "PHP", "PHP", "7.4", "2022-11-28", "HIGH", "CVE-2022-31625,CVE-2022-31626", 8.1),
    ("PHP-OLD02", "software", "PHP", "PHP", "8.0", "2023-11-26", "MEDIUM", "CVE-2022-37454", 9.8),
    ("PHP-OK01", "software", "PHP", "PHP", "8.2.0", "2027-12-31", "NONE", "", None),

    # --- Databases ---
    ("DB-MYSQL01", "database", "Oracle", "MySQL", "5.7.39", "2023-10-31", "HIGH", "CVE-2023-21980", 6.8),
    ("DB-MYSQL02", "database", "Oracle", "MySQL", "8.0.33", "2028-04-30", "LOW", "CVE-2023-21912", 4.9),
    ("DB-PGSQL01", "database", "PostgreSQL", "PostgreSQL", "14.5", "2026-11-12", "NONE", "", None),
    ("DB-MSSQL01", "database", "Microsoft", "SQL Server 2012", "11.0", "2022-07-12", "CRITICAL", "CVE-2022-29143", 8.8),
    ("DB-MSSQL02", "database", "Microsoft", "SQL Server 2019", "15.0", "2030-01-08", "NONE", "", None),

    # --- Network equipment ---
    ("RTR-CORE01", "network", "Cisco", "IOS XE", "16.9.1", "2025-01-01", "HIGH", "CVE-2023-20198", 10.0),
    ("RTR-CORE02", "network", "Cisco", "IOS XE", "17.9.3", "2027-12-31", "NONE", "", None),
    ("SW-ACCESS01", "network", "Cisco", "Catalyst IOS", "15.2.7", "2023-01-01", "MEDIUM", "CVE-2021-1547", 5.5),
    ("SW-ACCESS02", "network", "Aruba", "ArubaOS", "8.10.0", "2027-06-01", "NONE", "", None),
    ("FW-MAIN01", "network", "Fortinet", "FortiOS", "6.4.8", "2024-09-30", "CRITICAL", "CVE-2022-42475,CVE-2023-27997", 9.8),
    ("FW-MAIN02", "network", "Fortinet", "FortiOS", "7.4.1", "2027-09-01", "LOW", "CVE-2023-36553", 4.8),
    ("VPN-GW01", "network", "Palo Alto", "PAN-OS", "9.1.11", "2024-03-31", "CRITICAL", "CVE-2022-0028,CVE-2021-3064", 9.8),
    ("VPN-GW02", "network", "Palo Alto", "PAN-OS", "11.0.1", "2027-09-30", "NONE", "", None),

    # --- Endpoints ---
    ("WS-FINANCE01", "workstation", "Microsoft", "Windows 10", "21H2", "2024-06-11", "MEDIUM", "CVE-2023-36874", 7.8),
    ("WS-FINANCE02", "workstation", "Microsoft", "Windows 11", "22H2", "2025-10-14", "NONE", "", None),
    ("WS-IT01", "workstation", "Microsoft", "Windows 10", "22H2", "2025-10-14", "LOW", "CVE-2023-44487", 5.3),
    ("WS-IT02", "workstation", "Apple", "macOS Ventura", "13.5", "2026-12-31", "NONE", "", None),
    ("WS-HR01", "workstation", "Microsoft", "Windows 10", "1909", "2022-05-10", "HIGH", "CVE-2022-30190", 7.8),

    # --- Storage / Backup ---
    ("NAS-MAIN01", "storage", "NetApp", "ONTAP", "9.11.1", "2027-01-01", "NONE", "", None),
    ("BACKUP-SRV01", "software", "Veeam", "Veeam Backup", "11.0", "2026-01-01", "HIGH", "CVE-2023-27532", 7.5),
    ("BACKUP-SRV02", "software", "Veeam", "Veeam Backup", "12.0", "2028-01-01", "NONE", "", None),

    # --- Monitoring / Management ---
    ("MON-ZABBIX01", "software", "Zabbix", "Zabbix", "5.4.0", "2023-06-30", "MEDIUM", "CVE-2022-23134", 5.3),
    ("MON-GRAFANA01", "software", "Grafana", "Grafana", "9.3.2", "2026-12-31", "LOW", "CVE-2023-1387", 7.5),
    ("MGMT-ANSIBLE01", "software", "Red Hat", "Ansible", "2.14.1", "2025-12-31", "NONE", "", None),
    ("MGMT-PUPPET01", "software", "Puppet", "Puppet Enterprise", "2021.7", "2024-12-31", "MEDIUM", "CVE-2023-1894", 6.1),

    # --- Identity / Auth ---
    ("IDM-KEYCLOAK01", "software", "Red Hat", "Keycloak", "20.0.0", "2026-12-31", "LOW", "CVE-2023-0105", 4.3),
    ("IDM-ADFS01", "software", "Microsoft", "AD FS", "4.0", "2025-10-14", "MEDIUM", "CVE-2023-36557", 9.8),

    # --- Clean assets (no vulns) ---
    ("SRV-K8S-MASTER", "server", "CNCF", "Kubernetes", "1.28.0", "2025-10-28", "NONE", "", None),
    ("SRV-K8S-NODE01", "server", "CNCF", "Kubernetes", "1.28.0", "2025-10-28", "NONE", "", None),
    ("SRV-DOCKER01", "software", "Docker", "Docker Engine", "24.0.5", "2026-12-31", "NONE", "", None),
    ("MAIL-EXCHANGE01", "server", "Microsoft", "Exchange Server 2019", "15.2.1118", "2025-10-14", "HIGH", "CVE-2023-36745,CVE-2023-36439", 8.0),
]


def generate_snapshot_kpis(assets: list, variation_seed: int) -> dict:
    """Compute KPIs with slight random variation for historical data."""
    rng = random.Random(variation_seed)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    eol_hw = 0
    eos_sw = 0
    today = datetime.now().date()

    for a in assets:
        sev = a[6]
        if sev in sev_counts:
            # Slight variation: sometimes add/remove
            if rng.random() > 0.1:
                sev_counts[sev] += 1
        asset_type = a[1]
        eol_date_str = a[4] if len(a) > 4 else ""
        try:
            eol_date = datetime.strptime(eol_date_str if len(eol_date_str) == 10 else "9999-01-01", "%Y-%m-%d").date()
            is_eol = eol_date < today
        except ValueError:
            is_eol = False

        if is_eol:
            if asset_type in ("server", "workstation", "network", "storage"):
                eol_hw += 1
            else:
                eos_sw += 1

    return {
        "vuln_critical": sev_counts["CRITICAL"] + rng.randint(-1, 2),
        "vuln_high": sev_counts["HIGH"] + rng.randint(-2, 2),
        "vuln_medium": sev_counts["MEDIUM"] + rng.randint(-1, 1),
        "vuln_low": sev_counts["LOW"] + rng.randint(0, 1),
        "eol_hardware": max(0, eol_hw + rng.randint(-1, 1)),
        "eos_software": max(0, eos_sw + rng.randint(-1, 1)),
        "total_assets": len(assets),
    }


def main():
    os.makedirs(os.path.dirname(config.CMDB_CSV_PATH), exist_ok=True)
    db_path = config.DB_PATH
    csv_path = config.CMDB_CSV_PATH

    # Write CSV
    print(f"[generate_cmdb_dummy] Writing CSV to {csv_path}")
    fieldnames = ["asset_name", "asset_type", "vendor", "product", "version",
                  "eol_date", "location", "owner", "severity", "cve_ids", "cvss_score"]
    locations = ["Paris-DC1", "Paris-DC2", "Lyon-DC1", "Remote", "Cloud-AWS", "Cloud-Azure"]
    owners = ["IT-Infra", "IT-Security", "IT-Network", "Finance-IT", "HR-IT", "DevOps"]

    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for a in ASSETS:
            writer.writerow({
                "asset_name": a[0],
                "asset_type": a[1],
                "vendor": a[2],
                "product": a[3],
                "version": a[4],
                "eol_date": a[5],
                "location": random.choice(locations),
                "owner": random.choice(owners),
                "severity": a[6],
                "cve_ids": a[7],
                "cvss_score": a[8] if a[8] is not None else "",
            })
    print(f"[generate_cmdb_dummy] CSV written: {len(ASSETS)} assets")

    # Write SQLite historical snapshots
    print(f"[generate_cmdb_dummy] Initializing DB at {db_path}")
    init_db(db_path)
    conn = get_connection(db_path)

    now = datetime.now()
    snapshot_dates = [now - timedelta(weeks=i * 2) for i in range(5, -1, -1)]

    today = datetime.now().date()

    for idx, snap_date in enumerate(snapshot_dates):
        kpis = generate_snapshot_kpis(ASSETS, variation_seed=idx * 13)
        # Ensure no negative values
        kpis = {k: max(0, v) for k, v in kpis.items()}

        scan_id = str(uuid.uuid4())
        scan_date_str = snap_date.strftime("%Y-%m-%d")

        snapshot = {"scan_id": scan_id, "scan_date": scan_date_str, **kpis}
        insert_cmdb_snapshot(conn, snapshot)

        rows = []
        for a in ASSETS:
            asset_name, asset_type, vendor, product, version, eol_date_str, severity, cve_ids, cvss_score = a

            try:
                eol_date = datetime.strptime(eol_date_str, "%Y-%m-%d").date()
                is_eol = int(eol_date < today)
            except ValueError:
                is_eol = 0

            rows.append({
                "scan_id": scan_id,
                "asset_name": asset_name,
                "asset_type": asset_type,
                "vendor": vendor,
                "product": product,
                "version": version,
                "eol_date": eol_date_str,
                "is_eol": is_eol,
                "cve_ids": cve_ids,
                "severity": severity,
                "cvss_score": cvss_score,
            })

        insert_cmdb_assets(conn, rows)
        print(f"  Snapshot {scan_date_str}: {len(ASSETS)} assets, KPIs={kpis}")

    conn.close()
    print(f"[generate_cmdb_dummy] Done. 6 snapshots written to {db_path}")


if __name__ == "__main__":
    main()
