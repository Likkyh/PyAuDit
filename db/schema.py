import sqlite3
from datetime import datetime, timedelta


def init_db(db_path: str) -> None:
    """Create all tables if they don't exist."""
    conn = get_connection(db_path)
    cursor = conn.cursor()

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS ad_snapshots (
            scan_id TEXT PRIMARY KEY,
            scan_date TEXT NOT NULL,
            total_admin INTEGER DEFAULT 0,
            total_domain_admin INTEGER DEFAULT 0,
            total_users INTEGER DEFAULT 0,
            total_external INTEGER DEFAULT 0,
            total_service INTEGER DEFAULT 0,
            pwd_never_expires INTEGER DEFAULT 0,
            pwd_expiring_soon INTEGER DEFAULT 0,
            locked_disabled INTEGER DEFAULT 0,
            inactive_6m INTEGER DEFAULT 0,
            privilege_changed_7d INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS ad_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            username TEXT,
            display_name TEXT,
            account_type TEXT,
            ou TEXT,
            last_logon TEXT,
            pwd_last_set TEXT,
            pwd_never_expires INTEGER DEFAULT 0,
            is_locked INTEGER DEFAULT 0,
            is_disabled INTEGER DEFAULT 0,
            is_admin INTEGER DEFAULT 0,
            flags TEXT,
            FOREIGN KEY (scan_id) REFERENCES ad_snapshots(scan_id)
        );

        CREATE TABLE IF NOT EXISTS cmdb_snapshots (
            scan_id TEXT PRIMARY KEY,
            scan_date TEXT NOT NULL,
            vuln_critical INTEGER DEFAULT 0,
            vuln_high INTEGER DEFAULT 0,
            vuln_medium INTEGER DEFAULT 0,
            vuln_low INTEGER DEFAULT 0,
            eol_hardware INTEGER DEFAULT 0,
            eos_software INTEGER DEFAULT 0,
            total_assets INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS cmdb_assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            asset_name TEXT,
            asset_type TEXT,
            vendor TEXT,
            product TEXT,
            version TEXT,
            eol_date TEXT,
            is_eol INTEGER DEFAULT 0,
            cve_ids TEXT,
            severity TEXT,
            cvss_score REAL,
            FOREIGN KEY (scan_id) REFERENCES cmdb_snapshots(scan_id)
        );
    """)

    conn.commit()
    conn.close()


def get_connection(db_path: str) -> sqlite3.Connection:
    """Return a sqlite3 connection with row_factory set."""
    import os
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def insert_ad_snapshot(conn: sqlite3.Connection, data: dict) -> None:
    conn.execute("""
        INSERT OR REPLACE INTO ad_snapshots
        (scan_id, scan_date, total_admin, total_domain_admin, total_users,
         total_external, total_service, pwd_never_expires, pwd_expiring_soon,
         locked_disabled, inactive_6m, privilege_changed_7d)
        VALUES (:scan_id, :scan_date, :total_admin, :total_domain_admin, :total_users,
                :total_external, :total_service, :pwd_never_expires, :pwd_expiring_soon,
                :locked_disabled, :inactive_6m, :privilege_changed_7d)
    """, data)
    conn.commit()


def insert_ad_accounts(conn: sqlite3.Connection, rows: list[dict]) -> None:
    conn.executemany("""
        INSERT INTO ad_accounts
        (scan_id, username, display_name, account_type, ou, last_logon,
         pwd_last_set, pwd_never_expires, is_locked, is_disabled, is_admin, flags)
        VALUES (:scan_id, :username, :display_name, :account_type, :ou, :last_logon,
                :pwd_last_set, :pwd_never_expires, :is_locked, :is_disabled, :is_admin, :flags)
    """, rows)
    conn.commit()


def insert_cmdb_snapshot(conn: sqlite3.Connection, data: dict) -> None:
    conn.execute("""
        INSERT OR REPLACE INTO cmdb_snapshots
        (scan_id, scan_date, vuln_critical, vuln_high, vuln_medium, vuln_low,
         eol_hardware, eos_software, total_assets)
        VALUES (:scan_id, :scan_date, :vuln_critical, :vuln_high, :vuln_medium, :vuln_low,
                :eol_hardware, :eos_software, :total_assets)
    """, data)
    conn.commit()


def insert_cmdb_assets(conn: sqlite3.Connection, rows: list[dict]) -> None:
    conn.executemany("""
        INSERT INTO cmdb_assets
        (scan_id, asset_name, asset_type, vendor, product, version, eol_date,
         is_eol, cve_ids, severity, cvss_score)
        VALUES (:scan_id, :asset_name, :asset_type, :vendor, :product, :version, :eol_date,
                :is_eol, :cve_ids, :severity, :cvss_score)
    """, rows)
    conn.commit()


def query_ad_history(conn: sqlite3.Connection, days: int = 90) -> list[dict]:
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    cursor = conn.execute(
        "SELECT * FROM ad_snapshots WHERE scan_date >= ? ORDER BY scan_date ASC",
        (cutoff,)
    )
    return [dict(row) for row in cursor.fetchall()]


def query_cmdb_history(conn: sqlite3.Connection, days: int = 90) -> list[dict]:
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    cursor = conn.execute(
        "SELECT * FROM cmdb_snapshots WHERE scan_date >= ? ORDER BY scan_date ASC",
        (cutoff,)
    )
    return [dict(row) for row in cursor.fetchall()]


def query_latest_ad_accounts(conn: sqlite3.Connection) -> list[dict]:
    """Return accounts from the most recent scan."""
    cursor = conn.execute(
        "SELECT scan_id FROM ad_snapshots ORDER BY scan_date DESC LIMIT 1"
    )
    row = cursor.fetchone()
    if not row:
        return []
    scan_id = row["scan_id"]
    cursor = conn.execute(
        "SELECT * FROM ad_accounts WHERE scan_id = ?", (scan_id,)
    )
    return [dict(r) for r in cursor.fetchall()]


def query_latest_cmdb_assets(conn: sqlite3.Connection) -> list[dict]:
    """Return assets from the most recent scan."""
    cursor = conn.execute(
        "SELECT scan_id FROM cmdb_snapshots ORDER BY scan_date DESC LIMIT 1"
    )
    row = cursor.fetchone()
    if not row:
        return []
    scan_id = row["scan_id"]
    cursor = conn.execute(
        "SELECT * FROM cmdb_assets WHERE scan_id = ?", (scan_id,)
    )
    return [dict(r) for r in cursor.fetchall()]
