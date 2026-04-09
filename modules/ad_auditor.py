"""
AD Auditor module.
Supports two modes:
  - live: connects to real LDAP/AD using ldap3
  - offline: reads existing accounts from SQLite (populated by dummy generator)
"""
import uuid
from datetime import datetime, timedelta
from typing import Optional

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from db.schema import (
    get_connection, init_db,
    insert_ad_snapshot, insert_ad_accounts,
    query_latest_ad_accounts,
)


# ---------------------------------------------------------------------------
# Live AD helpers
# ---------------------------------------------------------------------------

def connect_ad(server: str, user: str, password: str, base_dn: str):
    """Return an ldap3 Connection object."""
    from ldap3 import Server, Connection, ALL, NTLM
    srv = Server(server, get_info=ALL)
    conn = Connection(srv, user=user, password=password, authentication=NTLM, auto_bind=True)
    return conn, base_dn


def fetch_all_accounts(ldap_conn, base_dn: str) -> list[dict]:
    """Fetch all user accounts from AD via LDAP."""
    from ldap3 import ALL_ATTRIBUTES
    ldap_conn.search(
        search_base=base_dn,
        search_filter="(objectClass=user)",
        attributes=ALL_ATTRIBUTES,
    )
    accounts = []
    for entry in ldap_conn.entries:
        accounts.append({
            "username": str(entry.sAMAccountName),
            "display_name": str(entry.displayName),
            "ou": str(entry.distinguishedName),
            "last_logon": _parse_ad_date(entry.lastLogon),
            "pwd_last_set": _parse_ad_date(entry.pwdLastSet),
            "pwd_never_expires": bool(int(entry.userAccountControl.value) & 0x10000),
            "is_locked": bool(entry.lockoutTime and int(str(entry.lockoutTime)) > 0),
            "is_disabled": bool(int(entry.userAccountControl.value) & 0x0002),
            "member_of": [str(g) for g in entry.memberOf] if entry.memberOf else [],
            "when_changed": _parse_ad_date(entry.whenChanged),
        })
    return accounts


def _parse_ad_date(value) -> Optional[str]:
    """Convert AD FILETIME or datetime to ISO string."""
    if not value or str(value) in ("", "None", "0"):
        return None
    try:
        if hasattr(value, "value") and isinstance(value.value, datetime):
            return value.value.strftime("%Y-%m-%d")
        if isinstance(value, datetime):
            return value.strftime("%Y-%m-%d")
        # AD FILETIME (100-nanosecond intervals since 1601-01-01)
        ts = int(str(value))
        if ts == 0:
            return None
        epoch = datetime(1601, 1, 1)
        dt = epoch + timedelta(microseconds=ts // 10)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return str(value)


# ---------------------------------------------------------------------------
# Classification & flagging
# ---------------------------------------------------------------------------

def classify_accounts(accounts: list[dict]) -> list[dict]:
    """Annotate each account with account_type and is_admin."""
    for acc in accounts:
        ou = acc.get("ou", "")
        username = acc.get("username", "").lower()
        member_of = [g.upper() for g in acc.get("member_of", [])]

        is_domain_admin = any("DOMAIN ADMINS" in g for g in member_of)
        is_admin = any(
            any(pat.upper() in g for g in member_of)
            for pat in config.ADMIN_OU_PATTERNS
        ) or is_domain_admin or any(pat.upper() in ou.upper() for pat in config.ADMIN_OU_PATTERNS)

        acc["is_admin"] = int(is_admin)
        acc["is_domain_admin"] = int(is_domain_admin)

        if any(username.startswith(p) for p in config.SERVICE_ACCOUNT_PREFIXES):
            acc["account_type"] = "service"
        elif any(
            username.endswith(s) for s in config.EXTERNAL_ACCOUNT_SUFFIXES
        ) or any(pat.upper() in ou.upper() for pat in config.EXTERNAL_OU_PATTERNS):
            acc["account_type"] = "external"
        elif is_domain_admin:
            acc["account_type"] = "domain_admin"
        elif is_admin:
            acc["account_type"] = "admin"
        else:
            acc["account_type"] = "user"

    return accounts


def flag_pwd_never_expires(accounts: list[dict]) -> list[dict]:
    return [a for a in accounts if a.get("pwd_never_expires")]


def flag_expiring_soon(accounts: list[dict], days: int = None) -> list[dict]:
    days = days or config.PWD_EXPIRY_WARN_DAYS
    threshold = datetime.now() + timedelta(days=days)
    result = []
    for acc in accounts:
        if acc.get("pwd_never_expires"):
            continue
        pwd_last_set = acc.get("pwd_last_set")
        if not pwd_last_set:
            continue
        try:
            last_set = datetime.strptime(pwd_last_set, "%Y-%m-%d")
            # Assume 90-day max password age (common default)
            expiry = last_set + timedelta(days=90)
            if expiry <= threshold:
                result.append(acc)
        except ValueError:
            pass
    return result


def flag_locked_or_disabled(accounts: list[dict], inactive_days: int = None) -> list[dict]:
    return [a for a in accounts if a.get("is_locked") or a.get("is_disabled")]


def flag_inactive(accounts: list[dict], days: int = None) -> list[dict]:
    days = days or config.INACTIVE_DAYS
    cutoff = datetime.now() - timedelta(days=days)
    result = []
    for acc in accounts:
        last_logon = acc.get("last_logon")
        if not last_logon:
            result.append(acc)
            continue
        try:
            last_dt = datetime.strptime(last_logon, "%Y-%m-%d")
            if last_dt < cutoff:
                result.append(acc)
        except ValueError:
            pass
    return result


def flag_privilege_changes(accounts: list[dict], days: int = None) -> list[dict]:
    days = days or config.PRIV_CHANGE_DAYS
    cutoff = datetime.now() - timedelta(days=days)
    result = []
    for acc in accounts:
        when_changed = acc.get("when_changed")
        if not when_changed:
            continue
        try:
            changed_dt = datetime.strptime(when_changed, "%Y-%m-%d")
            if changed_dt >= cutoff and acc.get("is_admin"):
                result.append(acc)
        except ValueError:
            pass
    return result


def compute_kpis(accounts: list[dict]) -> dict:
    return {
        "total_admin": sum(1 for a in accounts if a.get("account_type") == "admin"),
        "total_domain_admin": sum(1 for a in accounts if a.get("account_type") == "domain_admin"),
        "total_users": sum(1 for a in accounts if a.get("account_type") == "user"),
        "total_external": sum(1 for a in accounts if a.get("account_type") == "external"),
        "total_service": sum(1 for a in accounts if a.get("account_type") == "service"),
        "pwd_never_expires": len(flag_pwd_never_expires(accounts)),
        "pwd_expiring_soon": len(flag_expiring_soon(accounts)),
        "locked_disabled": len(flag_locked_or_disabled(accounts)),
        "inactive_6m": len(flag_inactive(accounts)),
        "privilege_changed_7d": len(flag_privilege_changes(accounts)),
    }


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_audit(db_path: str, live: bool = False, **ad_params) -> dict:
    """
    Run the AD audit and save results to DB.
    Returns the computed KPIs dict.
    """
    init_db(db_path)
    conn = get_connection(db_path)

    if live:
        server = ad_params.get("server", config.AD_SERVER)
        user = ad_params.get("user", config.AD_USER)
        password = ad_params.get("password", config.AD_PASSWORD)
        base_dn = ad_params.get("base_dn", config.AD_BASE_DN)
        ldap_conn, base_dn = connect_ad(server, user, password, base_dn)
        accounts = fetch_all_accounts(ldap_conn, base_dn)
        accounts = classify_accounts(accounts)
    else:
        # Offline mode: read latest accounts from SQLite (account_type already set)
        accounts = query_latest_ad_accounts(conn)
        if not accounts:
            print("[AD Auditor] No existing accounts in DB. Run generate_ad_dummy.py first.")
            conn.close()
            return {}
        accounts = [dict(a) for a in accounts]
    kpis = compute_kpis(accounts)

    scan_id = str(uuid.uuid4())
    scan_date = datetime.now().strftime("%Y-%m-%d")

    snapshot = {"scan_id": scan_id, "scan_date": scan_date, **kpis}
    insert_ad_snapshot(conn, snapshot)

    # Save detailed accounts for this scan
    rows = []
    for acc in accounts:
        flags = []
        if acc.get("pwd_never_expires"):
            flags.append("pwd_never_expires")
        if acc.get("is_locked"):
            flags.append("locked")
        if acc.get("is_disabled"):
            flags.append("disabled")
        rows.append({
            "scan_id": scan_id,
            "username": acc.get("username", ""),
            "display_name": acc.get("display_name", ""),
            "account_type": acc.get("account_type", "user"),
            "ou": acc.get("ou", ""),
            "last_logon": acc.get("last_logon"),
            "pwd_last_set": acc.get("pwd_last_set"),
            "pwd_never_expires": int(bool(acc.get("pwd_never_expires"))),
            "is_locked": int(bool(acc.get("is_locked"))),
            "is_disabled": int(bool(acc.get("is_disabled"))),
            "is_admin": int(bool(acc.get("is_admin"))),
            "flags": ",".join(flags),
        })
    insert_ad_accounts(conn, rows)
    conn.close()

    print(f"[AD Auditor] Scan {scan_id} saved. KPIs: {kpis}")
    return kpis
