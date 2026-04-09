"""
Generate synthetic AD accounts and insert 6 historical snapshots into SQLite.
Run: python scripts/generate_ad_dummy.py
"""
import sys
import os
import uuid
import random
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from db.schema import init_db, get_connection, insert_ad_snapshot, insert_ad_accounts

random.seed(42)

FIRST_NAMES = [
    "Alice", "Bob", "Charlie", "Diana", "Eve", "Frank", "Grace", "Henri",
    "Isabelle", "Jacques", "Karen", "Laurent", "Marie", "Nicolas", "Olivia",
    "Pierre", "Quentin", "Rachel", "Sophie", "Thomas", "Ursula", "Victor",
    "Wendy", "Xavier", "Yves", "Zoe",
]
LAST_NAMES = [
    "Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit",
    "Durand", "Leroy", "Moreau", "Simon", "Laurent", "Lefebvre", "Michel",
    "Garcia", "David", "Bertrand", "Roux", "Vincent", "Fournier",
]

OUS = [
    "OU=Users,DC=corp,DC=example,DC=local",
    "OU=Admins,DC=corp,DC=example,DC=local",
    "OU=T0,DC=corp,DC=example,DC=local",
    "OU=External,DC=corp,DC=example,DC=local",
    "OU=ServiceAccounts,DC=corp,DC=example,DC=local",
    "OU=IT,OU=Users,DC=corp,DC=example,DC=local",
    "OU=Finance,OU=Users,DC=corp,DC=example,DC=local",
    "OU=HR,OU=Users,DC=corp,DC=example,DC=local",
]


def random_date(start_days_ago: int, end_days_ago: int = 0) -> str:
    delta = random.randint(end_days_ago, start_days_ago)
    return (datetime.now() - timedelta(days=delta)).strftime("%Y-%m-%d")


def generate_accounts(base_date: datetime) -> list[dict]:
    accounts = []

    # Domain admins (5)
    for i in range(5):
        fn = random.choice(FIRST_NAMES)
        ln = random.choice(LAST_NAMES)
        username = f"adm_{fn.lower()}.{ln.lower()}"
        accounts.append({
            "username": username,
            "display_name": f"{fn} {ln} (DA)",
            "account_type": "domain_admin",
            "ou": "OU=T0,DC=corp,DC=example,DC=local",
            "last_logon": (base_date - timedelta(days=random.randint(1, 30))).strftime("%Y-%m-%d"),
            "pwd_last_set": (base_date - timedelta(days=random.randint(10, 80))).strftime("%Y-%m-%d"),
            "pwd_never_expires": random.choice([0, 0, 1]),  # 1/3 chance
            "is_locked": 0,
            "is_disabled": 0,
            "is_admin": 1,
            "member_of": ["CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=local"],
            "when_changed": (base_date - timedelta(days=random.randint(1, 10))).strftime("%Y-%m-%d"),
        })

    # Admins (10)
    for i in range(10):
        fn = random.choice(FIRST_NAMES)
        ln = random.choice(LAST_NAMES)
        username = f"admin_{fn.lower()}{i}"
        accounts.append({
            "username": username,
            "display_name": f"{fn} {ln} (Admin)",
            "account_type": "admin",
            "ou": "OU=Admins,DC=corp,DC=example,DC=local",
            "last_logon": (base_date - timedelta(days=random.randint(1, 60))).strftime("%Y-%m-%d"),
            "pwd_last_set": (base_date - timedelta(days=random.randint(5, 120))).strftime("%Y-%m-%d"),
            "pwd_never_expires": random.choice([0, 1]),
            "is_locked": 0,
            "is_disabled": random.choice([0, 0, 0, 1]),
            "is_admin": 1,
            "member_of": ["CN=Admins,OU=Groups,DC=corp,DC=example,DC=local"],
            "when_changed": (base_date - timedelta(days=random.randint(1, 30))).strftime("%Y-%m-%d"),
        })

    # Service accounts (15)
    services = [
        "svc_backup", "svc_monitoring", "svc_deploy", "svc_scan", "svc_report",
        "svc_proxy", "svc_mail", "svc_db", "svc_web", "svc_vpn",
        "sa_jenkins", "sa_gitlab", "sa_ansible", "svc_antivirus", "svc_patch",
    ]
    for name in services:
        accounts.append({
            "username": name,
            "display_name": f"Service - {name}",
            "account_type": "service",
            "ou": "OU=ServiceAccounts,DC=corp,DC=example,DC=local",
            "last_logon": (base_date - timedelta(days=random.randint(0, 5))).strftime("%Y-%m-%d"),
            "pwd_last_set": (base_date - timedelta(days=random.randint(30, 365))).strftime("%Y-%m-%d"),
            "pwd_never_expires": 1,  # Service accounts almost always have non-expiring pwds
            "is_locked": 0,
            "is_disabled": 0,
            "is_admin": 0,
            "member_of": [],
            "when_changed": (base_date - timedelta(days=random.randint(30, 200))).strftime("%Y-%m-%d"),
        })

    # External accounts (15)
    externals = [
        "j.smith.ext", "m.jones.ext", "consultant1_ext", "vendor_tech.ext",
        "l.dupont-ext", "contractor_a.ext", "partner_b.ext", "ext_support1",
        "ext_support2", "ext_audit.ext", "j.doe-ext", "k.brown.ext",
        "ext_devops1", "outsource.web.ext", "ext_pentest1",
    ]
    for i, name in enumerate(externals):
        accounts.append({
            "username": name,
            "display_name": f"External - {name}",
            "account_type": "external",
            "ou": "OU=External,DC=corp,DC=example,DC=local",
            "last_logon": (base_date - timedelta(days=random.randint(1, 200))).strftime("%Y-%m-%d"),
            "pwd_last_set": (base_date - timedelta(days=random.randint(20, 180))).strftime("%Y-%m-%d"),
            "pwd_never_expires": random.choice([0, 0, 0, 1]),
            "is_locked": random.choice([0, 0, 0, 1]),
            "is_disabled": random.choice([0, 0, 1]),
            "is_admin": 0,
            "member_of": [],
            "when_changed": (base_date - timedelta(days=random.randint(10, 100))).strftime("%Y-%m-%d"),
        })

    # Regular users (105) — covers all edge cases
    user_count = 105
    for i in range(user_count):
        fn = random.choice(FIRST_NAMES)
        ln = random.choice(LAST_NAMES)
        username = f"{fn[0].lower()}.{ln.lower()}{i}"
        ou = random.choice([
            "OU=IT,OU=Users,DC=corp,DC=example,DC=local",
            "OU=Finance,OU=Users,DC=corp,DC=example,DC=local",
            "OU=HR,OU=Users,DC=corp,DC=example,DC=local",
            "OU=Users,DC=corp,DC=example,DC=local",
        ])

        # Sprinkle in various problematic states
        inactive = i % 7 == 0          # ~15 inactive accounts
        locked = i % 20 == 0           # ~5 locked
        disabled = i % 15 == 0         # ~7 disabled
        pwd_never = i % 10 == 0        # ~10 pwd never expires

        last_logon_days = random.randint(190, 400) if inactive else random.randint(1, 60)
        pwd_days = random.randint(5, 85) if not pwd_never else random.randint(200, 500)

        accounts.append({
            "username": username,
            "display_name": f"{fn} {ln}",
            "account_type": "user",
            "ou": ou,
            "last_logon": (base_date - timedelta(days=last_logon_days)).strftime("%Y-%m-%d"),
            "pwd_last_set": (base_date - timedelta(days=pwd_days)).strftime("%Y-%m-%d"),
            "pwd_never_expires": int(pwd_never),
            "is_locked": int(locked),
            "is_disabled": int(disabled),
            "is_admin": 0,
            "member_of": [],
            "when_changed": (base_date - timedelta(days=random.randint(5, 365))).strftime("%Y-%m-%d"),
        })

    return accounts


def compute_kpis_from_accounts(accounts: list[dict], base_date: datetime) -> dict:
    pwd_expiry_cutoff = base_date + timedelta(days=config.PWD_EXPIRY_WARN_DAYS)
    inactive_cutoff = base_date - timedelta(days=config.INACTIVE_DAYS)
    priv_change_cutoff = base_date - timedelta(days=config.PRIV_CHANGE_DAYS)

    kpis = {
        "total_admin": sum(1 for a in accounts if a["account_type"] == "admin"),
        "total_domain_admin": sum(1 for a in accounts if a["account_type"] == "domain_admin"),
        "total_users": sum(1 for a in accounts if a["account_type"] == "user"),
        "total_external": sum(1 for a in accounts if a["account_type"] == "external"),
        "total_service": sum(1 for a in accounts if a["account_type"] == "service"),
        "pwd_never_expires": sum(1 for a in accounts if a["pwd_never_expires"]),
        "locked_disabled": sum(1 for a in accounts if a["is_locked"] or a["is_disabled"]),
    }

    # pwd_expiring_soon
    expiring = 0
    for acc in accounts:
        if acc["pwd_never_expires"]:
            continue
        if not acc["pwd_last_set"]:
            continue
        try:
            last_set = datetime.strptime(acc["pwd_last_set"], "%Y-%m-%d")
            expiry = last_set + timedelta(days=90)
            if expiry <= pwd_expiry_cutoff:
                expiring += 1
        except ValueError:
            pass
    kpis["pwd_expiring_soon"] = expiring

    # inactive_6m
    inactive = 0
    for acc in accounts:
        if not acc["last_logon"]:
            inactive += 1
            continue
        try:
            last_dt = datetime.strptime(acc["last_logon"], "%Y-%m-%d")
            if last_dt < inactive_cutoff:
                inactive += 1
        except ValueError:
            pass
    kpis["inactive_6m"] = inactive

    # privilege_changed_7d
    priv_changes = 0
    for acc in accounts:
        if not acc["is_admin"]:
            continue
        if not acc["when_changed"]:
            continue
        try:
            changed_dt = datetime.strptime(acc["when_changed"], "%Y-%m-%d")
            if changed_dt >= priv_change_cutoff:
                priv_changes += 1
        except ValueError:
            pass
    kpis["privilege_changed_7d"] = priv_changes

    return kpis


def main():
    db_path = config.DB_PATH
    print(f"[generate_ad_dummy] Initializing DB at {db_path}")
    init_db(db_path)
    conn = get_connection(db_path)

    # Generate 6 historical snapshots spaced ~2 weeks apart
    now = datetime.now()
    snapshot_dates = [now - timedelta(weeks=i * 2) for i in range(5, -1, -1)]

    for snap_date in snapshot_dates:
        accounts = generate_accounts(snap_date)
        kpis = compute_kpis_from_accounts(accounts, snap_date)

        scan_id = str(uuid.uuid4())
        scan_date_str = snap_date.strftime("%Y-%m-%d")

        snapshot = {"scan_id": scan_id, "scan_date": scan_date_str, **kpis}
        insert_ad_snapshot(conn, snapshot)

        rows = []
        for acc in accounts:
            flags = []
            if acc["pwd_never_expires"]:
                flags.append("pwd_never_expires")
            if acc["is_locked"]:
                flags.append("locked")
            if acc["is_disabled"]:
                flags.append("disabled")
            rows.append({
                "scan_id": scan_id,
                "username": acc["username"],
                "display_name": acc["display_name"],
                "account_type": acc["account_type"],
                "ou": acc["ou"],
                "last_logon": acc["last_logon"],
                "pwd_last_set": acc["pwd_last_set"],
                "pwd_never_expires": acc["pwd_never_expires"],
                "is_locked": acc["is_locked"],
                "is_disabled": acc["is_disabled"],
                "is_admin": acc["is_admin"],
                "flags": ",".join(flags),
            })
        insert_ad_accounts(conn, rows)
        print(f"  Snapshot {scan_date_str}: {len(accounts)} accounts, KPIs={kpis}")

    conn.close()
    print(f"[generate_ad_dummy] Done. 6 snapshots written to {db_path}")


if __name__ == "__main__":
    main()
