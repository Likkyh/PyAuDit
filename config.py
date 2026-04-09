import os

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "data", "audit.db")
CMDB_CSV_PATH = os.path.join(BASE_DIR, "data", "cmdb_bidouille_export.csv")

# Active Directory connection params
AD_SERVER = os.getenv("AD_SERVER", "ldap://dc.example.local")
AD_USER = os.getenv("AD_USER", "CN=svc_audit,OU=ServiceAccounts,DC=example,DC=local")
AD_PASSWORD = os.getenv("AD_PASSWORD", "changeme")
AD_BASE_DN = os.getenv("AD_BASE_DN", "DC=example,DC=local")

# Account classification
ADMIN_OU_PATTERNS = ["OU=Admins", "OU=Domain Admins", "OU=T0"]
EXTERNAL_OU_PATTERNS = ["OU=External", "OU=Contractors", "OU=Partners"]
SERVICE_ACCOUNT_PREFIXES = ["svc_", "svc-", "srv_", "sa_"]
EXTERNAL_ACCOUNT_SUFFIXES = [".ext", "_ext", "-ext"]

# Thresholds
PWD_EXPIRY_WARN_DAYS = 90      # Warn if password expires within N days
INACTIVE_DAYS = 180            # Flag accounts inactive for N days
LOCKED_DAYS = 30               # Flag accounts locked for N days
PRIV_CHANGE_DAYS = 7           # Flag privilege changes in last N days

# NVD API
NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")  # Optional, increases rate limit
NVD_RATE_LIMIT_DELAY = 6       # Seconds between requests without API key (0.6 with key)

# EOL reference: product -> EOL date (YYYY-MM-DD)
EOL_REFERENCE = {
    "Windows Server 2003": "2015-07-14",
    "Windows Server 2008": "2020-01-14",
    "Windows Server 2008 R2": "2020-01-14",
    "Windows Server 2012": "2023-10-10",
    "Windows Server 2012 R2": "2023-10-10",
    "Windows Server 2016": "2027-01-12",
    "Windows Server 2019": "2029-01-09",
    "Windows Server 2022": "2031-10-14",
    "CentOS 6": "2020-11-30",
    "CentOS 7": "2024-06-30",
    "CentOS 8": "2021-12-31",
    "Ubuntu 14.04": "2019-04-25",
    "Ubuntu 16.04": "2021-04-30",
    "Ubuntu 18.04": "2023-04-30",
    "Ubuntu 20.04": "2025-04-30",
    "Ubuntu 22.04": "2027-04-30",
    "Debian 9": "2022-06-30",
    "Debian 10": "2024-06-30",
    "Debian 11": "2026-06-30",
    "Apache 2.4.49": "2021-10-04",
    "Apache 2.4.50": "2021-10-07",
    "Log4j 2.14.1": "2021-12-10",
    "OpenSSL 1.0.2": "2019-12-31",
    "OpenSSL 1.1.0": "2019-09-11",
    "PHP 7.4": "2022-11-28",
    "PHP 8.0": "2023-11-26",
}
