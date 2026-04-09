"""
pyAudit — Streamlit Dashboard
Run: streamlit run dashboard/app.py
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

import config
from db.schema import (
    get_connection, init_db,
    query_ad_history, query_cmdb_history,
    query_latest_ad_accounts, query_latest_cmdb_assets,
)

st.set_page_config(
    page_title="pyAudit — Security Dashboard",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Sidebar navigation
# ---------------------------------------------------------------------------
st.sidebar.title("🔒 pyAudit")
st.sidebar.markdown("Security Auditing Toolkit")
page = st.sidebar.radio(
    "Navigation",
    ["AD Audit Dashboard", "CMDB Vulnerability Dashboard"],
    index=0,
)
st.sidebar.markdown("---")
st.sidebar.caption(f"DB: `{config.DB_PATH}`")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_db():
    """Ensure DB exists and return connection."""
    if not os.path.exists(config.DB_PATH):
        st.error(
            f"Database not found at `{config.DB_PATH}`. "
            "Run `python scripts/generate_ad_dummy.py` and `python scripts/generate_cmdb_dummy.py` first."
        )
        st.stop()
    init_db(config.DB_PATH)
    return get_connection(config.DB_PATH)


def metric_card(label: str, value, delta=None, delta_color="normal"):
    st.metric(label=label, value=value, delta=delta, delta_color=delta_color)


# ---------------------------------------------------------------------------
# Page 1 — AD Audit Dashboard
# ---------------------------------------------------------------------------

def page_ad():
    st.title("Active Directory Audit Dashboard")

    conn = load_db()

    # --- Latest snapshot KPIs ---
    history = query_ad_history(conn, days=365)
    if not history:
        st.warning("No AD audit data found. Run: `python scripts/generate_ad_dummy.py`")
        conn.close()
        return

    latest = history[-1]
    prev = history[-2] if len(history) > 1 else None

    st.subheader("Account Overview")
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        delta = (latest["total_admin"] - prev["total_admin"]) if prev else None
        metric_card("Admins", latest["total_admin"], delta)
    with col2:
        delta = (latest["total_domain_admin"] - prev["total_domain_admin"]) if prev else None
        metric_card("Domain Admins", latest["total_domain_admin"], delta)
    with col3:
        delta = (latest["total_users"] - prev["total_users"]) if prev else None
        metric_card("Users", latest["total_users"], delta)
    with col4:
        delta = (latest["total_external"] - prev["total_external"]) if prev else None
        metric_card("External", latest["total_external"], delta)
    with col5:
        delta = (latest["total_service"] - prev["total_service"]) if prev else None
        metric_card("Service Accounts", latest["total_service"], delta)

    # --- Alert cards ---
    st.subheader("Security Alerts")
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        metric_card(
            "Pwd Never Expires",
            latest["pwd_never_expires"],
            delta=(latest["pwd_never_expires"] - prev["pwd_never_expires"]) if prev else None,
            delta_color="inverse",
        )
    with col2:
        metric_card(
            "Pwd Expiring Soon",
            latest["pwd_expiring_soon"],
            delta=(latest["pwd_expiring_soon"] - prev["pwd_expiring_soon"]) if prev else None,
            delta_color="inverse",
        )
    with col3:
        metric_card(
            "Locked / Disabled",
            latest["locked_disabled"],
            delta=(latest["locked_disabled"] - prev["locked_disabled"]) if prev else None,
            delta_color="inverse",
        )
    with col4:
        metric_card(
            "Inactive (6m+)",
            latest["inactive_6m"],
            delta=(latest["inactive_6m"] - prev["inactive_6m"]) if prev else None,
            delta_color="inverse",
        )
    with col5:
        metric_card(
            "Priv. Changes (7d)",
            latest["privilege_changed_7d"],
            delta=(latest["privilege_changed_7d"] - prev["privilege_changed_7d"]) if prev else None,
            delta_color="inverse",
        )

    # --- Time-series chart ---
    st.subheader("KPI Evolution (Last 90 days)")
    df_history = pd.DataFrame(history)
    df_history["scan_date"] = pd.to_datetime(df_history["scan_date"])

    kpi_options = {
        "Account Counts": ["total_admin", "total_domain_admin", "total_users", "total_external", "total_service"],
        "Security Flags": ["pwd_never_expires", "pwd_expiring_soon", "locked_disabled", "inactive_6m", "privilege_changed_7d"],
    }
    chart_mode = st.selectbox("Chart view", list(kpi_options.keys()))
    cols_to_plot = kpi_options[chart_mode]

    fig = go.Figure()
    colors = px.colors.qualitative.Set2
    for i, col in enumerate(cols_to_plot):
        if col in df_history.columns:
            fig.add_trace(go.Scatter(
                x=df_history["scan_date"],
                y=df_history[col],
                mode="lines+markers",
                name=col.replace("_", " ").title(),
                line=dict(color=colors[i % len(colors)], width=2),
                marker=dict(size=6),
            ))
    fig.update_layout(
        xaxis_title="Date",
        yaxis_title="Count",
        hovermode="x unified",
        height=400,
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        margin=dict(l=40, r=40, t=40, b=40),
    )
    st.plotly_chart(fig, use_container_width=True)

    # --- Account detail table ---
    st.subheader("Account Detail")
    accounts = query_latest_ad_accounts(conn)
    conn.close()

    if not accounts:
        st.info("No account detail data available.")
        return

    df_accounts = pd.DataFrame(accounts)

    # Filters
    col1, col2, col3 = st.columns(3)
    with col1:
        type_filter = st.multiselect(
            "Account Type",
            options=df_accounts["account_type"].unique().tolist(),
            default=df_accounts["account_type"].unique().tolist(),
        )
    with col2:
        flag_options = ["pwd_never_expires", "is_locked", "is_disabled", "is_admin"]
        flag_filter = st.multiselect("Filter by flag", options=flag_options)
    with col3:
        search = st.text_input("Search username / display name")

    filtered = df_accounts[df_accounts["account_type"].isin(type_filter)]
    for flag in flag_filter:
        if flag in filtered.columns:
            filtered = filtered[filtered[flag] == 1]
    if search:
        mask = (
            filtered["username"].str.contains(search, case=False, na=False) |
            filtered["display_name"].str.contains(search, case=False, na=False)
        )
        filtered = filtered[mask]

    display_cols = ["username", "display_name", "account_type", "ou",
                    "last_logon", "pwd_last_set", "pwd_never_expires",
                    "is_locked", "is_disabled", "is_admin", "flags"]
    display_cols = [c for c in display_cols if c in filtered.columns]

    st.dataframe(filtered[display_cols], use_container_width=True, height=400)
    st.caption(f"Showing {len(filtered)} of {len(df_accounts)} accounts")


# ---------------------------------------------------------------------------
# Page 2 — CMDB Vulnerability Dashboard
# ---------------------------------------------------------------------------

def page_cmdb():
    st.title("CMDB Vulnerability Dashboard")

    conn = load_db()

    history = query_cmdb_history(conn, days=365)
    if not history:
        st.warning("No CMDB data found. Run: `python scripts/generate_cmdb_dummy.py`")
        conn.close()
        return

    latest = history[-1]
    prev = history[-2] if len(history) > 1 else None

    # --- KPI cards ---
    st.subheader("Asset & Vulnerability Overview")
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        metric_card("Total Assets", latest["total_assets"])
    with col2:
        metric_card(
            "EOL Hardware",
            latest["eol_hardware"],
            delta=(latest["eol_hardware"] - prev["eol_hardware"]) if prev else None,
            delta_color="inverse",
        )
    with col3:
        metric_card(
            "EOS Software",
            latest["eos_software"],
            delta=(latest["eos_software"] - prev["eos_software"]) if prev else None,
            delta_color="inverse",
        )
    with col4:
        metric_card(
            "Critical Vulns",
            latest["vuln_critical"],
            delta=(latest["vuln_critical"] - prev["vuln_critical"]) if prev else None,
            delta_color="inverse",
        )
    with col5:
        metric_card(
            "High Vulns",
            latest["vuln_high"],
            delta=(latest["vuln_high"] - prev["vuln_high"]) if prev else None,
            delta_color="inverse",
        )

    # --- Charts ---
    col_left, col_right = st.columns([2, 1])

    with col_left:
        st.subheader("Vulnerability Severity Evolution")
        df_hist = pd.DataFrame(history)
        df_hist["scan_date"] = pd.to_datetime(df_hist["scan_date"])

        fig = go.Figure()
        severity_colors = {
            "vuln_critical": "#d32f2f",
            "vuln_high": "#f57c00",
            "vuln_medium": "#fbc02d",
            "vuln_low": "#388e3c",
        }
        for col, color in severity_colors.items():
            if col in df_hist.columns:
                fig.add_trace(go.Bar(
                    name=col.replace("vuln_", "").title(),
                    x=df_hist["scan_date"],
                    y=df_hist[col],
                    marker_color=color,
                ))
        fig.update_layout(
            barmode="stack",
            xaxis_title="Date",
            yaxis_title="Vulnerability Count",
            height=350,
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
            margin=dict(l=40, r=40, t=40, b=40),
        )
        st.plotly_chart(fig, use_container_width=True)

    with col_right:
        st.subheader("Asset Breakdown")
        assets = query_latest_cmdb_assets(conn)
        conn.close()

        if assets:
            df_assets = pd.DataFrame(assets)
            type_counts = df_assets["asset_type"].value_counts().reset_index()
            type_counts.columns = ["asset_type", "count"]

            fig_pie = px.pie(
                type_counts,
                values="count",
                names="asset_type",
                color_discrete_sequence=px.colors.qualitative.Set3,
                height=350,
            )
            fig_pie.update_traces(textposition="inside", textinfo="percent+label")
            fig_pie.update_layout(margin=dict(l=20, r=20, t=40, b=20), showlegend=False)
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("No asset data available.")

    # --- Asset table ---
    if not assets:
        return

    st.subheader("Asset Detail")

    # Filters
    col1, col2, col3 = st.columns(3)
    with col1:
        type_filter = st.multiselect(
            "Asset Type",
            options=df_assets["asset_type"].unique().tolist(),
            default=df_assets["asset_type"].unique().tolist(),
            key="cmdb_type_filter",
        )
    with col2:
        sev_options = df_assets["severity"].unique().tolist()
        sev_filter = st.multiselect(
            "Severity",
            options=sev_options,
            default=sev_options,
            key="cmdb_sev_filter",
        )
    with col3:
        eol_only = st.checkbox("Show EOL/EOS only")

    filtered = df_assets[
        df_assets["asset_type"].isin(type_filter) &
        df_assets["severity"].isin(sev_filter)
    ]
    if eol_only:
        filtered = filtered[filtered["is_eol"] == 1]

    # Sort by CVSS score descending
    if "cvss_score" in filtered.columns:
        filtered = filtered.sort_values("cvss_score", ascending=False, na_position="last")

    display_cols = ["asset_name", "asset_type", "vendor", "product", "version",
                    "eol_date", "is_eol", "severity", "cvss_score", "cve_ids"]
    display_cols = [c for c in display_cols if c in filtered.columns]

    # Style the severity column
    def highlight_severity(val):
        colors_map = {
            "CRITICAL": "background-color: #ffcdd2",
            "HIGH": "background-color: #ffe0b2",
            "MEDIUM": "background-color: #fff9c4",
            "LOW": "background-color: #c8e6c9",
        }
        return colors_map.get(val, "")

    styled = filtered[display_cols].style.applymap(
        highlight_severity, subset=["severity"] if "severity" in display_cols else []
    )
    st.dataframe(styled, use_container_width=True, height=450)
    st.caption(f"Showing {len(filtered)} of {len(df_assets)} assets")


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
if page == "AD Audit Dashboard":
    page_ad()
elif page == "CMDB Vulnerability Dashboard":
    page_cmdb()
