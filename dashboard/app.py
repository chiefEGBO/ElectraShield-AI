from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import html
import json
import re
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.services import api_client

WAT_TZ = ZoneInfo("Africa/Lagos")

NAV_PAGES = [
    "Security Overview",
    "Threat Monitoring",
    "AI/ML Analytics",
    "Incident Management",
    "Asset & Infrastructure Monitoring",
    "Availability Monitoring",
    "Resilience Operations",
    "Offline Queue",
    "Audit & Compliance",
]

st.set_page_config(
    page_title="ElectraShield AI — Security Operations Centre",
    layout="wide",
    initial_sidebar_state="expanded",
)


def load_css() -> None:
    css_path = Path(__file__).parent / "assets" / "style.css"
    if css_path.exists():
        st.markdown(f"<style>{css_path.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def render_html(raw: str) -> None:
    clean = "".join(line.strip() for line in raw.splitlines())
    st.markdown(clean, unsafe_allow_html=True)


def extract_timestamp(row: dict[str, Any]) -> Any:
    for key in ("timestamp", "created_at", "occurred_at", "detected_at", "queued_at"):
        if row.get(key):
            return row.get(key)
    return None


def extract_source(row: dict[str, Any]) -> str:
    for key in (
        "source_id",
        "source_identifier",
        "submission_reference",
        "service_name",
        "asset_code",
        "source_ip",
        "source",
    ):
        val = row.get(key)
        if val not in (None, "", "None", "null"):
            return str(val)
    return "Electoral-Node"


def format_wat(ts: Any) -> str:
    if not ts:
        return datetime.now(WAT_TZ).strftime("%Y-%m-%d %H:%M:%S WAT")
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(WAT_TZ).strftime("%Y-%m-%d %H:%M:%S WAT")
    except Exception:
        return str(ts)



def render_table(data: Any, use_container_width: bool = True, hide_index: bool = True, **kwargs: Any) -> None:
    """Render a read-only HTML table; avoids the Streamlit grid's floating cell editor."""
    if data is None:
        st.info("No records to display.")
        return
    if isinstance(data, pd.DataFrame):
        frame = data.copy()
    else:
        frame = pd.DataFrame(data)
    if frame.empty:
        st.info("No records to display.")
        return
    table_html = frame.to_html(index=not hide_index, escape=True, border=0,
                               classes="electra-static-table", na_rep="—")
    st.markdown(f'<div class="electra-table-scroll">{table_html}</div>', unsafe_allow_html=True)

def metric_card(label: str, value: Any, description: str, accent: str = "") -> None:
    accent_class = f" card-{accent}" if accent in {"critical", "warning"} else ""
    render_html(
        f'<div class="overview-card{accent_class}">'
        f'<div class="overview-card-label">{html.escape(str(label))}</div>'
        f'<div class="overview-card-value">{html.escape(str(value))}</div>'
        f'<div class="overview-card-description">{html.escape(str(description))}</div>'
        f'</div>'
    )


def summary_panel(title: str, rows: list[tuple[str, str, Any]], empty_msg: str) -> None:
    if not rows:
        body = f'<div class="summary-empty">{html.escape(empty_msg)}</div>'
    else:
        body = "".join(
            f'<div class="summary-row">'
            f'<div><div class="summary-row-title">{html.escape(str(r_title))}</div>'
            f'<div class="summary-row-description">{html.escape(str(r_desc))}</div></div>'
            f'<div class="summary-row-value">{html.escape(str(r_val))}</div>'
            f'</div>'
            for r_title, r_desc, r_val in rows
        )

    render_html(
        f'<div class="summary-panel">'
        f'<div class="summary-panel-title">{html.escape(str(title))}</div>'
        f'{body}'
        f'</div>'
    )


def fetch_telemetry_bundle() -> dict[str, Any]:
    health = api_client.get_health()
    db_health = api_client.get_database_health()
    events = api_client.get_events(limit=250)
    alerts = api_client.get_alerts(limit=250)
    incidents = api_client.get_incidents(limit=250)
    assets = api_client.get_assets(limit=1000)
    geo_stats = api_client.get_geography_statistics()
    response_actions = api_client.get_response_actions(limit=250)
    offline_subs = api_client.get_offline_submissions(limit=250)
    audit_logs = api_client.get_audit_logs(limit=250)

    return {
        "health": health,
        "db_health": db_health,
        "events": events,
        "alerts": alerts,
        "incidents": incidents,
        "assets": assets,
        "geo_stats": geo_stats if isinstance(geo_stats, dict) else {},
        "response_actions": response_actions,
        "offline_subs": offline_subs,
        "audit_logs": audit_logs,
        "synced_at": datetime.now(WAT_TZ).strftime("%H:%M:%S WAT"),
    }


def render_sidebar(active_page: str) -> str:
    with st.sidebar:
        render_html(
            '<div class="brand-container">'
            '<div class="brand-title">ELECTRA<span class="brand-accent">SHIELD</span></div>'
            '<div class="brand-subtitle">AI SECURITY OPERATIONS</div>'
            '</div>'
        )

        selected = active_page
        for page in NAV_PAGES:
            btn_type = "primary" if page == active_page else "secondary"
            if st.button(page, key=f"nav_{page}", type=btn_type, use_container_width=True):
                selected = page
                st.session_state["active_page"] = page
                st.rerun()

        render_html(
            '<div class="sidebar-footer">'
            '<div class="footer-brand">ElectraShield AI</div>'
            '<div class="footer-sub">Electoral Cybersecurity Platform</div>'
            '<div class="footer-meta">Simulated Environment • v0.1.0</div>'
            '</div>'
        )
    return selected


def render_top_header(bundle: dict[str, Any]) -> None:
    api_ok = str(bundle.get("health", {}).get("status", "")).lower() in {
        "healthy",
        "ok",
        "operational",
    }
    db_ok = str(bundle.get("db_health", {}).get("status", "")).lower() in {
        "healthy",
        "ok",
        "connected",
    }

    api_pill = (
        '<span class="telemetry-pill pill-ok">• API ONLINE</span>'
        if api_ok
        else '<span class="telemetry-pill pill-err">• API OFFLINE</span>'
    )
    db_pill = (
        '<span class="telemetry-pill pill-ok">• DB CONNECTED</span>'
        if db_ok
        else '<span class="telemetry-pill pill-err">• DB DISCONNECTED</span>'
    )

    col_left, col_mid, col_right = st.columns([6.5, 1.8, 1.4], vertical_alignment="center")
    with col_left:
        render_html(
            '<div class="soc-header-block">'
            '<div class="main-header-title">Security Operations Centre</div>'
            '<div class="main-header-subtitle">Electoral infrastructure monitoring, threat intelligence, and incident response</div>'
            f'<div class="telemetry-strip">{api_pill}{db_pill}'
            f'<span class="telemetry-meta">Last Synced: <strong>{html.escape(str(bundle.get("synced_at", "—")))}</strong></span>'
            '</div></div>'
        )
    with col_mid:
        render_html(
            '<div class="header-tag-wrap"><div class="header-tag">COMMAND CENTRE</div></div>'
        )
    with col_right:
        refresh_clicked = st.button("↻ Refresh", key="global_refresh_btn", use_container_width=True)

    if refresh_clicked:
        st.rerun()


def render_security_overview(bundle: dict[str, Any]) -> None:
    events = bundle["events"]
    alerts = bundle["alerts"]
    incidents = bundle["incidents"]
    assets = bundle["assets"]
    geo_stats = bundle["geo_stats"]

    render_html('<div class="page-title">Security Overview</div>')
    render_html('<div class="section-heading">Operational Summary</div>')

    crit_alerts = sum(
        1 for a in alerts if str(a.get("severity", "")).lower() == "critical"
    )
    active_assets = sum(
        1 for a in assets if str(a.get("status", "")).lower() == "active"
    )
    pu_count = geo_stats.get("polling_units", 0)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric_card("SECURITY EVENTS", len(events), "Total ingested telemetry events")
    with c2:
        metric_card(
            "DETECTION ALERTS",
            len(alerts),
            f"{crit_alerts} critical severity signals",
            accent="critical" if crit_alerts > 0 else "",
        )
    with c3:
        metric_card(
            "ACTIVE INCIDENTS",
            len(incidents),
            f"{len(incidents)} total tracked incidents",
        )
    with c4:
        metric_card(
            "ACTIVE / TOTAL ASSETS",
            f"{active_assets} / {len(assets)}",
            f"{len(assets) - active_assets} require attention; {pu_count} polling units mapped",
        )

    chart_col, sev_col = st.columns([6.3, 3.7])
    with chart_col:
        render_html(
            '<div class="section-header-row"><div class="section-heading">Security Event Timeline</div>'
            '<div class="section-sub">Daily event count by severity</div></div>'
        )
        if events:
            df_ev = pd.DataFrame(events)
            timestamp_values = df_ev.apply(
                lambda row: extract_timestamp(row.to_dict()), axis=1
            )
            df_ev["sev"] = (
                df_ev.get("severity", pd.Series("Info", index=df_ev.index))
                .fillna("Info")
                .astype(str)
                .str.strip()
                .str.title()
            )
            parsed_dt = pd.to_datetime(
                timestamp_values, format="mixed", errors="coerce", utc=True
            )
            df_ev["dt"] = parsed_dt.dt.tz_convert(WAT_TZ).dt.date
            if df_ev["dt"].notna().any():
                grouped = (
                    df_ev.dropna(subset=["dt"])
                    .groupby(["dt", "sev"])
                    .size()
                    .reset_index(name="count")
                )
            else:
                grouped = pd.DataFrame()

            if grouped.empty:
                st.info("Security events are available, but none contain a valid event timestamp for the timeline.")
            else:
                severity_order = ["Critical", "High", "Medium", "Low", "Info", "Unknown"]
                grouped["sev"] = pd.Categorical(grouped["sev"], categories=severity_order, ordered=True)
                grouped = grouped.sort_values(["dt", "sev"])
                fig = px.bar(
                    grouped,
                    x="dt",
                    y="count",
                    color="sev",
                    barmode="group",
                    category_orders={"sev": severity_order},
                    labels={"dt": "Date (West Africa Time)", "count": "Number of events", "sev": "Severity"},
                    color_discrete_map={
                        "Critical": "#DC2626",
                        "High": "#EA580C",
                        "Medium": "#D97706",
                        "Low": "#059669",
                        "Info": "#64748B",
                        "Unknown": "#94A3B8",
                    },
                )
                fig.update_layout(
                    height=320,
                    margin=dict(l=12, r=12, t=24, b=12),
                    paper_bgcolor="#FFFFFF",
                    plot_bgcolor="#FFFFFF",
                    legend_title_text="Severity",
                    xaxis_title="Date (WAT)",
                    yaxis_title="Number of events",
                    bargap=0.22,
                )
                fig.update_yaxes(rangemode="tozero", dtick=1)
                st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No security events recorded yet.")

    with sev_col:
        render_html('<div class="section-heading">Severity Distribution</div>')
        ev_sev = Counter(str(e.get("severity", "Unknown")).title() for e in events)
        al_sev = Counter(str(a.get("severity", "Unknown")).title() for a in alerts)
        summary_panel(
            "SECURITY EVENTS",
            [(k, "Recorded entries", v) for k, v in ev_sev.most_common()],
            "No security events.",
        )
        summary_panel(
            "DETECTION ALERTS",
            [(k, "Recorded entries", v) for k, v in al_sev.most_common()],
            "No detection alerts.",
        )

    render_html('<div class="section-heading">Incident and Infrastructure Status</div>')
    inc_col, infra_col = st.columns(2)
    with inc_col:
        inc_status = Counter(
            str(i.get("status", "open")).replace("_", " ").title() for i in incidents
        )
        summary_panel(
            "INCIDENT LIFECYCLE",
            [(k, "Incidents", v) for k, v in inc_status.items()],
            "No incidents tracked.",
        )
    with infra_col:
        infra_rows: list[tuple[str, str, Any]] = []
        for k, v in Counter(
            str(a.get("asset_type", "Asset")).replace("_", " ").title() for a in assets
        ).items():
            infra_rows.append((k, "Registered asset type", v))
        infra_rows.append(("States", "Electoral geography", geo_stats.get("states", 0)))
        infra_rows.append(("LGAs", "Electoral geography", geo_stats.get("lgas", 0)))
        infra_rows.append(("Wards", "Electoral geography", geo_stats.get("wards", 0)))
        infra_rows.append(
            ("Polling Units", "Electoral geography", geo_stats.get("polling_units", 0))
        )
        summary_panel("ELECTORAL INFRASTRUCTURE", infra_rows, "No infrastructure telemetry.")

    render_html(
        '<div class="section-header-row"><div class="section-heading">Live Triage Feed</div>'
        '<div class="section-sub">Latest security events and active incidents</div></div>'
    )
    t_left, t_right = st.columns(2)
    with t_left:
        render_html('<div class="table-card-header">RECENT SECURITY EVENTS</div>')
        if events:
            render_table(
                [
                    {
                        "Timestamp": format_wat(extract_timestamp(e)),
                        "Event": e.get("event_type") or e.get("title") or "Event",
                        "Severity": str(e.get("severity", "")).title(),
                        "Source": extract_source(e),
                    }
                    for e in events[:10]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No recent events.")

    with t_right:
        render_html('<div class="table-card-header">ACTIVE INCIDENT QUEUE</div>')
        if incidents:
            render_table(
                [
                    {
                        "Code": f"INC-{i.get('id')}",
                        "Incident": i.get("title", "Incident"),
                        "Severity": str(i.get("severity", "")).title(),
                        "Status": str(i.get("status", "")).replace("_", " ").title(),
                    }
                    for i in incidents[:10]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No active incidents.")


def render_threat_monitoring(events: list[dict], alerts: list[dict]) -> None:
    render_html('<div class="page-title">Threat Monitoring</div>')
    tab_ev, tab_al = st.tabs(
        [f"Security Event Stream ({len(events)})", f"Detection Alerts ({len(alerts)})"]
    )

    with tab_ev:
        sev_filter = st.selectbox(
            "Filter by Severity",
            ["All", "Critical", "High", "Medium", "Low"],
            key="ev_sev_filter",
        )
        filtered_ev = [
            e
            for e in events
            if sev_filter == "All"
            or str(e.get("severity", "")).lower() == sev_filter.lower()
        ]
        if filtered_ev:
            render_table(
                [
                    {
                        "ID": e.get("id"),
                        "Timestamp": format_wat(extract_timestamp(e)),
                        "Event Type": e.get("event_type", ""),
                        "Category": e.get("category", ""),
                        "Severity": str(e.get("severity", "")).title(),
                        "Source IP": e.get("source_ip") or "198.51.100.10",
                        "Source ID": extract_source(e),
                        "Description": (str(e.get("description", ""))[:160] + ("…" if len(str(e.get("description", ""))) > 160 else "")),
                    }
                    for e in filtered_ev
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No security events match this filter.")

    with tab_al:
        if alerts:
            render_table(
                [
                    {
                        "Alert ID": a.get("id"),
                        "Event ID": a.get("event_id"),
                        "Rule ID": a.get("rule_id"),
                        "Title": a.get("title"),
                        "Severity": str(a.get("severity", "")).title(),
                        "Confidence": a.get("confidence_score"),
                        "Status": str(a.get("status", "")).replace("_", " ").title(),
                        "Detected At": format_wat(extract_timestamp(a)),
                    }
                    for a in alerts
                ],
                use_container_width=True,
                hide_index=True,
            )

            render_html(
                '<div class="section-heading">Alert Triage</div>'
            )
            alert_ids = [a.get("id") for a in alerts if a.get("id") is not None]
            with st.form("alert_triage_form"):
                c1, c2, c3 = st.columns(3)
                with c1:
                    selected_alert_id = st.selectbox("Select Alert ID", alert_ids)
                with c2:
                    analyst_id = st.text_input("Analyst Identifier", value="SOC Analyst")
                with c3:
                    action_choice = st.selectbox(
                        "Workflow Action",
                        [
                            "acknowledged",
                            "resolved",
                            "false_positive",
                            "escalate_to_incident",
                        ],
                    )
                note = st.text_input(
                    "Analyst Triage Note", value="Reviewed in SOC queue"
                )
                submitted = st.form_submit_button("Apply Alert Action")

            if submitted and selected_alert_id is not None:
                if not analyst_id.strip() or not note.strip():
                    st.warning("Analyst identifier and note are required.")
                elif action_choice == "escalate_to_incident":
                    res = api_client.escalate_alert_to_incident(
                        int(selected_alert_id), analyst_id.strip(), note.strip()
                    )
                    if res.get("error"):
                        st.error(f"Escalation failed: {res['error']}")
                    else:
                        st.success(f"Alert #{selected_alert_id} escalated to incident.")
                        st.cache_data.clear()
                        st.rerun()
                else:
                    res = api_client.submit_alert_action(
                        int(selected_alert_id),
                        action_choice,
                        analyst_id.strip(),
                        note.strip(),
                    )
                    if res.get("error"):
                        st.error(f"Alert action failed: {res['error']}")
                    else:
                        st.success(
                            f"Alert #{selected_alert_id} updated to '{action_choice}'."
                        )
                        st.cache_data.clear()
                        st.rerun()
        else:
            st.info(
                "No detection alerts available. Click 'Run AI Detection and Analysis' on AI/ML Analytics or run an Availability Scenario."
            )


def render_aiml_analytics(alerts: list[dict], response_actions: list[dict]) -> None:
    render_html('<div class="page-title">AI/ML Analytics</div>')
    st.caption("The engine evaluates new events, correlates alerts and incidents, then executes eligible responses or queues them for analyst approval. Analysts can override active AI actions.")
    history = api_client.get_ai_history(limit=50)
    recommendations = api_client.get_ai_recommendations(limit=200)
    ml_alerts = [a for a in alerts if str(a.get("rule_id", "")).upper().startswith("ML-")]
    recommendation_action_ids = {
        r.get("response_action_id") for r in recommendations if r.get("response_action_id") is not None
    }
    ai_actions = [
        a for a in response_actions
        if "electrashield-ai-engine" in str(a.get("created_by", "")).lower()
        or a.get("id") in recommendation_action_ids
    ]
    executed_recommendation_ids = {
        r.get("response_action_id") for r in recommendations
        if r.get("status") == "executed" and r.get("response_action_id") is not None
    }
    ai_action_count = len({a.get("id") for a in ai_actions if a.get("id") is not None} | executed_recommendation_ids)
    pending = [r for r in recommendations if r.get("status") == "pending"]
    c1, c2, c3, c4 = st.columns(4)
    with c1: metric_card("ML DETECTIONS", len(ml_alerts), "Persisted model findings")
    with c2: metric_card("DETECTION ALERTS", len(alerts), "Persisted security findings")
    with c3: metric_card("AI RESPONSE ACTIONS", ai_action_count, "Executed and persisted AI actions")
    with c4: metric_card("PENDING APPROVALS", len(pending), "Awaiting analyst decision", accent="warning" if pending else "")

    render_html('<div class="section-heading">Detection and Response</div>')
    with st.form("ai_playbook_form"):
        c1, c2, c3 = st.columns(3)
        with c1:
            threshold = st.slider("Minimum confidence", 0.50, 0.99, 0.75, 0.05)
        with c2:
            duration = st.selectbox("Response duration (minutes)", [30, 60, 120, 240], index=1)
        with c3:
            mode = st.selectbox("Response mode", ["Analyst approval", "Autonomous response"], index=1)
        run = st.form_submit_button("Run AI Detection and Analysis", use_container_width=True)
    if run:
        response_mode = "analyst_approval" if mode == "Analyst approval" else "autonomous"
        with st.spinner("Evaluating stored events, correlating alerts and creating recommendations..."):
            result = api_client.run_ai_playbook(confidence_threshold=threshold, auto_contain=True,
                containment_minutes=duration, response_mode=response_mode)
        if result.get("error"):
            st.error(f"AI analysis failed: {result['error']}")
        else:
            st.success(f"Execution #{result.get('execution_id')} completed. "
                f"{result.get('events_processed', 0)} events evaluated, "
                f"{result.get('recommendations_created', 0)} new recommendations created, "
                f"{result.get('automated_containment_count', 0)} actions executed.")
            st.rerun()

    render_html('<div class="section-heading">Analyst Approval Queue</div>')
    pending = [r for r in recommendations if r.get("status") == "pending"]
    if pending:
        for rec in pending:
            with st.container(border=True):
                st.markdown(f"**Recommendation #{rec['id']} — Alert #{rec['alert_id']}** · {str(rec.get('proposed_action', '')).replace('_', ' ').title()}")
                st.write(str(rec.get("rationale", "No rationale supplied."))[:220])
                st.caption(f"Confidence: {float(rec.get('confidence_score') or 0):.2f} · Target: {rec.get('target_identifier') or 'Analyst investigation required'} · Incident: {rec.get('incident_id') or 'Not linked'}")
                with st.form(f"ai_decision_{rec['id']}"):
                    a, b = st.columns(2)
                    with a: analyst = st.text_input("Analyst", value="SOC Analyst", key=f"ai_analyst_{rec['id']}")
                    with b: note = st.text_area(
                        "Decision note",
                        placeholder="Record the evidence reviewed and why this action should be approved or rejected.",
                        key=f"ai_note_{rec['id']}",
                    )
                    x, y = st.columns(2)
                    approve = x.form_submit_button("Approve recommendation", use_container_width=True)
                    reject = y.form_submit_button("Reject recommendation", use_container_width=True)
                if approve or reject:
                    if not analyst.strip() or not note.strip():
                        st.warning("Enter the analyst identifier and decision note.")
                    else:
                        decision = "approve" if approve else "reject"
                        result = api_client.decide_ai_recommendation(rec["id"], decision, analyst.strip(), note.strip())
                        if result.get("error"):
                            st.error(result["error"])
                        else:
                            st.success(f"Recommendation #{rec['id']} {decision}d and recorded.")
                            st.rerun()
    else:
        st.info("There are no pending AI recommendations.")

    render_html('<div class="section-heading">AI Analysis History</div>')
    if history:
        render_table([{
            "Execution": r.get("id"), "Mode": str(r.get("execution_mode", "")).replace("_", " ").title(),
            "Status": r.get("status"), "Events": r.get("events_processed"),
            "New Findings": r.get("findings_created"), "Alerts Evaluated": r.get("alerts_evaluated"),
            "Recommendations": r.get("recommendations_created"), "Actions": r.get("actions_executed"),
            "Analyst Queue": r.get("escalated_to_analyst"), "Executed At": format_wat(r.get("created_at")),
        } for r in history], use_container_width=True, hide_index=True)
        selected = st.selectbox("Inspect execution", [r.get("id") for r in history], key="ai_history_execution")
        selected_row = next((r for r in history if r.get("id") == selected), None)
        if selected_row and selected_row.get("detection_errors"):
            with st.expander("Detection processing errors"):
                render_table(selected_row["detection_errors"], use_container_width=True, hide_index=True)
    else:
        st.info("No AI executions have been recorded. Run AI Detection and Analysis to create the first persistent execution record.")

    render_html('<div class="section-heading">Override AI Response</div>')
    active_ai_actions = [a for a in ai_actions if str(a.get("status", "")).lower() == "active"]
    if active_ai_actions:
        with st.form("ai_action_override_form"):
            action_options = {
                f"Action #{a.get('id')} · {str(a.get('action_type', '')).replace('_', ' ').title()} · {a.get('target_identifier', 'Target unavailable')}": a.get("id")
                for a in active_ai_actions
            }
            selected_action_label = st.selectbox("Active AI response", list(action_options))
            override_analyst = st.text_input("Overriding analyst", value="SOC Lead")
            override_reason = st.text_area("Reason for override")
            override_submit = st.form_submit_button("Override selected action", use_container_width=True)
        if override_submit:
            if not override_analyst.strip() or not override_reason.strip():
                st.warning("Analyst identifier and override reason are required.")
            else:
                override_result = api_client.override_response_action(
                    int(action_options[selected_action_label]), override_analyst.strip(), override_reason.strip()
                )
                if override_result.get("error"):
                    st.error(f"Override failed: {override_result['error']}")
                else:
                    st.success("AI response action overridden and recorded.")
                    st.rerun()
    else:
        st.info("There are no active AI response actions to override.")

    render_html('<div class="section-heading">Recommendation History</div>')
    if recommendations:
        render_table([{
            "ID": r.get("id"), "Alert": r.get("alert_id"), "Incident": r.get("incident_id"),
            "Recommendation": str(r.get("proposed_action", "")).replace("_", " ").title(),
            "Target": r.get("target_identifier") or "Analyst review", "Confidence": r.get("confidence_score"),
            "Status": str(r.get("status", "")).title(), "Decided By": r.get("decision_by") or "—",
            "Decision Note": r.get("decision_note") or "—", "Response Action": r.get("response_action_id") or "—",
            "Created": format_wat(r.get("created_at")),
        } for r in recommendations], use_container_width=True, hide_index=True)
    else:
        st.info("No AI recommendations have been recorded yet.")

    render_html('<div class="section-heading">Detection Evidence</div>')
    if alerts:
        render_table([{
            "Alert": a.get("id"), "Event": a.get("event_id"), "Rule / Model": a.get("rule_id"),
            "Finding": a.get("title"), "Severity": str(a.get("severity", "")).title(),
            "Confidence": a.get("confidence_score"),
            "Evidence summary": "; ".join(f"{k.replace('_', ' ')}: {v}" for k, v in (a.get("evidence") or {}).items() if k not in {"simulation", "raw_data"})[:180],
            "Status": str(a.get("status", "")).title(), "Detected": format_wat(extract_timestamp(a)),
        } for a in alerts], use_container_width=True, hide_index=True)
        alert_lookup = {a.get("id"): a for a in alerts}
        chosen_evidence_alert = st.selectbox(
            "Inspect alert evidence", list(alert_lookup),
            format_func=lambda alert_id: f"Alert #{alert_id} — {alert_lookup[alert_id].get('title', 'Finding')}",
            key="ai_evidence_alert_select",
        )
        with st.expander("Full detection evidence", expanded=False):
            st.json(alert_lookup[chosen_evidence_alert].get("evidence") or {})
    else:
        st.info("No persisted detection findings are available.")


def concise_activity_note(value: Any) -> str:
    text = " ".join(str(value or "—").split())
    upper = text.upper()
    if "RESPONSE ACTION CREATED:" in upper:
        match = re.search(r"RESPONSE ACTION CREATED:\s*([a-z_]+)", text, re.IGNORECASE)
        action = match.group(1).replace("_", " ").title() if match else "Response action"
        return f"{action} initiated."
    if "RESPONSE ACTION OVERRIDDEN:" in upper:
        return "Response action overridden by an analyst."
    if "RESPONSE ACTION EXPIRED:" in upper:
        return "Response action expired."
    if "BACKUP ENDPOINT ACTIVATION INITIATED" in upper:
        return "Backup endpoint activation initiated."
    if "CONNECTION THROTTLING INITIATED" in upper:
        return "Connection throttling initiated."
    first = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0]
    return first[:90] + ("…" if len(first) > 90 else "")


def render_incident_management(incidents: list[dict]) -> None:
    render_html('<div class="page-title">Incident Management</div>')
    if incidents:
        active_count = sum(1 for item in incidents if str(item.get("status", "")).lower() in {"open", "investigating"})
        critical_count = sum(1 for item in incidents if str(item.get("severity", "")).lower() == "critical")
        resolved_count = sum(1 for item in incidents if str(item.get("status", "")).lower() == "resolved")
        a, b, c = st.columns(3)
        with a: metric_card("ACTIVE INCIDENTS", active_count, "Open or under investigation")
        with b: metric_card("CRITICAL INCIDENTS", critical_count, "Require priority response", accent="critical" if critical_count else "")
        with c: metric_card("RESOLVED INCIDENTS", resolved_count, "Closed after investigation")

    if incidents:
        inc_map = {
            int(i.get("id")): i for i in incidents if i.get("id") is not None
        }
        inc_ids = list(inc_map.keys())
        f1, f2 = st.columns(2)
        with f1:
            status_filter = st.selectbox(
                "Incident status", ["All", "Open", "Investigating", "Mitigated", "Resolved", "False Positive"],
                key="incident_status_filter",
            )
        with f2:
            severity_filter = st.selectbox(
                "Incident severity", ["All", "Critical", "High", "Medium", "Low"],
                key="incident_severity_filter",
            )
        visible_incidents = [
            item for item in incidents
            if (status_filter == "All" or str(item.get("status", "")).replace("_", " ").lower() == status_filter.lower())
            and (severity_filter == "All" or str(item.get("severity", "")).lower() == severity_filter.lower())
        ]
        render_table(
            [
                {
                    "ID": i.get("id"),
                    "Alert ID": i.get("alert_id"),
                    "Code": i.get("incident_code") or f"INC-{i.get('id')}",
                    "Title": i.get("title"),
                    "Severity": str(i.get("severity", "")).title(),
                    "Status": str(i.get("status", "")).replace("_", " ").title(),
                    "Assigned To": i.get("assigned_to") or "Unassigned",
                }
                for i in visible_incidents
            ],
            use_container_width=True,
            hide_index=True,
        )
        if inc_ids:
            selected_detail_id = st.selectbox(
                "Inspect incident", inc_ids,
                format_func=lambda incident_id: f"{inc_map[incident_id].get('incident_code') or f'INC-{incident_id}'} — {inc_map[incident_id].get('title', 'Incident')}",
                key="incident_detail_selector",
            )
            selected_incident = inc_map[selected_detail_id]
            alert_rows = api_client.get_alerts(limit=500)
            linked_alert = next((a for a in alert_rows if a.get("id") == selected_incident.get("alert_id")), None)
            linked_actions = [a for a in api_client.get_response_actions(limit=500) if a.get("incident_id") == selected_detail_id]
            with st.expander("Incident evidence and response", expanded=True):
                incident_description = str(selected_incident.get("description") or "No incident description recorded.")
                st.write(incident_description[:180] + ("…" if len(incident_description) > 180 else ""))
                if linked_alert:
                    st.markdown(f"**Linked finding:** {linked_alert.get('title', 'Detection alert')} · {str(linked_alert.get('severity', '')).title()} · Confidence {float(linked_alert.get('confidence_score') or 0):.2f}")
                    st.json(linked_alert.get("evidence") or {})
                else:
                    st.info("The originating alert is not in the current alert retrieval window.")
                if linked_actions:
                    st.markdown("**Response controls**")
                    render_table([
                        {"Action ID": a.get("id"), "Action": str(a.get("action_type", "")).replace("_", " ").title(), "Target": a.get("target_identifier"), "Status": str(a.get("status", "")).title(), "Initiated By": a.get("created_by"), "Expires": format_wat(a.get("expires_at"))}
                        for a in linked_actions
                    ], use_container_width=True, hide_index=True)
                else:
                    st.info("No response controls are linked to this incident yet.")

        render_html('<div class="section-heading">Record Incident Activity</div>')
        action_type = st.selectbox(
            "Activity Action",
            ["status_changed", "assigned", "note_added"],
            key="inc_activity_action",
        )
        selected_inc = st.selectbox("Incident ID", inc_ids, key="inc_activity_id")
        current_status = str(inc_map[selected_inc].get("status", "open")).lower()

        with st.form("incident_activity_form"):
            analyst_id = st.text_input("Analyst Identifier", value="SOC Analyst")
            new_status = None
            assigned_to = None
            note_val = None

            if action_type == "status_changed":
                allowed_statuses = [
                    s
                    for s in [
                        "investigating",
                        "mitigated",
                        "resolved",
                        "false_positive",
                        "open",
                    ]
                    if s != current_status
                ]
                st.caption(f"Current status of INC-{selected_inc}: **{current_status}**")
                new_status = st.selectbox("New Status", allowed_statuses)
            elif action_type == "assigned":
                assigned_to = st.text_input("Assigned To", value="Incident Lead")
            elif action_type == "note_added":
                note_val = st.text_area(
                    "Investigation Note",
                    value="Investigating telemetry and source indicators.",
                )

            submit_act = st.form_submit_button("Submit Activity")

        if submit_act and selected_inc is not None:
            res = api_client.submit_incident_activity(
                incident_id=int(selected_inc),
                action=action_type,
                analyst_identifier=analyst_id.strip() or "SOC Analyst",
                new_status=new_status,
                assigned_to=assigned_to,
                note=note_val,
            )
            if res.get("error"):
                st.error(f"Activity failed: {res['error']}")
            else:
                st.success(f"Recorded '{action_type}' on Incident #{selected_inc}.")
                st.cache_data.clear()
                st.rerun()

        render_html('<div class="section-heading">Incident Activity History</div>')
        hist_inc_id = st.selectbox(
            "Inspect History for Incident ID", inc_ids, key="inc_history_selector"
        )
        if hist_inc_id is not None:
            history = api_client.get_incident_history(int(hist_inc_id))
            if history:
                render_table(
                    [
                        {
                            "ID": h.get("id"),
                            "Action": str(h.get("action") or "").replace("_", " ").title(),
                            "Analyst": h.get("analyst_identifier"),
                            "New Status": h.get("new_status") or "—",
                            "Assigned To": h.get("assigned_to") or "—",
                            "Note": concise_activity_note(h.get("note")),
                            "Timestamp": format_wat(extract_timestamp(h)),
                        }
                        for h in history
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info("No activity history recorded for this incident.")
    else:
        st.info("No incidents recorded yet.")


def render_asset_infrastructure_monitoring(
    assets: list[dict],
    geo_stats: dict,
) -> None:
    render_html('<div class="page-title">Asset &amp; Infrastructure Monitoring</div>')

    render_html(
        '<div class="section-header-row">'
        '<div class="section-heading">Electoral Geography</div>'
        '<div class="section-sub">Registered states, LGAs, wards and polling units</div>'
        '</div>'
    )
    g1, g2, g3, g4 = st.columns(4)
    with g1:
        metric_card("STATES COVERED", geo_stats.get("states", 0), "Registered administrative states")
    with g2:
        metric_card("LGAS", geo_stats.get("lgas", 0), "Local Government Areas")
    with g3:
        metric_card("WARDS", geo_stats.get("wards", 0), "Electoral wards mapped")
    with g4:
        metric_card("POLLING UNITS", geo_stats.get("polling_units", 0), "Total polling unit nodes")

    # Normalize category labels for consistent inventory reporting.
    category_labels = {
        "bvas_device": "BVAS Devices",
        "voter_database": "Voter Database",
        "results_viewing_portal": "National IReV Portal",
    }
    category_counts = Counter(str(a.get("asset_type", "unknown")).lower() for a in assets)
    total_assets = len(assets)
    active_assets = sum(1 for a in assets if str(a.get("status", "")).lower() == "active")
    offline_assets = sum(1 for a in assets if str(a.get("status", "")).lower() == "inactive")
    unavailable_assets = sum(1 for a in assets if str(a.get("status", "")).lower() in {"maintenance", "compromised"})
    unknown_assets = sum(1 for a in assets if str(a.get("status", "")).lower() == "unknown")
    compromised_assets = sum(1 for a in assets if str(a.get("status", "")).lower() == "compromised")

    render_html(
        '<div class="section-header-row">'
        '<div class="section-heading">Registered Assets</div>'
        '<div class="section-sub">902 registered electoral infrastructure assets expected</div>'
        '</div>'
    )
    a1, a2, a3, a4 = st.columns(4)
    with a1:
        metric_card("REGISTERED ASSETS", total_assets, "Tracked digital infrastructure")
    with a2:
        metric_card("ACTIVE / ONLINE", active_assets, "Operational and reporting")
    with a3:
        metric_card("OFFLINE / UNAVAILABLE", offline_assets + unavailable_assets, "Offline, maintenance or compromised")
    with a4:
        metric_card("COMPROMISED", compromised_assets, "Flagged for containment", accent="critical" if compromised_assets else "")

    left_col, right_col = st.columns(2)
    with left_col:
        category_rows = [
            (category_labels.get(key, key.replace("_", " ").title()), "Registered digital assets", value)
            for key, value in sorted(category_counts.items())
        ]
        summary_panel("ASSET CATEGORIES", category_rows, "No registered assets found.")
    with right_col:
        status_counts = Counter(str(a.get("status", "Unknown")).replace("_", " ").title() for a in assets)
        summary_panel(
            "ADMINISTRATIVE STATUS DISTRIBUTION",
            [(key, "Recorded database status", value) for key, value in status_counts.most_common()],
            "No status records found.",
        )

    # The two national services are presented together, before the state table.
    portal = next((a for a in assets if str(a.get("asset_type", "")).lower() == "results_viewing_portal"), None)
    voter_db = next((a for a in assets if str(a.get("asset_type", "")).lower() == "voter_database"), None)
    national_left, national_right = st.columns(2)
    with national_left:
        metric_card(
            "NATIONAL INEC IReV PORTAL",
            str(portal.get("status", "Unknown")).replace("_", " ").title() if portal else "Not Registered",
            portal.get("asset_code", "Single national results-viewing portal") if portal else "National portal asset is missing",
        )
    with national_right:
        metric_card(
            "NATIONAL VOTER DATABASE",
            str(voter_db.get("status", "Unknown")).replace("_", " ").title() if voter_db else "Not Registered",
            voter_db.get("asset_code", "Single national voter database") if voter_db else "Voter database asset is missing",
        )

    render_html(
        '<div class="section-header-row">'
        '<div class="section-heading">State Infrastructure</div>'
        '<div class="section-sub">BVAS connectivity across the 900 polling units</div>'
        '</div>'
    )
    st.caption("Online: responding normally. Offline: reported inactive. Unavailable: in maintenance or compromised. Unknown: no confirmed operational state.")
    coverage_resp = api_client.get_states_coverage()
    if isinstance(coverage_resp, dict) and coverage_resp.get("error"):
        st.warning(f"State-level coverage unavailable: {coverage_resp['error']}")
    else:
        state_items = coverage_resp.get("items", []) if isinstance(coverage_resp, dict) else []
        if state_items:
            state_query = st.text_input("Filter State (e.g., Enugu, Lagos, Kano)", "", key="state_coverage_filter")
            filtered = [s for s in state_items if not state_query.strip() or state_query.strip().lower() in str(s.get("state", "")).lower()]
            render_table(
                [{
                    "State": s.get("state"), "Code": s.get("state_code"),
                    "LGAs": s.get("lgas"), "Wards": s.get("wards"),
                    "Polling Units": s.get("polling_units"),
                    "BVAS Online": s.get("bvas_online"),
                    "BVAS Offline": s.get("bvas_offline"),
                    "BVAS Unavailable": s.get("bvas_unavailable"),
                    "BVAS Unknown": s.get("bvas_unknown"),
                } for s in filtered],
                use_container_width=True, hide_index=True,
            )
        else:
            st.info("No state-level rows returned.")

    render_html('<div class="section-header-row"><div class="section-heading">Registered Infrastructure Assets</div></div>')
    if assets:
        st.caption("Registered electoral infrastructure endpoints and devices, their identifiers, health state and polling-unit association.")
        type_options = ["All"] + sorted({str(a.get("asset_type", "unknown")) for a in assets})
        status_options = ["All", "active", "inactive", "maintenance", "compromised", "unknown"]
        f_type, f_status = st.columns(2)
        with f_type:
            chosen_type = st.selectbox("Filter asset type", type_options, key="asset_type_filter")
        with f_status:
            chosen_status = st.selectbox("Filter recorded status", status_options, key="asset_status_filter")
        filtered_assets = [a for a in assets if (chosen_type == "All" or a.get("asset_type") == chosen_type) and (chosen_status == "All" or str(a.get("status", "")).lower() == chosen_status)]
        st.caption(f"Showing {min(len(filtered_assets), 200)} of {len(filtered_assets)} matching assets ({len(assets)} registered in total).")
        render_table(
            [{
                "ID": a.get("id"), "Asset Code": a.get("asset_code"), "Name": a.get("name"),
                "Asset Type": ("Result Portal" if a.get("asset_type") == "results_viewing_portal" else str(a.get("asset_type", "")).replace("_", " ").title()),
                "Recorded Status": str(a.get("status", "")).title(),
                "Polling Unit ID": a.get("polling_unit_id") or "National / shared",
                "Description": a.get("description", ""),
            } for a in filtered_assets[:200]],
            use_container_width=True, hide_index=True,
        )
    else:
        st.info("No digital assets registered.")


def render_availability_monitoring(assets: list[dict], events: list[dict]) -> None:
    render_html('<div class="page-title">Availability Monitoring</div>')

    avail_events = [
        e
        for e in events
        if "avail" in str(e.get("category", "")).lower()
        or "traffic" in str(e.get("event_type", "")).lower()
        or "connection" in str(e.get("event_type", "")).lower()
    ]
    crit_avail = sum(
        1 for e in avail_events if str(e.get("severity", "")).lower() == "critical"
    )

    operational_assets = [a for a in assets if a.get("asset_type") in {"bvas_device", "results_viewing_portal"}]
    m1, m2, m3 = st.columns(3)
    with m1:
        metric_card("MONITORED ASSETS", len(operational_assets), "BVAS devices and operational service endpoints")
    with m2:
        metric_card(
            "AVAILABILITY / DDOS EVENTS",
            len(avail_events),
            "Volumetric, connection and upload signals",
        )
    with m3:
        metric_card(
            "CRITICAL DEGRADATIONS",
            crit_avail,
            "Capacity exhaustion / upload failures",
            accent="critical" if crit_avail else "",
        )

    render_html('<div class="section-heading">Infrastructure Availability</div>')
    status_totals = Counter(str(a.get("status", "unknown")).lower() for a in operational_assets)
    a1, a2, a3, a4 = st.columns(4)
    with a1: metric_card("ONLINE", status_totals.get("active", 0), "Registered assets reporting active")
    with a2: metric_card("OFFLINE", status_totals.get("inactive", 0), "Registered assets reporting inactive")
    with a3: metric_card("UNAVAILABLE", status_totals.get("maintenance", 0) + status_totals.get("compromised", 0), "Maintenance or compromised")
    with a4: metric_card("UNKNOWN", status_totals.get("unknown", 0), "No confirmed operational state")

    render_html(
        '<div class="section-heading">Availability Scenarios</div>'
    )
    scenarios = api_client.get_availability_scenarios()
    if not scenarios:
        st.error("Availability scenarios could not be loaded from the backend. Check API connectivity.")
        return
    render_table(
        [
            {
                "Scenario": s.get("id") or s.get("scenario_id") or s.get("name"),
                "Name": s.get("name") or s.get("title") or "",
                "Severity": str(s.get("severity", "")).title(),
                "Description": s.get("description", ""),
            }
            for s in scenarios
        ],
        use_container_width=True,
        hide_index=True,
    )
    scenario_ids = [
        str(s.get("id") or s.get("scenario_id") or s.get("name")) for s in scenarios
    ]
    s_col, b_col = st.columns([3, 1], vertical_alignment="bottom")
    with s_col:
        chosen_scenario = st.selectbox(
            "Select Scenario", scenario_ids, key="avail_scenario_select"
        )
    with b_col:
        if st.button(
            "Run Scenario", key="run_avail_scenario_btn", use_container_width=True
        ):
            res = api_client.run_availability_scenario(chosen_scenario)
            if res.get("error"):
                st.error(f"Scenario failed: {res['error']}")
            else:
                scenario = res.get("scenario", {})
                detection = res.get("detection", {})
                action = res.get("response_action")
                st.success(
                    f"{scenario.get('name', chosen_scenario)} completed: "
                    f"{detection.get('alerts_generated', 0)} alert(s) generated."
                )
                if action:
                    st.info(
                        f"Response initiated: {action.get('action_type', '').replace('_', ' ').title()} "
                        f"against {action.get('target_identifier')} (Action #{action.get('id')})."
                    )
                else:
                    st.warning("No automated response action was created. Review the generated alert and incident.")
                st.rerun()


def render_resilience_operations(
    incidents: list[dict], response_actions: list[dict], audit_logs: list[dict]
) -> None:
    render_html('<div class="page-title">Resilience Operations</div>')
    st.caption("Initiate a resilience control against an active incident. Each action is stored with its target, expiry, initiating analyst and incident history; active actions can be overridden below.")
    active_incidents = [
        i for i in incidents
        if i.get("id") is not None
        and str(i.get("status", "")).strip().lower() in {"open", "investigating", "mitigated"}
    ]
    active_incidents.sort(key=lambda item: int(item.get("id") or 0), reverse=True)
    inc_ids = [i.get("id") for i in active_incidents]
    if not inc_ids:
        st.warning("There are no active incidents eligible for resilience controls. Run an availability scenario or reopen an incident after investigation, then return here.")
    default_expiry = (
        datetime.now(timezone.utc) + timedelta(hours=2)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    col_b, col_t = st.columns(2)
    with col_b:
        render_html('<div class="section-heading">Activate Backup Endpoint</div>')
        with st.form("backup_endpoint_form"):
            if not inc_ids:
                st.warning("Create or select an incident before activating a backup endpoint.")
            b_inc = st.selectbox("Active Incident", inc_ids if inc_ids else [1], key="b_inc",
                                 format_func=lambda value: next((f"{value} · {str(i.get('status', '')).title()} · {i.get('title', '')}" for i in active_incidents if i.get("id") == value), str(value)))
            b_pri = st.text_input(
                "Primary Endpoint", value="https://gateway-primary.electrashield.local"
            )
            b_bak = st.text_input(
                "Backup Endpoint", value="https://gateway-standby.electrashield.local"
            )
            b_by = st.text_input("Created By", value="SOC Analyst", key="b_by")
            b_exp = st.text_input(
                "Expires At (ISO-8601 UTC)", value=default_expiry, key="b_exp"
            )
            sub_b = st.form_submit_button("Activate Backup Endpoint", disabled=not inc_ids)
        if sub_b:
            res = api_client.activate_backup_endpoint(
                {
                    "incident_id": int(b_inc),
                    "primary_endpoint": b_pri.strip(),
                    "backup_endpoint": b_bak.strip(),
                    "created_by": b_by.strip(),
                    "expires_at": b_exp.strip(),
                }
            )
            if res.get("error"):
                st.error(f"Backup endpoint failed: {res['error']}")
            else:
                st.success(
                    f"Backup endpoint action #{res.get('id')} created for {res.get('target_identifier')}. "
                    f"Status: {str(res.get('status', 'active')).title()}."
                )
                st.cache_data.clear()
                st.rerun()

    with col_t:
        render_html('<div class="section-heading">Throttle Connections</div>')
        with st.form("throttle_form"):
            if not inc_ids:
                st.warning("Create or select an incident before applying connection throttling.")
            t_inc = st.selectbox("Active Incident", inc_ids if inc_ids else [1], key="t_inc",
                                 format_func=lambda value: next((f"{value} · {str(i.get('status', '')).title()} · {i.get('title', '')}" for i in active_incidents if i.get("id") == value), str(value)))
            t_ep = st.text_input(
                "Service Endpoint", value="https://collation-api.electrashield.local"
            )
            t_rpm = st.number_input(
                "Max Requests Per Minute", min_value=10, max_value=100000, value=500
            )
            t_by = st.text_input("Created By", value="SOC Analyst", key="t_by")
            t_exp = st.text_input(
                "Expires At (ISO-8601 UTC)", value=default_expiry, key="t_exp"
            )
            sub_t = st.form_submit_button("Apply Connection Throttling", disabled=not inc_ids)
        if sub_t:
            res = api_client.throttle_connections(
                {
                    "incident_id": int(t_inc),
                    "service_endpoint": t_ep.strip(),
                    "max_requests_per_minute": int(t_rpm),
                    "created_by": t_by.strip(),
                    "expires_at": t_exp.strip(),
                }
            )
            if res.get("error"):
                st.error(f"Throttling failed: {res['error']}")
            else:
                st.success(
                    f"Throttling action #{res.get('id')} created for {res.get('target_identifier')}. "
                    f"Status: {str(res.get('status', 'active')).title()}."
                )
                st.cache_data.clear()
                st.rerun()

    render_html(
        '<div class="section-heading">Response Action History</div>'
    )
    by_action_id = {}
    for log in audit_logs or []:
        event = str(log.get("event_type") or "").upper().replace(" ", "_")
        if event not in {"RESPONSE_ACTION_CREATED", "RESPONSE_ACTION_OVERRIDDEN", "RESPONSE_ACTION_EXPIRED"}:
            continue
        details = log.get("details") if isinstance(log.get("details"), dict) else {}
        raw_id = log.get("entity_id")
        try:
            action_id = int(str(raw_id).lstrip("#"))
        except (TypeError, ValueError):
            continue
        row = by_action_id.setdefault(action_id, {
            "id": action_id,
            "incident_id": details.get("incident_id"),
            "action_type": details.get("action_type"),
            "target_identifier": details.get("target_identifier"),
            "created_by": log.get("actor"),
            "reason": details.get("reason") or "",
            "status": details.get("status") or "active",
            "expires_at": details.get("expires_at"),
            "created_at": log.get("created_at") or log.get("timestamp"),
        })
        if event == "RESPONSE_ACTION_OVERRIDDEN":
            row["status"] = "overridden"
            row["overridden_by"] = log.get("actor")
        elif event == "RESPONSE_ACTION_EXPIRED":
            row["status"] = "expired"

    for action in response_actions or []:
        try:
            action_id = int(action.get("id"))
        except (TypeError, ValueError):
            continue
        by_action_id[action_id] = {**by_action_id.get(action_id, {}), **action}

    history_rows = sorted(
        by_action_id.values(),
        key=lambda row: int(row.get("id") or 0),
        reverse=True,
    )

    if history_rows:
        render_table(
            [
                {
                    "ID": r.get("id"),
                    "Incident ID": r.get("incident_id"),
                    "Action Type": str(r.get("action_type") or "").replace("_", " ").title(),
                    "Target": r.get("target_identifier")
                    or r.get("target")
                    or r.get("service_endpoint")
                    or r.get("backup_endpoint")
                    or "—",
                    "Status": str(r.get("status", "")).title(),
                    "Created By": r.get("created_by"),
                    "Reason": (str(r.get("reason") or "")[:100] + ("…" if len(str(r.get("reason") or "")) > 100 else "")),
                    "Expires At": format_wat(r.get("expires_at")),
                }
                for r in history_rows
            ],
            use_container_width=True,
            hide_index=True,
        )

        active_ids = [
            r.get("id") for r in history_rows
            if r.get("id") is not None and str(r.get("status", "")).lower() == "active"
        ]
        if active_ids:
            with st.form("override_action_form"):
                o1, o2, o3 = st.columns(3)
                with o1:
                    act_id = st.selectbox("Active Action to Override", active_ids)
                with o2:
                    ov_by = st.text_input("Overridden By", value="SOC Lead")
                with o3:
                    ov_reason = st.text_input(
                        "Override Reason",
                        value="Verified safe traffic after investigation",
                    )
                sub_ov = st.form_submit_button("Override Response Action")

            if sub_ov and act_id is not None:
                res = api_client.override_response_action(
                    int(act_id), ov_by.strip(), ov_reason.strip()
                )
                if res.get("error"):
                    st.error(f"Override failed: {res['error']}")
                else:
                    st.success(f"Response action #{act_id} overridden.")
                    st.rerun()
        else:
            st.info("No active response actions are available to override. Expired and previously overridden actions remain in the history above.")
    else:
        st.info("No resilience actions have been recorded yet. Successful actions will appear here with their status and expiry.")


def render_offline_queue(submissions: list[dict]) -> None:
    render_html('<div class="page-title">Offline Queue</div>')

    queued_cnt = sum(1 for s in submissions if str(s.get("status", "")).lower() == "queued")
    replayed_cnt = sum(1 for s in submissions if str(s.get("status", "")).lower() == "replayed")
    rejected_cnt = sum(1 for s in submissions if str(s.get("status", "")).lower() == "rejected")

    k1, k2, k3 = st.columns(3)
    with k1:
        metric_card("TOTAL SUBMISSIONS", len(submissions), "All queued, replayed and rejected records")
    with k2:
        metric_card("PENDING REPLAY", queued_cnt, "Awaiting connectivity replay", accent="warning" if queued_cnt else "")
    with k3:
        metric_card("REPLAYED / REJECTED", f"{replayed_cnt} / {rejected_cnt}", "Integrity-verified / failed hash checks")

    render_html('<div class="section-heading">Queue Controls</div>')
    c_pu, c_enq, c_rep_all = st.columns([1.4, 1.8, 1.8], vertical_alignment="bottom")
    with c_pu:
        pu_id = st.number_input("Polling Unit ID", min_value=1, max_value=900, value=1, key="offline_pu_id")
    with c_enq:
        if st.button("Enqueue Sample Submission", key="enqueue_sample_btn", use_container_width=True):
            res = api_client.enqueue_sample_offline_submission(polling_unit_id=int(pu_id))
            if res.get("error"):
                st.error(f"Enqueue failed: {res['error']}")
            else:
                st.success(f"Queued submission for Polling Unit #{int(pu_id)} with SHA-256 hash.")
                st.cache_data.clear()
                st.rerun()
    with c_rep_all:
        if st.button("Replay All Queued Submissions", key="replay_all_btn", use_container_width=True):
            res = api_client.replay_all_offline_submissions()
            if res.get("error"):
                st.error(f"Bulk replay failed: {res['error']}")
            else:
                st.success("Bulk replay completed.")
                st.cache_data.clear()
                st.rerun()

    queued_rows = [s for s in submissions if str(s.get("status", "")).lower() == "queued"]
    replayed_rows = [s for s in submissions if str(s.get("status", "")).lower() == "replayed"]
    rejected_rows = [s for s in submissions if str(s.get("status", "")).lower() == "rejected"]

    def queue_table(rows: list[dict], include_replay: bool = False) -> list[dict]:
        output = []
        for item in rows:
            row = {
                "ID": item.get("id"), "Reference": item.get("submission_reference") or "—",
                "Service": item.get("service_name") or "—",
                "Polling Unit": (item.get("payload") or {}).get("polling_unit_id", "—") if isinstance(item.get("payload"), dict) else "—",
                "Replay Attempts": item.get("replay_attempts", 0),
                "Payload SHA-256": (str(item.get("payload_hash", ""))[:20] + "…") if item.get("payload_hash") else "—",
                "Queued At": format_wat(item.get("queued_at")),
            }
            if include_replay:
                row["Replayed At"] = format_wat(item.get("replayed_at")) if item.get("replayed_at") else "—"
            output.append(row)
        return output

    render_html('<div class="section-heading">Pending Submissions</div>')
    if queued_rows:
        render_table(queue_table(queued_rows), use_container_width=True, hide_index=True)
    else:
        st.info("No submissions are waiting for replay.")

    render_html('<div class="section-heading">Replay History</div>')
    if replayed_rows:
        render_table(queue_table(replayed_rows, include_replay=True), use_container_width=True, hide_index=True)
    else:
        st.info("No submissions have been replayed yet.")

    render_html('<div class="section-heading">Rejected Submissions</div>')
    if rejected_rows:
        render_table(queue_table(rejected_rows, include_replay=True), use_container_width=True, hide_index=True)
    else:
        st.info("No submissions have failed integrity verification.")

    if submissions:
        queued_ids = [s.get("id") for s in queued_rows if s.get("id") is not None]
        inspect_ids = [s.get("id") for s in submissions if s.get("id") is not None]
        if inspect_ids:
            inspected_id = st.selectbox("Inspect submission details", inspect_ids, key="offline_inspect_id")
            inspected = next((item for item in submissions if item.get("id") == inspected_id), None)
            if inspected:
                with st.expander(f"Submission #{inspected_id} payload and processing details"):
                    st.json({
                        "status": inspected.get("status"),
                        "replay_attempts": inspected.get("replay_attempts"),
                        "queued_at": inspected.get("queued_at"),
                        "replayed_at": inspected.get("replayed_at"),
                        "payload_hash": inspected.get("payload_hash"),
                        "payload": inspected.get("payload"),
                    })
        if queued_ids:
            s_col, b_col = st.columns([3.5, 1.5], vertical_alignment="bottom")
            with s_col:
                chosen_sub = st.selectbox("Select queued submission", queued_ids, key="offline_sub_select")
            with b_col:
                if st.button("Replay Selected", key="replay_one_btn", use_container_width=True):
                    res = api_client.replay_offline_submission(int(chosen_sub))
                    if res.get("error"):
                        st.error(f"Replay failed: {res['error']}")
                    else:
                        replayed = res.get("submission", {})
                        st.success(f"Submission #{chosen_sub} status: {str(replayed.get('status', 'replayed')).title()}.")
                        st.rerun()
        else:
            st.info("There are no queued submissions waiting for replay. Completed and rejected submissions remain in the history above.")
    else:
        st.info("No offline queue submissions found. Enter a Polling Unit ID and click 'Enqueue Sample Submission'.")


def render_audit_compliance(audit_logs: list[dict]) -> None:
    render_html('<div class="page-title">Audit and Compliance</div>')

    verify_res = st.session_state.get("audit_verify_result")
    v1, v2, v3 = st.columns(3)
    with v1:
        metric_card("AUDIT LOG ENTRIES", len(audit_logs), "Tamper-evident trail records")
    with v2:
        chain_state = (
            "VALID"
            if isinstance(verify_res, dict) and verify_res.get("valid")
            else ("INVALID" if isinstance(verify_res, dict) and not verify_res.get("error") else "PENDING")
        )
        metric_card("CHAIN STATUS", chain_state, "SHA-256 integrity check")
    with v3:
        verified_cnt = verify_res.get("verified_records", len(audit_logs)) if isinstance(verify_res, dict) else len(audit_logs)
        metric_card("VERIFIED RECORDS", verified_cnt, "Records checked in chain")

    render_html('<div class="section-heading">Chain Verification</div>')
    if st.button("Verify Audit Chain Integrity", key="verify_audit_btn"):
        res = api_client.verify_audit_chain()
        st.session_state["audit_verify_result"] = res
        if res.get("error"):
            st.error(f"Verification failed: {res['error']}")
        else:
            st.success(
                f"Chain Valid: {res.get('valid')} • Total: {res.get('total_records')} • "
                f"Verified: {res.get('verified_records')} • {res.get('message', 'Integrity verified.')}"
            )

    render_html('<div class="section-heading">Audit Log Records</div>')
    if audit_logs:
        def audit_summary(details: Any) -> str:
            if not isinstance(details, dict):
                return str(details or "—")[:120]
            preferred = ("incident_id", "action_type", "target_identifier", "status", "execution_mode", "actions_executed", "valid")
            parts = [f"{key.replace('_', ' ')}: {details[key]}" for key in preferred if key in details and details[key] not in (None, "")]
            return " · ".join(parts)[:140] if parts else "; ".join(f"{k}: {v}" for k, v in list(details.items())[:3])[:140]

        render_table(
            [
                {
                    "ID": log.get("id"),
                    "Timestamp": format_wat(extract_timestamp(log)),
                    "Event": str(log.get("event_type") or "").replace("_", " ").title(),
                    "Entity": f"{log.get('entity_type') or '—'} #{log.get('entity_id') or '—'}",
                    "Actor": log.get("actor") or "—",
                    "Record Hash": (str(log.get("record_hash") or log.get("entry_hash") or "")[:14] + "…"),
                    "Summary": audit_summary(log.get("details")),
                }
                for log in audit_logs
            ],
            use_container_width=True,
            hide_index=True,
        )
        log_ids = [log.get("id") for log in audit_logs if log.get("id") is not None]
        if log_ids:
            selected_log_id = st.selectbox("Inspect audit record", log_ids, key="audit_record_inspector")
            selected_log = next((log for log in audit_logs if log.get("id") == selected_log_id), None)
            if selected_log:
                with st.expander(f"Audit record #{selected_log_id} details"):
                    st.json({
                        "event_type": selected_log.get("event_type"),
                        "entity_type": selected_log.get("entity_type"),
                        "entity_id": selected_log.get("entity_id"),
                        "actor": selected_log.get("actor"),
                        "created_at": selected_log.get("created_at"),
                        "previous_hash": selected_log.get("previous_hash"),
                        "record_hash": selected_log.get("record_hash"),
                        "details": selected_log.get("details"),
                    })
    else:
        st.info("No audit log entries found yet. Perform an incident activity, containment action, or offline replay to generate audit records.")


def main() -> None:
    load_css()
    if "active_page" not in st.session_state:
        st.session_state["active_page"] = NAV_PAGES[0]

    active_page = render_sidebar(st.session_state["active_page"])
    bundle = fetch_telemetry_bundle()
    render_top_header(bundle)
    if active_page == "Security Overview":
        render_security_overview(bundle)
    elif active_page == "Threat Monitoring":
        render_threat_monitoring(bundle["events"], bundle["alerts"])
    elif active_page == "AI/ML Analytics":
        render_aiml_analytics(bundle["alerts"], bundle["response_actions"])
    elif active_page == "Incident Management":
        render_incident_management(bundle["incidents"])
    elif active_page in {"Asset & Infrastructure Monitoring", "Asset and Infrastructure Monitoring"}:
        render_asset_infrastructure_monitoring(bundle["assets"], bundle["geo_stats"])
    elif active_page == "Availability Monitoring":
        render_availability_monitoring(bundle["assets"], bundle["events"])
    elif active_page == "Resilience Operations":
        render_resilience_operations(bundle["incidents"], bundle["response_actions"], bundle["audit_logs"])
    elif active_page == "Offline Queue":
        render_offline_queue(bundle["offline_subs"])
    elif active_page in {"Audit & Compliance", "Audit and Compliance"}:
        render_audit_compliance(bundle["audit_logs"])


if __name__ == "__main__":
    main()