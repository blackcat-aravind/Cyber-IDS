

import os
import sys
import time
import random
import threading
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from datetime import datetime, timedelta
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# Streamlit page config (MUST be the first Streamlit call)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="CyberIDS – Real-Time Network Intrusion Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.title("🔐 Real-Time Network Intrusion Detection System")

# Load attack logs
try:
    data = pd.read_csv("logs.csv")
except:
    data = pd.DataFrame(columns=["timestamp","src_ip","dst_ip","attack_type"])

total_attacks = len(data)
unique_ips = data["src_ip"].nunique()

# Dashboard status cards
col1, col2, col3, col4 = st.columns(4)

col1.metric("🟢 System Status", "Active")
col2.metric("🚨 Total Attacks", total_attacks)
col3.metric("⚠ Suspicious IPs", unique_ips)
col4.metric("📡 Packets Monitored", total_attacks * 5)
# ---------------------------------------------------------------------------
# Custom CSS – dark SOC theme
# ---------------------------------------------------------------------------
st.markdown(
    """
    <style>
    /* ── Global dark background ── */
    .stApp { background-color: #0d1117; color: #c9d1d9; }
    section[data-testid="stSidebar"] { background-color: #161b22; border-right: 1px solid #30363d; }

    /* ── Header banner ── */
    .dashboard-header {
        background: linear-gradient(135deg, #0f2027, #203a43, #2c5364);
        border-radius: 12px;
        padding: 20px 32px;
        margin-bottom: 18px;
        border: 1px solid #30363d;
    }
    .dashboard-header h1 { color: #58a6ff; margin: 0; font-size: 1.9rem; }
    .dashboard-header p  { color: #8b949e; margin: 4px 0 0 0; font-size: 0.9rem; }

    /* ── Metric cards ── */
    .metric-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 16px 20px;
        text-align: center;
    }
    .metric-card .value { font-size: 2.2rem; font-weight: 700; color: #58a6ff; }
    .metric-card .label { font-size: 0.8rem; color: #8b949e; margin-top: 4px; }

    /* ── Alert severity badges ── */
    .badge-high   { background:#b91c1c; color:#fff; border-radius:4px; padding:2px 8px; font-size:0.75rem; }
    .badge-medium { background:#b45309; color:#fff; border-radius:4px; padding:2px 8px; font-size:0.75rem; }
    .badge-low    { background:#166534; color:#fff; border-radius:4px; padding:2px 8px; font-size:0.75rem; }

    /* ── Tables ── */
    .dataframe thead tr th { background-color: #161b22 !important; color: #58a6ff !important; }
    .dataframe tbody tr     { background-color: #0d1117 !important; }
    .dataframe tbody tr:hover { background-color: #1c2128 !important; }

    /* ── Status indicator ── */
    .status-dot-green { color: #3fb950; font-size: 1.1rem; }
    .status-dot-red   { color: #f85149; font-size: 1.1rem; }

    /* ── Tab styling ── */
    button[data-baseweb="tab"] { color: #8b949e; font-weight: 600; }
    button[data-baseweb="tab"][aria-selected="true"] { color: #58a6ff; border-bottom: 2px solid #58a6ff; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Lazy imports for heavy modules (graceful degradation if not installed)
# ---------------------------------------------------------------------------
try:
    from packet_sniffer import start_sniffer, get_packets, stop_sniffer, list_interfaces, SCAPY_AVAILABLE
except ImportError:
    SCAPY_AVAILABLE = False
    def start_sniffer(*a, **kw): return None
    def get_packets(n=100): return []
    def stop_sniffer(): pass
    def list_interfaces(): return []

try:
    from intrusion_detector import start_ids, stop_ids, get_alerts, ingest_packet
except ImportError:
    def start_ids(*a, **kw): return None
    def stop_ids(): pass
    def get_alerts(n=200): return []
    def ingest_packet(p): pass

try:
    from alert_manager import get_alert_summary, top_attacker_ips, format_alert
except ImportError:
    def get_alert_summary(a): return {"total": 0, "by_type": {}, "by_severity": {}, "top_attackers": []}
    def top_attacker_ips(a, top_n=10): return []
    def format_alert(a): return str(a)

try:
    from geo_locator import get_location, get_locations_batch
except ImportError:
    def get_location(ip): return None
    def get_locations_batch(ips): return []

# ---------------------------------------------------------------------------
# Session-state initialisation
# ---------------------------------------------------------------------------
if "sniffer_running"  not in st.session_state: st.session_state.sniffer_running  = False
if "ids_running"      not in st.session_state: st.session_state.ids_running      = False
if "sniffer_thread"   not in st.session_state: st.session_state.sniffer_thread   = None
if "ids_thread"       not in st.session_state: st.session_state.ids_thread       = None
if "demo_mode"        not in st.session_state: st.session_state.demo_mode        = False
if "demo_thread"      not in st.session_state: st.session_state.demo_thread      = None
if "last_refresh"     not in st.session_state: st.session_state.last_refresh     = time.time()

# ---------------------------------------------------------------------------
# Demo mode – injects synthetic traffic so the dashboard works without root
# ---------------------------------------------------------------------------
_demo_stop = threading.Event()

DEMO_ATTACKER_IPS = [
    "203.0.113.42", "198.51.100.7", "192.0.2.100",
    "185.220.101.34", "91.108.4.10", "103.21.244.0",
    "45.33.32.156",  "77.88.55.66",  "8.8.8.8",
]
DEMO_TARGET_IPS = ["10.0.0.1", "10.0.0.5", "10.0.0.10", "172.16.0.50"]
DEMO_PROTOCOLS  = ["TCP", "UDP", "ICMP"]
DEMO_PORTS      = [21,22,23,25,53,80,110,135,139,143,443,445,993,3306,3389,5900,8080,8443]


def _demo_worker():
    """Background thread that continuously injects realistic synthetic packets."""
    while not _demo_stop.is_set():
        src = random.choice(DEMO_ATTACKER_IPS)
        dst = random.choice(DEMO_TARGET_IPS)
        proto = random.choice(DEMO_PROTOCOLS)
        port = random.choice(DEMO_PORTS)
        pkt = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip":    src,
            "dst_ip":    dst,
            "src_port":  random.randint(40000, 65535),
            "dst_port":  port,
            "protocol":  proto,
            "size":      random.randint(40, 1500),
        }
        ingest_packet(pkt)
        # Add to "live" buffer visible on the Live Packets tab
        from packet_sniffer import packet_buffer, packet_lock
        with packet_lock:
            packet_buffer.append(pkt)

        # Simulate burst = port scan every ~25 s
        burst_chance = random.random()
        if burst_chance < 0.04:
            burst_src = random.choice(DEMO_ATTACKER_IPS)
            for p in random.sample(DEMO_PORTS, min(12, len(DEMO_PORTS))):
                bp = {**pkt, "src_ip": burst_src, "dst_port": p,
                      "src_port": random.randint(40000, 65535)}
                ingest_packet(bp)
                with packet_lock:
                    packet_buffer.append(bp)

        time.sleep(random.uniform(0.05, 0.3))


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("## 🛡️ CyberIDS Control Panel")
    st.markdown("---")

    # ── System status ──
    sniffer_dot = "🟢" if st.session_state.sniffer_running else "🔴"
    ids_dot     = "🟢" if st.session_state.ids_running     else "🔴"
    st.markdown(f"**Packet Sniffer** {sniffer_dot}")
    st.markdown(f"**IDS Engine**     {ids_dot}")
    st.markdown("---")

    # ── Demo mode toggle ──
    st.markdown("### ⚡ Demo Mode")
    st.caption("Inject synthetic traffic (no root/Npcap required)")
    demo_on = st.toggle("Enable Demo Mode", value=st.session_state.demo_mode, key="demo_toggle")

    if demo_on and not st.session_state.demo_mode:
        _demo_stop.clear()
        dt = threading.Thread(target=_demo_worker, daemon=True, name="DemoThread")
        dt.start()
        st.session_state.demo_mode   = True
        st.session_state.demo_thread = dt
        st.session_state.ids_running = True
        st.success("Demo mode ON – synthetic traffic flowing!")
    elif not demo_on and st.session_state.demo_mode:
        _demo_stop.set()
        st.session_state.demo_mode   = False
        st.session_state.ids_running = False
        st.info("Demo mode OFF.")

    st.markdown("---")

    # ── Live sniffer controls (requires Scapy + privileges) ──
    if SCAPY_AVAILABLE:
        st.markdown("### 🔬 Live Packet Sniffer")
        ifaces = list_interfaces()
        iface = st.selectbox("Network Interface", options=ifaces or ["(auto)"])
        bpf   = st.text_input("BPF Filter", value="ip")

        col1, col2 = st.columns(2)
        with col1:
            if st.button("▶ Start", use_container_width=True,
                         disabled=st.session_state.sniffer_running):
                try:
                    t = start_sniffer(interface=None if iface == "(auto)" else iface,
                                      bpf_filter=bpf)
                    ids_t = start_ids(get_packets)
                    st.session_state.sniffer_thread = t
                    st.session_state.ids_thread     = ids_t
                    st.session_state.sniffer_running = True
                    st.session_state.ids_running     = True
                    st.success("Sniffer started!")
                except Exception as e:
                    st.error(f"Error: {e}")
        with col2:
            if st.button("⏹ Stop", use_container_width=True,
                         disabled=not st.session_state.sniffer_running):
                stop_sniffer()
                stop_ids()
                st.session_state.sniffer_running = False
                st.session_state.ids_running     = False
                st.info("Sniffer stopped.")
    else:
        st.warning("⚠️ Scapy not found.\nInstall Scapy + Npcap (Windows) to enable live sniffing.\n\nUse **Demo Mode** instead.")

    st.markdown("---")

    # ── Refresh rate ──
    st.markdown("### 🔄 Auto-Refresh")
    refresh_sec = st.slider("Interval (seconds)", min_value=2, max_value=30, value=5)
    if st.button("🔄 Refresh Now", use_container_width=True):
        st.rerun()

    # ── Attack simulator shortcut ──
    st.markdown("---")
    st.markdown("### 🎯 Quick Simulate")
    if st.button("💥 Port Scan", use_container_width=True):
        from attack_simulator import simulate_port_scan
        threading.Thread(target=simulate_port_scan, kwargs={"delay": 0.02}, daemon=True).start()
        st.toast("Port scan simulation started!", icon="💥")

    if st.button("🌊 Packet Flood", use_container_width=True):
        from attack_simulator import simulate_packet_flood
        threading.Thread(target=simulate_packet_flood, kwargs={"packet_count": 120, "delay": 0.01}, daemon=True).start()
        st.toast("Packet flood simulation started!", icon="🌊")

    if st.button("🔑 SSH Brute Force", use_container_width=True):
        from attack_simulator import simulate_brute_force
        threading.Thread(target=simulate_brute_force, kwargs={"attempt_count": 25, "delay": 0.05}, daemon=True).start()
        st.toast("SSH brute force simulation started!", icon="🔑")


# ---------------------------------------------------------------------------
# Main header
# ---------------------------------------------------------------------------
st.markdown(
    """
    <div class="dashboard-header">
        <h1>🛡️ Real-Time Network Intrusion Detection System</h1>
        <p>Security Operations Center Dashboard &bull; Global Cyber Attack Visualization</p>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Live data fetch
# ---------------------------------------------------------------------------
packets = get_packets(500)
alerts  = get_alerts(500)
summary = get_alert_summary(alerts)

# ---------------------------------------------------------------------------
# KPI metric cards (top row)
# ---------------------------------------------------------------------------
c1, c2, c3, c4, c5 = st.columns(5)

def _metric_card(col, value, label, color="#58a6ff"):
    col.markdown(
        f"""<div class="metric-card">
               <div class="value" style="color:{color}">{value}</div>
               <div class="label">{label}</div>
            </div>""",
        unsafe_allow_html=True,
    )

_metric_card(c1, len(packets),                                   "Packets Captured",  "#58a6ff")
_metric_card(c2, summary["total"],                               "Total Alerts",      "#f85149")
_metric_card(c3, summary["by_type"].get("PORT_SCAN", 0),         "Port Scans",        "#ff7b72")
_metric_card(c4, summary["by_type"].get("HIGH_TRAFFIC", 0),      "Flood Attacks",     "#ffa657")
_metric_card(c5, summary["by_type"].get("REPEAT_CONNECTION", 0), "Brute Force",       "#d2a8ff")

st.markdown("<br>", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------
tab_packets, tab_alerts, tab_log, tab_map, tab_charts = st.tabs([
    "📡 Live Packets",
    "🚨 Alerts Panel",
    "📋 Attack Log",
    "🌍 Cyber Attack Map",
    "📊 Traffic Charts",
])


# ════════════════════════════════════════
#  TAB 1 – Live Packets
# ════════════════════════════════════════
with tab_packets:
    st.subheader("📡 Live Packet Monitor")
    st.caption(f"Showing last {min(len(packets), 200)} captured packets")

    if packets:
        df_pkts = pd.DataFrame(packets[-200:])
        df_pkts = df_pkts[["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "size"]]
        df_pkts.columns = ["Timestamp", "Source IP", "Dest IP", "Src Port", "Dst Port", "Protocol", "Size (B)"]
        st.dataframe(df_pkts[::-1], use_container_width=True, height=450)
    else:
        st.info("⏳ No packets captured yet. Enable Demo Mode or start the Live Sniffer from the sidebar.")

    # Protocol distribution mini-chart
    if packets:
        df_proto = pd.DataFrame(packets)
        proto_counts = df_proto["protocol"].value_counts().reset_index()
        proto_counts.columns = ["Protocol", "Count"]
        fig_proto = px.pie(
            proto_counts, names="Protocol", values="Count",
            title="Protocol Distribution",
            color_discrete_sequence=["#58a6ff", "#3fb950", "#ffa657", "#d2a8ff"],
            hole=0.4,
        )
        fig_proto.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#c9d1d9",
            margin=dict(t=40, b=10, l=10, r=10),
        )
        st.plotly_chart(fig_proto, use_container_width=True)


# ════════════════════════════════════════
#  TAB 2 – Alerts Panel
# ════════════════════════════════════════
with tab_alerts:
    st.subheader("🚨 Security Alerts Panel")

    if not alerts:
        st.info("✅ No alerts detected. Enable Demo Mode or run the attack simulator to generate alerts.")
    else:
        # Severity colour map
        sev_color = {"High": "🔴", "Medium": "🟡", "Low": "🟢", "Critical": "⛔"}

        for alert in reversed(alerts[-30:]):
            sev   = alert.get("severity", "Low")
            icon  = sev_color.get(sev, "🔵")
            atype = alert.get("attack_type", "UNKNOWN")
            src   = alert.get("src_ip", "?")
            dst   = alert.get("dst_ip", "?")
            port  = alert.get("port", "?")
            ts    = alert.get("timestamp", "")

            with st.expander(f"{icon} [{sev}] {atype}  |  {src} → {dst}:{port}  |  {ts}"):
                st.code(format_alert(alert), language="yaml")

    # Top attackers table
    st.markdown("---")
    st.subheader("🏆 Top Attacker IPs")
    top_atk = top_attacker_ips(alerts, top_n=10)
    if top_atk:
        df_atk = pd.DataFrame(top_atk, columns=["IP Address", "Alert Count"])
        df_atk.index = df_atk.index + 1
        st.table(df_atk)
    else:
        st.info("No attacker data yet.")


# ════════════════════════════════════════
#  TAB 3 – Attack Log
# ════════════════════════════════════════
with tab_log:
    st.subheader("📋 Attack Log")

    # Read from CSV if available; fall back to in-memory
    LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "attack_log.csv")
    if os.path.exists(LOG_FILE):
        try:
            df_log = pd.read_csv(LOG_FILE)
            st.caption(f"Loaded {len(df_log)} records from attack_log.csv")
            st.dataframe(df_log[::-1], use_container_width=True, height=450)
            # Download button
            csv_bytes = df_log.to_csv(index=False).encode()
            st.download_button(
                "⬇️ Download Log CSV",
                data=csv_bytes,
                file_name="attack_log.csv",
                mime="text/csv",
            )
        except Exception as e:
            st.error(f"Could not read log file: {e}")
    elif alerts:
        df_log = pd.DataFrame(alerts)
        st.caption(f"Showing {len(df_log)} in-memory alerts (log file not yet created)")
        st.dataframe(df_log[::-1], use_container_width=True, height=450)
    else:
        st.info("📭 No attack log entries yet.")


# ════════════════════════════════════════
#  TAB 4 – Cyber Attack Map
# ════════════════════════════════════════
with tab_map:
    st.subheader("🌍 Global Cyber Attack Map")
    st.caption("Real-time geographic visualization of attack origins (public IPs only)")

    # Collect unique attacker IPs from alert buffer
    attacker_ips = list({a.get("src_ip", "") for a in alerts if a.get("src_ip")})

    # For demo – add some realistic IPs if no live ones yet
    DEMO_GEO_IPS = [
        ("8.8.8.8",        "Google DNS / MTK",      37.386, -122.084, "United States"),
        ("1.1.1.1",        "Cloudflare",            -33.867,  151.2,  "Australia"),
        ("185.220.101.34", "Tor Exit",               52.52,   13.405, "Germany"),
        ("91.108.4.10",    "Simulated RU",           55.75,   37.618, "Russia"),
        ("103.21.244.0",   "Simulated CN",           39.929,  116.388,"China"),
        ("203.0.113.42",   "TEST-NET Doc Range",     51.509,  -0.118, "United Kingdom"),
        ("198.51.100.7",   "TEST-NET Doc Range",     48.856,   2.352, "France"),
        ("45.33.32.156",   "Nmap Test Host",         37.751,  -97.822,"United States"),
    ]

    map_rows = []
    # Try real geolocation for live IPs
    for ip in attacker_ips[:20]:
        loc = get_location(ip)
        if loc and loc["lat"] != 0:
            alert_count = sum(1 for a in alerts if a.get("src_ip") == ip)
            map_rows.append({
                "ip":      ip,
                "label":   loc.get("city", ip),
                "country": loc["country"],
                "lat":     loc["lat"],
                "lon":     loc["lon"],
                "alerts":  alert_count,
            })

    # Supplement with demo rows if fewer than 3 real ones
    if len(map_rows) < 3:
        for ip, label, lat, lon, country in DEMO_GEO_IPS:
            count = sum(1 for a in alerts if a.get("src_ip") == ip)
            map_rows.append({"ip": ip, "label": label, "country": country,
                             "lat": lat, "lon": lon, "alerts": max(count, random.randint(1, 8))})

    if map_rows:
        df_map = pd.DataFrame(map_rows)
        fig_map = px.scatter_geo(
            df_map,
            lat="lat", lon="lon",
            hover_name="label",
            hover_data={"ip": True, "country": True, "alerts": True, "lat": False, "lon": False},
            size="alerts",
            size_max=40,
            color="alerts",
            color_continuous_scale=["#3fb950", "#ffa657", "#f85149"],
            title="🌍 Global Cyber Attack Origins",
            projection="natural earth",
        )
        fig_map.update_geos(
            bgcolor="#0d1117",
            lakecolor="#0d1117",
            landcolor="#1c2128",
            oceancolor="#0d1117",
            showocean=True,
            showlakes=True,
            coastlinecolor="#30363d",
            countrycolor="#30363d",
            showcountries=True,
        )
        fig_map.update_layout(
            paper_bgcolor="#0d1117",
            geo_bgcolor="#0d1117",
            font_color="#c9d1d9",
            coloraxis_colorbar=dict(title="Alerts", tickfont=dict(color="#c9d1d9")),
            margin=dict(t=50, b=10, l=10, r=10),
            height=520,
        )
        st.plotly_chart(fig_map, use_container_width=True)

        st.subheader("📍 Attack Origin Details")
        st.dataframe(
            df_map[["ip", "country", "label", "lat", "lon", "alerts"]].rename(
                columns={"ip": "IP", "country": "Country", "label": "City/ISP",
                         "lat": "Latitude", "lon": "Longitude", "alerts": "Alerts"}
            ),
            use_container_width=True,
        )
    else:
        st.info("No geolocation data available yet. Enable Demo Mode to populate the map.")


# ════════════════════════════════════════
#  TAB 5 – Traffic Charts
# ════════════════════════════════════════
with tab_charts:
    st.subheader("📊 Network Traffic & Attack Analytics")

    # ── Chart 1: Packets over time ──
    if packets:
        df_time = pd.DataFrame(packets)
        df_time["timestamp"] = pd.to_datetime(df_time["timestamp"])
        df_time = df_time.set_index("timestamp").resample("10s").size().reset_index()
        df_time.columns = ["Time", "Packets"]

        fig_traffic = px.area(
            df_time, x="Time", y="Packets",
            title="📈 Network Traffic Over Time (10-second bins)",
            color_discrete_sequence=["#58a6ff"],
            line_shape="spline",
        )
        fig_traffic.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
            font_color="#c9d1d9", xaxis=dict(gridcolor="#30363d"),
            yaxis=dict(gridcolor="#30363d"), margin=dict(t=40, b=20),
        )
        st.plotly_chart(fig_traffic, use_container_width=True)
    else:
        st.info("No packet data yet.")

    col_l, col_r = st.columns(2)

    # ── Chart 2: Attacks by type ──
    with col_l:
        if summary["by_type"]:
            fig_type = px.bar(
                x=list(summary["by_type"].keys()),
                y=list(summary["by_type"].values()),
                title="🔥 Attacks by Type",
                labels={"x": "Attack Type", "y": "Count"},
                color=list(summary["by_type"].keys()),
                color_discrete_map={
                    "PORT_SCAN":        "#f85149",
                    "HIGH_TRAFFIC":     "#ffa657",
                    "REPEAT_CONNECTION":"#d2a8ff",
                },
            )
            fig_type.update_layout(
                paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
                font_color="#c9d1d9", showlegend=False,
                xaxis=dict(gridcolor="#30363d"), yaxis=dict(gridcolor="#30363d"),
                margin=dict(t=40, b=20),
            )
            st.plotly_chart(fig_type, use_container_width=True)
        else:
            st.info("No attack type data yet.")

    # ── Chart 3: Severity distribution ──
    with col_r:
        if summary["by_severity"]:
            fig_sev = px.pie(
                names=list(summary["by_severity"].keys()),
                values=list(summary["by_severity"].values()),
                title="⚠️ Severity Distribution",
                color=list(summary["by_severity"].keys()),
                color_discrete_map={"High": "#f85149", "Medium": "#ffa657", "Low": "#3fb950", "Critical": "#b91c1c"},
                hole=0.45,
            )
            fig_sev.update_layout(
                paper_bgcolor="rgba(0,0,0,0)", font_color="#c9d1d9",
                margin=dict(t=40, b=10),
            )
            st.plotly_chart(fig_sev, use_container_width=True)
        else:
            st.info("No severity data yet.")

    # ── Chart 4: Top attacker IP bar chart ──
    top_atk = top_attacker_ips(alerts, top_n=10)
    if top_atk:
        df_atk = pd.DataFrame(top_atk, columns=["IP", "Count"])
        fig_atk = px.bar(
            df_atk, x="Count", y="IP", orientation="h",
            title="🏴‍☠️ Top 10 Attacker IPs",
            color="Count",
            color_continuous_scale=["#ffa657", "#f85149"],
        )
        fig_atk.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
            font_color="#c9d1d9", yaxis=dict(autorange="reversed", gridcolor="#30363d"),
            xaxis=dict(gridcolor="#30363d"),
            coloraxis_showscale=False, margin=dict(t=40, b=20),
        )
        st.plotly_chart(fig_atk, use_container_width=True)

    # ── Chart 5: Port activity ──
    if packets:
        df_ports = pd.DataFrame(packets)
        top_ports = df_ports["dst_port"].value_counts().head(15).reset_index()
        top_ports.columns = ["Port", "Packets"]
        fig_ports = px.bar(
            top_ports, x="Port", y="Packets",
            title="🔌 Top 15 Target Ports",
            color="Packets",
            color_continuous_scale=["#58a6ff", "#d2a8ff", "#f85149"],
        )
        fig_ports.update_layout(
            paper_bgcolor="#0d1117", plot_bgcolor="#161b22",
            font_color="#c9d1d9", xaxis=dict(gridcolor="#30363d", type="category"),
            yaxis=dict(gridcolor="#30363d"),
            coloraxis_showscale=False, margin=dict(t=40, b=20),
        )
        st.plotly_chart(fig_ports, use_container_width=True)


# ---------------------------------------------------------------------------
# Auto-refresh footer
# ---------------------------------------------------------------------------
st.markdown("---")
col_l, col_r = st.columns([3, 1])
with col_l:
    status = "🟢 LIVE" if (st.session_state.sniffer_running or st.session_state.demo_mode) else "🔴 IDLE"
    st.markdown(
        f"**System Status:** {status} &nbsp;&nbsp;|&nbsp;&nbsp; "
        f"**Last Refresh:** {datetime.now().strftime('%H:%M:%S')} &nbsp;&nbsp;|&nbsp;&nbsp; "
        f"**Packets:** {len(packets):,} &nbsp;&nbsp;|&nbsp;&nbsp; **Alerts:** {len(alerts):,}"
    )
with col_r:
    st.caption(f"Auto-refresh every {refresh_sec}s")

# Auto-rerun
time.sleep(refresh_sec)
st.rerun()
