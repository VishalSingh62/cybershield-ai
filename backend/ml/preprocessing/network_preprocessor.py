"""Network traffic preprocessing, schema mapping, and defensive playbooks."""

from typing import Dict, List, Tuple
import numpy as np
import pandas as pd


CICIDS2017_NUMERIC_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Active Mean",
    "Idle Mean",
]

CICIDS2017_SUPPORTED_CATEGORIES: List[str] = [
    "Benign",
    "DoS",
    "DDoS",
    "PortScan",
    "Brute Force",
    "Botnet",
    "Web Attack",
]

UNSW_NB15_NUMERIC_FEATURES: List[str] = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "ct_srv_src",
    "ct_state_ttl",
]

UNSW_NB15_CATEGORICAL_FEATURES: List[str] = ["proto", "service", "state"]

UNSW_NB15_SUPPORTED_CATEGORIES: List[str] = [
    "Normal",
    "Generic",
    "Exploits",
    "Fuzzers",
    "DoS",
    "Reconnaissance",
    "Backdoor",
]

ANOMALY_FEATURES: List[str] = [
    "packet_rate",
    "byte_volume",
    "duration",
    "avg_packet_size",
    "dst_port",
    "connection_frequency",
    "syn_ack_ratio",
    "failed_conn_ratio",
]

CICIDS_ALIASES: Dict[str, str] = {
    "destination port": "Destination Port",
    "dst_port": "Destination Port",
    "flow duration": "Flow Duration",
    "duration": "Flow Duration",
    "total fwd packets": "Total Fwd Packets",
    "total backward packets": "Total Backward Packets",
    "total length of fwd packets": "Total Length of Fwd Packets",
    "total length of bwd packets": "Total Length of Bwd Packets",
    "flow bytes/s": "Flow Bytes/s",
    "flow packets/s": "Flow Packets/s",
    "fwd packet length mean": "Fwd Packet Length Mean",
    "bwd packet length mean": "Bwd Packet Length Mean",
    "flow iat mean": "Flow IAT Mean",
    "syn flag count": "SYN Flag Count",
    "ack flag count": "ACK Flag Count",
    "rst flag count": "RST Flag Count",
    "psh flag count": "PSH Flag Count",
    "average packet size": "Average Packet Size",
    "init_win_bytes_forward": "Init_Win_bytes_forward",
    "active mean": "Active Mean",
    "idle mean": "Idle Mean",
    "label": "Label",
}

DEFENSIVE_RECOMMENDATIONS: Dict[str, List[str]] = {
    "Benign": [
        "No immediate threat mitigation required; maintain baseline telemetry logging.",
    ],
    "Normal": [
        "Traffic matches expected baseline behavior; continue routine monitoring.",
    ],
    "DoS": [
        "Apply per-source rate limiting and SYN flood protection at perimeter firewall/WAF.",
        "Temporarily throttle or block offending source IP ranges and verify upstream resource exhaustion.",
        "Inspect target service connection queue limits and enable adaptive timeouts.",
    ],
    "DDoS": [
        "Activate upstream DDoS scrubbing / Anycast mitigation and drop malformed volumetric flows.",
        "Enforce strict ingress filtering (BCP 38) and SYN cookies on edge load balancers.",
        "Correlate source ASN clusters and isolate saturated application endpoints.",
    ],
    "PortScan": [
        "Block aggressive scanning source IPs via dynamic firewall rules or IPS auto-quarantine.",
        "Verify exposed ports on target hosts and disable unnecessary listening services.",
        "Enable port-knocking or zero-trust network segmentation for administrative services.",
    ],
    "Reconnaissance": [
        "Block enumerating source IPs at perimeter ACLs and review exposed service banners.",
        "Audit externally reachable ports and enforce MFA/VPN on management planes.",
    ],
    "Brute Force": [
        "Enforce account lockout policies, progressive backoff, and MFA on authentication endpoints.",
        "Block offending source IPs at SSH/RDP/HTTP auth gateways immediately.",
        "Audit authentication logs for any successful logins originating from the flagged source.",
    ],
    "Botnet": [
        "Isolate affected internal host from production VLAN immediately to prevent C2 beacon propagation.",
        "Inspect outbound DNS/HTTP C2 channels and run full endpoint forensic triage.",
        "Sinkhole identified C2 domains/IPs across DNS resolvers and egress firewalls.",
    ],
    "Web Attack": [
        "Enable strict WAF OWASP CRS ruleset blocking SQLi, XSS, and path traversal payloads.",
        "Inspect web server access logs around the event timestamp and patch vulnerable routes.",
        "Rotate session tokens if unauthorized authenticated endpoint probes occurred.",
    ],
    "Exploits": [
        "Quarantine target host, inspect vulnerability scan status, and apply emergency vendor patches.",
        "Block exploit payload signatures at IPS/WAF and check for post-exploitation persistence.",
    ],
    "Generic": [
        "Inspect payload signatures against updated IDS rules and isolate suspicious flow endpoints.",
        "Verify cryptographic/protocol integrity on flagged target ports.",
    ],
    "Fuzzers": [
        "Apply strict input validation and schema enforcement at service ingress.",
        "Rate-limit malformed request bursts and monitor target process crash dumps.",
    ],
    "Backdoor": [
        "Immediately isolate suspected host from network egress and revoke active credentials/keys.",
        "Perform memory and persistence forensic analysis for unauthorized listeners or scheduled tasks.",
    ],
}


def map_category_to_severity(category: str, confidence: float = 0.85) -> str:
    cat = (category or "").strip()
    if cat in {"Benign", "Normal"}:
        return "Low"
    if cat in {"DDoS", "Botnet", "Backdoor", "Exploits"}:
        return "Critical" if confidence >= 0.75 else "High"
    if cat in {"DoS", "Brute Force", "Web Attack", "Generic"}:
        return "High" if confidence >= 0.7 else "Medium"
    if cat in {"PortScan", "Reconnaissance", "Fuzzers"}:
        return "Medium"
    return "Medium"


def normalize_cicids_label(raw_label: str) -> str:
    text = str(raw_label or "").strip().lower()
    if "benign" in text or text == "normal":
        return "Benign"
    if "ddos" in text:
        return "DDoS"
    if "dos" in text or "heartbleed" in text:
        return "DoS"
    if "portscan" in text or "port scan" in text or "scan" in text:
        return "PortScan"
    if "brute" in text or "patator" in text:
        return "Brute Force"
    if "bot" in text:
        return "Botnet"
    if "web" in text or "xss" in text or "sql" in text:
        return "Web Attack"
    return "Benign"


def normalize_unsw_label(raw_label: str) -> str:
    text = str(raw_label or "").strip().lower()
    mapping = {
        "normal": "Normal",
        "benign": "Normal",
        "generic": "Generic",
        "exploits": "Exploits",
        "fuzzers": "Fuzzers",
        "dos": "DoS",
        "reconnaissance": "Reconnaissance",
        "backdoor": "Backdoor",
        "backdoors": "Backdoor",
    }
    return mapping.get(text, "Normal")


def clean_dataframe_columns(df: pd.DataFrame) -> pd.DataFrame:
    cleaned = df.copy()
    cleaned.columns = [str(col).strip() for col in cleaned.columns]
    return cleaned


def detect_dataset_profile(columns: List[str]) -> str:
    lower_cols = {c.strip().lower() for c in columns}
    unsw_markers = {"dur", "spkts", "dpkts", "sbytes", "dbytes", "sttl", "ct_state_ttl"}
    if len(lower_cols & unsw_markers) >= 3:
        return "UNSW-NB15"
    return "CICIDS2017"


def prepare_cicids_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, List[str]]:
    """Map aliases, clean inf/NaN, and align dataframe to CICIDS2017 feature schema."""
    working = clean_dataframe_columns(df)
    rename_map = {}
    for col in working.columns:
        canon = CICIDS_ALIASES.get(col.lower())
        if canon and canon not in working.columns:
            rename_map[col] = canon
    if rename_map:
        working = working.rename(columns=rename_map)

    missing = [col for col in CICIDS2017_NUMERIC_FEATURES if col not in working.columns]
    for col in CICIDS2017_NUMERIC_FEATURES:
        if col not in working.columns:
            working[col] = np.nan

    feature_df = working[CICIDS2017_NUMERIC_FEATURES].copy()
    feature_df = feature_df.replace([np.inf, -np.inf], np.nan)
    for col in CICIDS2017_NUMERIC_FEATURES:
        feature_df[col] = pd.to_numeric(feature_df[col], errors="coerce")
    return feature_df, missing


def prepare_unsw_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, List[str]]:
    """Clean and align dataframe to UNSW-NB15 numeric + categorical schema."""
    working = clean_dataframe_columns(df)
    all_req = UNSW_NB15_NUMERIC_FEATURES + UNSW_NB15_CATEGORICAL_FEATURES
    missing = [col for col in all_req if col not in working.columns]

    for col in UNSW_NB15_NUMERIC_FEATURES:
        if col not in working.columns:
            working[col] = np.nan
    for col in UNSW_NB15_CATEGORICAL_FEATURES:
        if col not in working.columns:
            working[col] = "unknown"

    feature_df = working[all_req].copy()
    for col in UNSW_NB15_NUMERIC_FEATURES:
        feature_df[col] = pd.to_numeric(feature_df[col], errors="coerce")
    feature_df = feature_df.replace([np.inf, -np.inf], np.nan)
    for col in UNSW_NB15_CATEGORICAL_FEATURES:
        feature_df[col] = feature_df[col].fillna("unknown").astype(str).str.lower()
    return feature_df, missing


def prepare_anomaly_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, List[str]]:
    """Extract behavioral traffic metrics for Isolation Forest from custom or CICIDS-like CSVs."""
    working = clean_dataframe_columns(df)
    lower_map = {c.lower(): c for c in working.columns}

    # Support direct anomaly columns or derive from CICIDS2017/UNSW-NB15 columns
    out = pd.DataFrame(index=working.index)
    missing: List[str] = []

    if "packet_rate" in lower_map:
        out["packet_rate"] = pd.to_numeric(working[lower_map["packet_rate"]], errors="coerce")
    elif "flow packets/s" in lower_map:
        out["packet_rate"] = pd.to_numeric(working[lower_map["flow packets/s"]], errors="coerce")
    elif "rate" in lower_map:
        out["packet_rate"] = pd.to_numeric(working[lower_map["rate"]], errors="coerce")
    else:
        missing.append("packet_rate")
        out["packet_rate"] = np.nan

    if "byte_volume" in lower_map:
        out["byte_volume"] = pd.to_numeric(working[lower_map["byte_volume"]], errors="coerce")
    elif "flow bytes/s" in lower_map:
        out["byte_volume"] = pd.to_numeric(working[lower_map["flow bytes/s"]], errors="coerce")
    elif "sbytes" in lower_map:
        sbytes = pd.to_numeric(working[lower_map["sbytes"]], errors="coerce").fillna(0)
        dbytes = pd.to_numeric(working[lower_map.get("dbytes", lower_map["sbytes"])], errors="coerce").fillna(0)
        out["byte_volume"] = sbytes + dbytes
    else:
        missing.append("byte_volume")
        out["byte_volume"] = np.nan

    if "duration" in lower_map:
        out["duration"] = pd.to_numeric(working[lower_map["duration"]], errors="coerce")
    elif "flow duration" in lower_map:
        out["duration"] = pd.to_numeric(working[lower_map["flow duration"]], errors="coerce") / 1000.0
    elif "dur" in lower_map:
        out["duration"] = pd.to_numeric(working[lower_map["dur"]], errors="coerce") * 1000.0
    else:
        missing.append("duration")
        out["duration"] = 100.0

    if "avg_packet_size" in lower_map:
        out["avg_packet_size"] = pd.to_numeric(working[lower_map["avg_packet_size"]], errors="coerce")
    elif "average packet size" in lower_map:
        out["avg_packet_size"] = pd.to_numeric(working[lower_map["average packet size"]], errors="coerce")
    else:
        out["avg_packet_size"] = (out["byte_volume"].fillna(500) / out["packet_rate"].replace(0, 1).fillna(10)).clip(40, 1500)

    if "dst_port" in lower_map:
        out["dst_port"] = pd.to_numeric(working[lower_map["dst_port"]], errors="coerce")
    elif "destination port" in lower_map:
        out["dst_port"] = pd.to_numeric(working[lower_map["destination port"]], errors="coerce")
    else:
        out["dst_port"] = 443.0

    out["connection_frequency"] = (
        pd.to_numeric(working[lower_map["connection_frequency"]], errors="coerce")
        if "connection_frequency" in lower_map
        else (
            pd.to_numeric(working[lower_map["ct_srv_src"]], errors="coerce")
            if "ct_srv_src" in lower_map
            else (out["packet_rate"].fillna(15.0) * 0.35).clip(1.0, 5000.0)
        )
    )
    out["syn_ack_ratio"] = (
        pd.to_numeric(working[lower_map["syn_ack_ratio"]], errors="coerce")
        if "syn_ack_ratio" in lower_map
        else 0.85
    )
    out["failed_conn_ratio"] = (
        pd.to_numeric(working[lower_map["failed_conn_ratio"]], errors="coerce")
        if "failed_conn_ratio" in lower_map
        else 0.04
    )

    out = out.replace([np.inf, -np.inf], np.nan)
    return out[ANOMALY_FEATURES], missing
