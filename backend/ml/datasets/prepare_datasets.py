"""Dataset preparation module for CyberShield AI.

Checks ml/datasets/raw/ for user-supplied CICIDS2017, UNSW-NB15, or phishing CSVs.
If raw files are absent, generates reproducible domain-accurate benchmark datasets
matching exact CICIDS2017, UNSW-NB15, Phishing URL, and Anomaly telemetry schemas,
plus ready-to-upload sample CSVs for interactive SOC demonstrations.
"""

from pathlib import Path
from typing import Dict, List
import numpy as np
import pandas as pd

from ml.preprocessing.network_preprocessor import (
    ANOMALY_FEATURES,
    CICIDS2017_NUMERIC_FEATURES,
    UNSW_NB15_CATEGORICAL_FEATURES,
    UNSW_NB15_NUMERIC_FEATURES,
)


DATASET_DIR = Path(__file__).resolve().parent
RAW_DIR = DATASET_DIR / "raw"
SAMPLES_DIR = DATASET_DIR / "samples"


def _ensure_dirs() -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)


def generate_cicids2017_benchmark(n_rows: int = 10500, seed: int = 42) -> Path:
    """Create a realistic CICIDS2017-schema benchmark dataset with 7 supported classes."""
    out_path = DATASET_DIR / "cicids2017_benchmark.csv"
    raw_dir = RAW_DIR / "cicids2017"
    if raw_dir.exists() and list(raw_dir.glob("*.csv")):
        frames = [pd.read_csv(f, low_memory=False) for f in sorted(raw_dir.glob("*.csv"))[:4]]
        df = pd.concat(frames, ignore_index=True)
        df.columns = [c.strip() for c in df.columns]
        if len(df) > 60000:
            df = df.sample(n=60000, random_state=seed)
        df.to_csv(out_path, index=False)
        return out_path

    rng = np.random.default_rng(seed)
    class_counts = {
        "Benign": int(n_rows * 0.42),
        "DoS": int(n_rows * 0.14),
        "DDoS": int(n_rows * 0.13),
        "PortScan": int(n_rows * 0.11),
        "Brute Force": int(n_rows * 0.08),
        "Botnet": int(n_rows * 0.06),
        "Web Attack": n_rows - int(n_rows * 0.94),
    }

    rows: List[pd.DataFrame] = []
    for label, count in class_counts.items():
        if label == "Benign":
            dst_port = rng.choice([80, 443, 53, 22, 8080, 3306], size=count, p=[0.25, 0.45, 0.15, 0.05, 0.06, 0.04])
            flow_dur = rng.lognormal(mean=10.5, sigma=1.4, size=count)
            fwd_pkts = rng.integers(3, 45, size=count)
            bwd_pkts = rng.integers(2, 42, size=count)
            fwd_len = fwd_pkts * rng.uniform(55, 320, size=count)
            bwd_len = bwd_pkts * rng.uniform(80, 650, size=count)
            syn = rng.integers(0, 2, size=count)
            ack = rng.integers(1, 20, size=count)
            rst = rng.choice([0, 1], size=count, p=[0.92, 0.08])
            psh = rng.integers(0, 8, size=count)
            init_win = rng.choice([8192, 29200, 64240, 65535], size=count)
        elif label == "DoS":
            dst_port = rng.choice([80, 443, 8080], size=count, p=[0.55, 0.35, 0.10])
            flow_dur = rng.lognormal(mean=12.8, sigma=1.1, size=count)
            fwd_pkts = rng.integers(35, 380, size=count)
            bwd_pkts = rng.integers(0, 12, size=count)
            fwd_len = fwd_pkts * rng.uniform(180, 720, size=count)
            bwd_len = bwd_pkts * rng.uniform(40, 180, size=count)
            syn = rng.integers(2, 18, size=count)
            ack = rng.integers(1, 10, size=count)
            rst = rng.integers(0, 4, size=count)
            psh = rng.integers(1, 14, size=count)
            init_win = rng.choice([256, 512, 29200, 65535], size=count)
        elif label == "DDoS":
            dst_port = rng.choice([80, 443, 53], size=count, p=[0.5, 0.4, 0.1])
            flow_dur = rng.lognormal(mean=11.4, sigma=1.0, size=count)
            fwd_pkts = rng.integers(120, 1200, size=count)
            bwd_pkts = rng.integers(0, 8, size=count)
            fwd_len = fwd_pkts * rng.uniform(280, 960, size=count)
            bwd_len = bwd_pkts * rng.uniform(0, 90, size=count)
            syn = rng.integers(8, 55, size=count)
            ack = rng.integers(0, 6, size=count)
            rst = rng.integers(1, 8, size=count)
            psh = rng.integers(0, 4, size=count)
            init_win = rng.choice([0, 256, 512, 1024], size=count)
        elif label == "PortScan":
            dst_port = rng.integers(1, 65535, size=count)
            flow_dur = rng.lognormal(mean=4.8, sigma=1.1, size=count)
            fwd_pkts = rng.integers(1, 4, size=count)
            bwd_pkts = rng.integers(0, 2, size=count)
            fwd_len = fwd_pkts * rng.uniform(40, 72, size=count)
            bwd_len = bwd_pkts * rng.uniform(0, 64, size=count)
            syn = rng.integers(1, 3, size=count)
            ack = rng.choice([0, 1], size=count, p=[0.7, 0.3])
            rst = rng.integers(0, 2, size=count)
            psh = np.zeros(count)
            init_win = rng.choice([1024, 2048, 4096], size=count)
        elif label == "Brute Force":
            dst_port = rng.choice([22, 21, 3389, 80, 443], size=count, p=[0.42, 0.18, 0.18, 0.12, 0.10])
            flow_dur = rng.lognormal(mean=9.4, sigma=0.9, size=count)
            fwd_pkts = rng.integers(12, 48, size=count)
            bwd_pkts = rng.integers(10, 42, size=count)
            fwd_len = fwd_pkts * rng.uniform(60, 165, size=count)
            bwd_len = bwd_pkts * rng.uniform(75, 220, size=count)
            syn = rng.integers(1, 3, size=count)
            ack = rng.integers(8, 36, size=count)
            rst = rng.integers(0, 3, size=count)
            psh = rng.integers(4, 22, size=count)
            init_win = rng.choice([8192, 29200, 64240], size=count)
        elif label == "Botnet":
            dst_port = rng.choice([8080, 6667, 443, 8443, 53], size=count, p=[0.35, 0.25, 0.20, 0.12, 0.08])
            flow_dur = rng.lognormal(mean=11.8, sigma=0.8, size=count)
            fwd_pkts = rng.integers(8, 30, size=count)
            bwd_pkts = rng.integers(6, 26, size=count)
            fwd_len = fwd_pkts * rng.uniform(95, 240, size=count)
            bwd_len = bwd_pkts * rng.uniform(110, 380, size=count)
            syn = rng.integers(1, 3, size=count)
            ack = rng.integers(5, 22, size=count)
            rst = rng.choice([0, 1], size=count, p=[0.85, 0.15])
            psh = rng.integers(3, 15, size=count)
            init_win = rng.choice([16384, 29200, 65535], size=count)
        else:  # Web Attack
            dst_port = rng.choice([80, 443, 8080, 8443], size=count, p=[0.42, 0.38, 0.12, 0.08])
            flow_dur = rng.lognormal(mean=9.8, sigma=1.1, size=count)
            fwd_pkts = rng.integers(6, 28, size=count)
            bwd_pkts = rng.integers(4, 20, size=count)
            fwd_len = fwd_pkts * rng.uniform(260, 890, size=count)
            bwd_len = bwd_pkts * rng.uniform(180, 950, size=count)
            syn = rng.integers(1, 2, size=count)
            ack = rng.integers(4, 20, size=count)
            rst = rng.choice([0, 1], size=count, p=[0.88, 0.12])
            psh = rng.integers(3, 14, size=count)
            init_win = rng.choice([29200, 64240, 65535], size=count)

        dur_sec = np.maximum(flow_dur / 1_000_000.0, 1e-4)
        total_pkts = fwd_pkts + bwd_pkts
        total_bytes = fwd_len + bwd_len
        flow_bytes_s = total_bytes / dur_sec
        flow_pkts_s = total_pkts / dur_sec
        fwd_mean = fwd_len / np.maximum(fwd_pkts, 1)
        bwd_mean = np.where(bwd_pkts > 0, bwd_len / np.maximum(bwd_pkts, 1), 0.0)
        flow_iat = flow_dur / np.maximum(total_pkts - 1, 1)
        avg_pkt = total_bytes / np.maximum(total_pkts, 1)
        active_mean = flow_dur * rng.uniform(0.15, 0.65, size=count)
        idle_mean = flow_dur * rng.uniform(0.05, 0.45, size=count)

        # Realistic telemetry noise and occasional missing values for cleaning pipeline verification
        src_ips = [f"192.168.{rng.integers(1, 25)}.{rng.integers(10, 240)}" if label == "Benign"
                   else f"{rng.choice([45, 91, 103, 185, 198])}.{rng.integers(10, 250)}.{rng.integers(1, 250)}.{rng.integers(2, 250)}"
                   for _ in range(count)]
        dst_ips = [f"10.0.{rng.integers(0, 8)}.{rng.integers(2, 60)}" for _ in range(count)]

        chunk = pd.DataFrame({
            "Src IP": src_ips,
            "Dst IP": dst_ips,
            "Protocol": rng.choice(["TCP", "UDP"], size=count, p=[0.88, 0.12]),
            "Destination Port": dst_port,
            "Flow Duration": np.round(flow_dur, 2),
            "Total Fwd Packets": fwd_pkts,
            "Total Backward Packets": bwd_pkts,
            "Total Length of Fwd Packets": np.round(fwd_len, 2),
            "Total Length of Bwd Packets": np.round(bwd_len, 2),
            "Flow Bytes/s": np.round(flow_bytes_s, 2),
            "Flow Packets/s": np.round(flow_pkts_s, 2),
            "Fwd Packet Length Mean": np.round(fwd_mean, 2),
            "Bwd Packet Length Mean": np.round(bwd_mean, 2),
            "Flow IAT Mean": np.round(flow_iat, 2),
            "SYN Flag Count": syn,
            "ACK Flag Count": ack,
            "RST Flag Count": rst,
            "PSH Flag Count": psh,
            "Average Packet Size": np.round(avg_pkt, 2),
            "Init_Win_bytes_forward": init_win,
            "Active Mean": np.round(active_mean, 2),
            "Idle Mean": np.round(idle_mean, 2),
            "Label": label,
        })
        rows.append(chunk)

    df = pd.concat(rows, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    # Inject ~1% realistic missing values & 0.5% duplicates to exercise preprocessing pipeline
    nan_idx = rng.choice(df.index, size=max(10, int(len(df) * 0.01)), replace=False)
    df.loc[nan_idx, "Flow Bytes/s"] = np.nan
    df = pd.concat([df, df.sample(n=40, random_state=seed)], ignore_index=True)
    df.to_csv(out_path, index=False)

    # Save sample upload CSV (mixed realistic traffic)
    sample_df = df.drop(columns=["Label"]).head(35).copy()
    sample_df.to_csv(SAMPLES_DIR / "sample_cicids2017.csv", index=False)
    return out_path


def generate_unsw_nb15_benchmark(n_rows: int = 9000, seed: int = 77) -> Path:
    """Create a realistic UNSW-NB15-schema benchmark dataset with 7 supported classes."""
    out_path = DATASET_DIR / "unsw_nb15_benchmark.csv"
    raw_dir = RAW_DIR / "unsw_nb15"
    if raw_dir.exists() and list(raw_dir.glob("*.csv")):
        frames = [pd.read_csv(f, low_memory=False) for f in sorted(raw_dir.glob("*.csv"))[:4]]
        df = pd.concat(frames, ignore_index=True)
        df.columns = [c.strip() for c in df.columns]
        if len(df) > 60000:
            df = df.sample(n=60000, random_state=seed)
        df.to_csv(out_path, index=False)
        return out_path

    rng = np.random.default_rng(seed)
    class_counts = {
        "Normal": int(n_rows * 0.40),
        "Generic": int(n_rows * 0.16),
        "Exploits": int(n_rows * 0.14),
        "Fuzzers": int(n_rows * 0.10),
        "DoS": int(n_rows * 0.09),
        "Reconnaissance": int(n_rows * 0.06),
        "Backdoor": n_rows - int(n_rows * 0.95),
    }

    rows: List[pd.DataFrame] = []
    for cat, count in class_counts.items():
        if cat == "Normal":
            proto = rng.choice(["tcp", "udp"], size=count, p=[0.78, 0.22])
            service = rng.choice(["http", "dns", "ssh", "ssl", "-"], size=count, p=[0.3, 0.2, 0.1, 0.2, 0.2])
            state = rng.choice(["FIN", "CON", "INT"], size=count, p=[0.65, 0.25, 0.10])
            dur = rng.lognormal(-1.2, 1.3, size=count)
            spkts = rng.integers(4, 50, size=count)
            dpkts = rng.integers(4, 48, size=count)
            sttl = rng.choice([31, 64, 128], size=count)
            dttl = rng.choice([29, 64, 128], size=count)
            ct_srv = rng.integers(1, 8, size=count)
            ct_sttl = rng.choice([0, 1], size=count, p=[0.85, 0.15])
        elif cat == "Generic":
            proto = rng.choice(["udp", "tcp"], size=count, p=[0.75, 0.25])
            service = rng.choice(["dns", "-", "http"], size=count, p=[0.65, 0.25, 0.10])
            state = rng.choice(["INT", "CON"], size=count, p=[0.8, 0.2])
            dur = rng.lognormal(-4.5, 1.1, size=count)
            spkts = rng.integers(1, 6, size=count)
            dpkts = rng.integers(0, 3, size=count)
            sttl = rng.choice([254, 128], size=count, p=[0.85, 0.15])
            dttl = rng.choice([0, 252], size=count, p=[0.75, 0.25])
            ct_srv = rng.integers(10, 45, size=count)
            ct_sttl = rng.choice([2, 3], size=count)
        elif cat == "Exploits":
            proto = np.full(count, "tcp")
            service = rng.choice(["http", "smtp", "ftp", "ssh", "-"], size=count)
            state = rng.choice(["FIN", "RST"], size=count, p=[0.7, 0.3])
            dur = rng.lognormal(0.2, 1.0, size=count)
            spkts = rng.integers(12, 85, size=count)
            dpkts = rng.integers(8, 60, size=count)
            sttl = rng.choice([62, 254, 128], size=count)
            dttl = rng.choice([252, 64], size=count)
            ct_srv = rng.integers(1, 12, size=count)
            ct_sttl = rng.choice([1, 2], size=count)
        elif cat == "Fuzzers":
            proto = rng.choice(["tcp", "udp"], size=count, p=[0.85, 0.15])
            service = rng.choice(["http", "-", "ftp"], size=count)
            state = rng.choice(["FIN", "REQ", "RST"], size=count)
            dur = rng.lognormal(-0.8, 1.2, size=count)
            spkts = rng.integers(8, 38, size=count)
            dpkts = rng.integers(2, 22, size=count)
            sttl = rng.choice([254, 62], size=count)
            dttl = rng.choice([252, 60, 0], size=count)
            ct_srv = rng.integers(2, 16, size=count)
            ct_sttl = rng.choice([1, 2, 3], size=count)
        elif cat == "DoS":
            proto = rng.choice(["tcp", "udp", "unas"], size=count, p=[0.5, 0.3, 0.2])
            service = rng.choice(["-", "http", "dns"], size=count)
            state = rng.choice(["INT", "REQ", "FIN"], size=count, p=[0.6, 0.25, 0.15])
            dur = rng.lognormal(-2.1, 1.4, size=count)
            spkts = rng.integers(45, 350, size=count)
            dpkts = rng.integers(0, 12, size=count)
            sttl = rng.choice([254, 62], size=count)
            dttl = rng.choice([0, 252], size=count)
            ct_srv = rng.integers(12, 55, size=count)
            ct_sttl = rng.choice([2, 3, 6], size=count)
        elif cat == "Reconnaissance":
            proto = rng.choice(["tcp", "udp", "icmp"], size=count, p=[0.65, 0.25, 0.10])
            service = rng.choice(["-", "http", "ssh"], size=count)
            state = rng.choice(["INT", "REQ", "RST"], size=count)
            dur = rng.lognormal(-3.8, 1.0, size=count)
            spkts = rng.integers(1, 5, size=count)
            dpkts = rng.integers(0, 3, size=count)
            sttl = rng.choice([254, 64], size=count)
            dttl = rng.choice([0, 252], size=count)
            ct_srv = rng.integers(5, 25, size=count)
            ct_sttl = rng.choice([2, 3], size=count)
        else:  # Backdoor
            proto = rng.choice(["tcp", "unas"], size=count, p=[0.75, 0.25])
            service = rng.choice(["-", "irc", "ssh"], size=count)
            state = rng.choice(["FIN", "CON", "INT"], size=count)
            dur = rng.lognormal(0.9, 1.0, size=count)
            spkts = rng.integers(10, 40, size=count)
            dpkts = rng.integers(4, 24, size=count)
            sttl = rng.choice([254, 62], size=count)
            dttl = rng.choice([252, 0], size=count)
            ct_srv = rng.integers(1, 6, size=count)
            ct_sttl = rng.choice([1, 2, 6], size=count)

        sbytes = spkts * rng.uniform(64, 720, size=count)
        dbytes = dpkts * rng.uniform(40, 820, size=count)
        dur_safe = np.maximum(dur, 1e-4)
        rate = (spkts + dpkts) / dur_safe
        sload = (sbytes * 8.0) / dur_safe
        dload = (dbytes * 8.0) / dur_safe
        sinpkt = (dur_safe * 1000.0) / np.maximum(spkts, 1)
        dinpkt = (dur_safe * 1000.0) / np.maximum(dpkts, 1)
        sjit = sinpkt * rng.uniform(0.05, 0.45, size=count)
        djit = dinpkt * rng.uniform(0.05, 0.45, size=count)

        chunk = pd.DataFrame({
            "srcip": [f"172.16.{rng.integers(1, 15)}.{rng.integers(2, 240)}" for _ in range(count)],
            "dstip": [f"149.171.{rng.integers(1, 20)}.{rng.integers(2, 240)}" for _ in range(count)],
            "dsport": rng.choice([80, 443, 53, 22, 25, 8080], size=count),
            "dur": np.round(dur_safe, 5),
            "proto": proto,
            "service": service,
            "state": state,
            "spkts": spkts,
            "dpkts": dpkts,
            "sbytes": np.round(sbytes, 2),
            "dbytes": np.round(dbytes, 2),
            "rate": np.round(rate, 2),
            "sttl": sttl,
            "dttl": dttl,
            "sload": np.round(sload, 2),
            "dload": np.round(dload, 2),
            "sinpkt": np.round(sinpkt, 3),
            "dinpkt": np.round(dinpkt, 3),
            "sjit": np.round(sjit, 3),
            "djit": np.round(djit, 3),
            "ct_srv_src": ct_srv,
            "ct_state_ttl": ct_sttl,
            "attack_cat": cat,
        })
        rows.append(chunk)

    df = pd.concat(rows, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    df.to_csv(out_path, index=False)
    df.drop(columns=["attack_cat"]).head(30).to_csv(SAMPLES_DIR / "sample_unsw_nb15.csv", index=False)
    return out_path


def generate_phishing_benchmark(n_rows: int = 6000, seed: int = 101) -> Path:
    """Create a realistic phishing vs legitimate URL corpus for static ML training."""
    out_path = DATASET_DIR / "phishing_urls_benchmark.csv"
    raw_file = RAW_DIR / "phishing_urls.csv"
    if raw_file.exists():
        df = pd.read_csv(raw_file)
        df.to_csv(out_path, index=False)
        return out_path

    rng = np.random.default_rng(seed)
    legit_domains = [
        "github.com", "docs.python.org", "developer.mozilla.org", "aws.amazon.com",
        "cloud.google.com", "learn.microsoft.com", "stackoverflow.com", "pypi.org",
        "portal.azure.com", "accounts.google.com", "mail.proton.me", "stripe.com",
        "npmjs.com", "cloudflare.com", "kaggle.com", "arxiv.org", "nist.gov",
        "mitre.org", "owasp.org", "security.apple.com", "login.salesforce.com",
        "react.dev", "fastapi.tiangolo.com", "scikit-learn.org",
        "auth.company-sso.io", "billing-portal.acme.co", "bit.ly", "t.co",
    ]
    legit_paths = [
        "/docs/getting-started", "/api/v2/reference", "/en-US/guide/security",
        "/releases/tag/v1.4.2", "/dashboard/overview", "/oauth2/authorize?client_id=48291",
        "/search?q=cybersecurity+analytics&page=2", "/account/settings/profile",
        "/blog/zero-trust-architecture-2026", "/courses/machine-learning/syllabus",
        "/billing/invoices?year=2026", "/auth/login?next=/workspace",
        "/verify/email?token=819204&redirect=portal", "/security/password-reset",
        "/2026/docs/release-notes",
    ]
    brand_targets = ["paypal", "microsoft", "apple", "amazon", "chase", "wellsfargo", "dhl", "netflix", "office365", "binance"]
    phish_tlds = ["tk", "xyz", "top", "click", "icu", "work", "cf", "gq", "com", "net", "info", "org"]
    phish_words = ["verify", "secure", "update", "login", "suspended", "unlock", "billing", "confirm", "account", "auth"]

    records: List[Dict[str, object]] = []
    half = n_rows // 2
    for i in range(half):
        dom = rng.choice(legit_domains)
        path = rng.choice(legit_paths)
        scheme = "https" if rng.random() > 0.14 else "http"
        extra = f"&token={rng.integers(10000, 99999)}" if "?" in path and rng.random() > 0.45 else ""
        if rng.random() < 0.08:
            # Legitimate internal/sandbox IP-hosted dev dashboard or non-standard port
            dom = f"192.168.1.{rng.integers(10, 90)}:8080"
            scheme = "http"
        url = f"{scheme}://{dom}{path}{extra}"
        records.append({"url": url, "label": 0, "category": "Legitimate"})

    for i in range(n_rows - half):
        style = rng.choice(
            ["brand_sub", "ip_host", "keyword_path", "shortener", "punycode", "clean_lookalike"],
            p=[0.28, 0.14, 0.24, 0.10, 0.08, 0.16],
        )
        brand = rng.choice(brand_targets)
        w1, w2 = rng.choice(phish_words, size=2, replace=False)
        tld = rng.choice(phish_tlds)
        scheme = "http" if rng.random() > 0.42 else "https"
        if style == "brand_sub":
            url = f"{scheme}://{brand}-{w1}.security-{w2}-portal.{tld}/auth/{w1}?session={rng.integers(100000, 999999)}&redirect=//verify"
        elif style == "ip_host":
            ip = f"{rng.integers(11, 223)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}.{rng.integers(2, 254)}"
            port = f":{rng.choice([8080, 8443, 8888])}" if rng.random() > 0.5 else ""
            url = f"http://{ip}{port}/{brand}/{w1}_{w2}.php?id={rng.integers(1000, 9999)}"
        elif style == "keyword_path":
            url = f"{scheme}://{w1}-{brand}-support.{tld}/{w2}/credential-check/{brand}_login.html?user=verify@mail"
        elif style == "shortener":
            short = rng.choice(["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy"])
            code = "".join(rng.choice(list("aAbBcCdDeE123456789xyz"), size=7))
            url = f"http://{short}/{code}?{w1}={brand}"
        elif style == "punycode":
            url = f"{scheme}://xn--{brand}-{w1}.{tld}/portal/{w2}/signin?urgent=1"
        else:
            # Subtler HTTPS lookalike domains that overlap structurally with legitimate portals
            url = f"https://{brand}-helpdesk.{rng.choice(['com', 'net', 'org', 'co'])}/{w1}/session?id={rng.integers(1000, 9999)}"
        records.append({"url": url, "label": 1, "category": "Suspicious"})

    df = pd.DataFrame(records).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    df.to_csv(out_path, index=False)
    return out_path


def generate_anomaly_benchmark(n_rows: int = 5000, seed: int = 202) -> Path:
    """Create normal baseline + labeled anomalous traffic benchmark for Isolation Forest."""
    out_path = DATASET_DIR / "anomaly_traffic_benchmark.csv"
    rng = np.random.default_rng(seed)

    n_normal = int(n_rows * 0.90)
    n_anom = n_rows - n_normal

    normal_df = pd.DataFrame({
        "source_ip": [f"10.10.{rng.integers(1, 12)}.{rng.integers(10, 220)}" for _ in range(n_normal)],
        "dst_port": rng.choice([80, 443, 53, 22, 3306, 5432], size=n_normal, p=[0.22, 0.48, 0.14, 0.06, 0.05, 0.05]),
        "packet_rate": np.clip(rng.normal(45, 18, size=n_normal), 2, 160),
        "byte_volume": np.clip(rng.normal(28000, 12000, size=n_normal), 600, 95000),
        "duration": np.clip(rng.lognormal(4.8, 0.7, size=n_normal), 10, 4500),
        "avg_packet_size": np.clip(rng.normal(620, 180, size=n_normal), 64, 1480),
        "connection_frequency": np.clip(rng.normal(14, 6, size=n_normal), 1, 55),
        "syn_ack_ratio": np.clip(rng.normal(0.92, 0.12, size=n_normal), 0.4, 1.4),
        "failed_conn_ratio": np.clip(rng.beta(1.5, 25, size=n_normal), 0.0, 0.25),
        "is_anomaly_gt": 0,
    })

    anom_df = pd.DataFrame({
        "source_ip": [f"185.220.{rng.integers(10, 99)}.{rng.integers(2, 240)}" for _ in range(n_anom)],
        "dst_port": rng.choice([4444, 6667, 31337, 22, 3389, 80, 1337], size=n_anom),
        "packet_rate": np.concatenate([
            rng.uniform(350, 2400, size=n_anom // 2),
            rng.uniform(1, 5, size=n_anom - n_anom // 2),
        ]),
        "byte_volume": np.concatenate([
            rng.uniform(220000, 1800000, size=n_anom // 2),
            rng.uniform(180000, 950000, size=n_anom - n_anom // 2),
        ]),
        "duration": rng.choice([0.8, 2.5, 42000.0, 85000.0], size=n_anom) * rng.uniform(0.6, 1.5, size=n_anom),
        "avg_packet_size": rng.choice([48, 64, 1490], size=n_anom) + rng.normal(0, 8, size=n_anom),
        "connection_frequency": rng.uniform(120, 1400, size=n_anom),
        "syn_ack_ratio": rng.uniform(2.5, 14.0, size=n_anom),
        "failed_conn_ratio": rng.uniform(0.45, 0.96, size=n_anom),
        "is_anomaly_gt": 1,
    })

    df = pd.concat([normal_df, anom_df], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    for col in ANOMALY_FEATURES:
        df[col] = np.round(df[col], 3)
    df.to_csv(out_path, index=False)

    # Save sample anomaly CSV without ground truth label
    sample_anom = df.drop(columns=["is_anomaly_gt"]).head(30).copy()
    sample_anom.to_csv(SAMPLES_DIR / "sample_anomaly_traffic.csv", index=False)
    return out_path


def prepare_all_datasets() -> Dict[str, Path]:
    _ensure_dirs()
    return {
        "cicids2017": generate_cicids2017_benchmark(),
        "unsw_nb15": generate_unsw_nb15_benchmark(),
        "phishing": generate_phishing_benchmark(),
        "anomaly": generate_anomaly_benchmark(),
    }


if __name__ == "__main__":
    paths = prepare_all_datasets()
    for name, p in paths.items():
        print(f"Prepared {name}: {p}")
