from collections import defaultdict
from typing import Any, Dict, List, Optional
import httpx
from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.database.session import get_db
from app.models.db_models import NetworkEvent, PhishingScan, SecurityAlert, User
from ml.preprocessing.network_preprocessor import DEFENSIVE_RECOMMENDATIONS


router = APIRouter(prefix="/api/threats", tags=["Threat Intelligence"])


@router.get("")
def get_threat_intelligence(
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    lookup_ip: Optional[str] = Query(default=None, description="Optional IP to query if AbuseIPDB API key is configured"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    settings = get_settings()
    query = db.query(NetworkEvent).filter(~NetworkEvent.attack_category.in_(["Benign", "Normal"]))
    if category:
        query = query.filter(NetworkEvent.attack_category == category)
    if severity:
        query = query.filter(NetworkEvent.risk_severity == severity)

    threat_events = query.order_by(desc(NetworkEvent.event_timestamp)).limit(400).all()

    # Aggregate threat categories
    cat_summary: Dict[str, Dict[str, Any]] = {}
    ip_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"ip": "", "events": 0, "categories": set(), "max_severity": "Low", "last_seen": "", "sources": set()}
    )
    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

    for ev in threat_events:
        c = ev.attack_category
        if c not in cat_summary:
            cat_summary[c] = {
                "category": c,
                "count": 0,
                "highest_severity": ev.risk_severity,
                "avg_confidence": [],
                "recommendations": DEFENSIVE_RECOMMENDATIONS.get(c, DEFENSIVE_RECOMMENDATIONS["Generic"]),
            }
        cat_summary[c]["count"] += 1
        cat_summary[c]["avg_confidence"].append(float(ev.confidence_score or 0.0))
        if sev_rank.get(ev.risk_severity, 1) > sev_rank.get(cat_summary[c]["highest_severity"], 1):
            cat_summary[c]["highest_severity"] = ev.risk_severity

        ip_rec = ip_stats[ev.src_ip]
        ip_rec["ip"] = ev.src_ip
        ip_rec["events"] += 1
        ip_rec["categories"].add(c)
        ip_rec["sources"].add(ev.data_source_type)
        if sev_rank.get(ev.risk_severity, 1) > sev_rank.get(ip_rec["max_severity"], 1):
            ip_rec["max_severity"] = ev.risk_severity
        ts_str = ev.event_timestamp.isoformat()
        if ts_str > ip_rec["last_seen"]:
            ip_rec["last_seen"] = ts_str

    categories_list = []
    for item in cat_summary.values():
        confs = item.pop("avg_confidence")
        item["avg_confidence"] = round((sum(confs) / len(confs)) * 100.0, 1) if confs else 0.0
        categories_list.append(item)
    categories_list.sort(key=lambda x: x["count"], reverse=True)

    suspicious_ips = [
        {
            "ip": v["ip"],
            "event_count": v["events"],
            "categories": sorted(list(v["categories"])),
            "severity": v["max_severity"],
            "last_seen": v["last_seen"],
            "origin": "dataset_derived (" + ", ".join(sorted(v["sources"])) + ")",
        }
        for v in ip_stats.values()
    ]
    suspicious_ips.sort(key=lambda x: x["event_count"], reverse=True)

    # Threat indicators (IPs + flagged phishing domains)
    phishing_domains = (
        db.query(PhishingScan)
        .filter(PhishingScan.predicted_label == "Suspicious")
        .order_by(desc(PhishingScan.created_at))
        .limit(20)
        .all()
    )
    indicators = [
        {
            "indicator": ip_item["ip"],
            "type": "IPv4",
            "threat_type": ", ".join(ip_item["categories"][:2]),
            "severity": ip_item["severity"],
            "confidence_pct": 85.0,
            "source": ip_item["origin"],
        }
        for ip_item in suspicious_ips[:12]
    ] + [
        {
            "indicator": p.domain,
            "type": "Domain",
            "threat_type": "Phishing Lure",
            "severity": p.risk_level,
            "confidence_pct": round(p.confidence_score * 100.0, 1),
            "source": "user_input_scan",
        }
        for p in phishing_domains[:8]
    ]

    # Threat timeline
    timeline_buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"Critical": 0, "High": 0, "Medium": 0, "Low": 0})
    for ev in reversed(threat_events[:150]):
        bucket = ev.event_timestamp.strftime("%Y-%m-%d %H:%M")
        timeline_buckets[bucket][ev.risk_severity] = timeline_buckets[bucket].get(ev.risk_severity, 0) + 1
    threat_timeline = [{"timestamp": k, **v} for k, v in timeline_buckets.items()][-16:]

    # Optional external threat intel lookup ONLY when API key is explicitly configured
    external_feed_status = {
        "abuseipdb_configured": bool(settings.ABUSEIPDB_API_KEY),
        "otx_configured": bool(settings.OTX_API_KEY),
        "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY),
        "active_mode": "live_api" if (settings.ABUSEIPDB_API_KEY or settings.OTX_API_KEY) else "dataset_derived",
        "notice": (
            "External threat intelligence feeds are connected."
            if (settings.ABUSEIPDB_API_KEY or settings.OTX_API_KEY)
            else "No external threat feed API keys configured (.env). Showing dataset-derived and analyst-scanned intelligence only."
        ),
        "live_lookup_result": None,
    }

    if lookup_ip and settings.ABUSEIPDB_API_KEY:
        try:
            resp = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": lookup_ip, "maxAgeInDays": "90"},
                timeout=6.0,
            )
            if resp.status_code == 200:
                external_feed_status["live_lookup_result"] = resp.json().get("data")
        except Exception as exc:
            external_feed_status["notice"] = f"External feed lookup failed cleanly: {exc}"

    return {
        "feed_status": external_feed_status,
        "total_threat_records": len(threat_events),
        "detected_categories": categories_list,
        "suspicious_ips": suspicious_ips[:25],
        "indicators": indicators,
        "threat_timeline": threat_timeline,
    }
