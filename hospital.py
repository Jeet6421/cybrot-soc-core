"""Hospital-specific telemetry (PR 16): the log source catalog, the threat taxonomy with severity SLAs, normalization
of Suricata IDS alerts from passive medical-device monitoring, and the clock-skew setting.

No Flask and no database here, so each piece can be tested on its own. app.py and routes/telemetry.py call these."""
import ipaddress
import os
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

# change_management is the only source whose approved_change is trusted (see app._stamp_events). Its connector must
# read the hospital's change system of record, not the sender's own claim.
LOG_SOURCE_KINDS = ("wazuh", "suricata_ids", "ehr_his_audit", "ad_iam", "firewall_syslog", "edr", "custom",
                    "change_management")

THREAT_CATEGORIES = ("ransomware", "phishing", "credential_abuse_impossible_travel", "patient_record_snooping",
                     "medical_device_unexpected_egress", "unknown_network_asset", "tampering", "other")

# Minutes to act on an alert, by severity. A hospital's SOC is measured against these.
SLA_MINUTES = {"critical": 15, "high": 240, "medium": 1440, "low": 10080}

# Silent log sources (PR I). A source that has reported before and then stays quiet longer than its threshold raises one
# SILENT_LOG_SOURCE alert. Minutes of silence by kind. EHR access audit and EDR are blind to snooping and ransomware
# within the hour, so they get 30 minutes. Network and identity sources get 2 hours. change_management is None: its
# changes are scheduled and irregular, so quiet is normal and it is not checked. A source's own silence_after_minutes
# overrides these defaults, and 0 opts the source out.
SILENCE_MINUTES = {"ehr_his_audit": 30, "edr": 30, "wazuh": 120, "suricata_ids": 120, "firewall_syslog": 120,
                   "ad_iam": 120, "custom": 120, "change_management": None}
SILENCE_MINUTES_OTHER = 120
# Losing these hides a breach in progress, so a silent one is high severity. Everything else is medium.
SILENCE_SEVERITY = {"ehr_his_audit": "high", "edr": "high"}
SILENCE_MIN_MINUTES, SILENCE_MAX_MINUTES = 5, 10080


def silence_after_minutes(kind, override=None):
    """Minutes of silence before a source is reported, or None when it is not checked. `override` is the source's own
    setting: None uses the kind's default, and 0 opts the source out."""
    if override is not None:
        return None if override == 0 else override
    return SILENCE_MINUTES.get(kind, SILENCE_MINUTES_OTHER)


def silence_severity(kind):
    return SILENCE_SEVERITY.get(kind, "medium")


# Per-hospital detection settings (PR M). The defaults are the pilot values in detect.py, and time_zone is UTC, which is
# what the rules used before this change. So a hospital that changes nothing sees the same alerts as before. The bounds
# let a hospital tune a rule without switching it off or making it blind: a threshold can move only within its range.
DETECTION_DEFAULTS = {"time_zone": "UTC", "offhours_start_hour": 22, "offhours_end_hour": 6,
                      "hc_end_001_file_threshold": 50, "hc_end_001_window_minutes": 5,
                      "hc_ops_002_failure_threshold": 3, "hc_ops_002_window_minutes": 1440}
DETECTION_BOUNDS = {
    "offhours_start_hour": (0, 23), "offhours_end_hour": (0, 23),
    "hc_end_001_file_threshold": (10, 1000), "hc_end_001_window_minutes": (1, 60),
    "hc_ops_002_failure_threshold": (2, 20), "hc_ops_002_window_minutes": (60, 2880),
}
# An IANA name such as Asia/Kolkata or America/Port-au-Prince. The check below is what stops a path or a blank.
_ZONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*")


def validate_detection_settings(values):
    """Check a complete set of detection settings and return it cleaned. Raises ValueError with the reason."""
    zone = values.get("time_zone")
    if not isinstance(zone, str) or len(zone) > 64 or not _ZONE_NAME.fullmatch(zone):
        raise ValueError("time_zone must be an IANA time zone name such as Asia/Kolkata")
    try:
        ZoneInfo(zone)
    except (KeyError, ValueError):  # zoneinfo raises KeyError for a name it does not have
        raise ValueError("time_zone must be an IANA time zone name such as Asia/Kolkata")
    clean = {"time_zone": zone}
    for key, (low, high) in DETECTION_BOUNDS.items():
        value = values.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"{key} must be a whole number from {low} to {high}")
        clean[key] = value
    if clean["offhours_start_hour"] == clean["offhours_end_hour"]:
        raise ValueError("offhours_start_hour and offhours_end_hour must be different")
    return clean

# The rules whose meaning is fixed. Wazuh and Suricata alerts have no fixed mapping, so their text decides.
RULE_CATEGORY = {
    "FAILED_LOGIN_BURST": "credential_abuse_impossible_travel",
    "BULK_RECORD_ACCESS": "patient_record_snooping",
    "OFFHOURS_ACCESS": "patient_record_snooping",
    "HC-END-001": "ransomware",
    "HC-END-004": "tampering",
    "HC-OPS-002": "tampering",
    "HC-AUD-001": "tampering",
    "HC-MED-004": "medical_device_unexpected_egress",
}
KEYWORD_CATEGORY = (("ransom", "ransomware"), ("phish", "phishing"), ("tamper", "tampering"))

# ---- CERT-In 6-hour incident reporting (PR 18) ---------------------------------------------------------------
# CERT-In Directions (2022) require a reportable cyber incident to be reported within 6 hours of noticing it.
# The clock here starts when the SOC raises the alert (alerts.detected_at).
CERT_IN_REPORT_HOURS = 6
DEFAULT_DUE_SOON_MINUTES = 120
# PILOT DEFAULT, not legal advice: alerts of these threat categories at high or critical severity are flagged as
# CERT-In reportable when they are raised. The hospital's compliance owner must confirm this list before go-live.
# Failed-login bursts and unknown network assets are left out on purpose: they are noisy, and a wrong flag starts
# a 6-hour clock on something nobody has to report.
CERT_IN_REPORTABLE_CATEGORIES = ("ransomware", "phishing", "patient_record_snooping",
                                 "medical_device_unexpected_egress", "tampering")
CERT_IN_REPORTABLE_SEVERITIES = ("critical", "high")
# What a CERT-In acknowledgement reference may look like: letters, digits and . _ / - (3 to 64 characters).
_CERT_IN_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{2,63}")


def cert_in_reportable(category, severity):
    """True when an alert of this threat category and severity starts the CERT-In 6-hour clock."""
    return category in CERT_IN_REPORTABLE_CATEGORIES and severity in CERT_IN_REPORTABLE_SEVERITIES


def valid_cert_in_reference(value):
    return isinstance(value, str) and _CERT_IN_REFERENCE.fullmatch(value) is not None


def cert_in_due_at(detected_at):
    """The reporting deadline for an alert detected at `detected_at` (a datetime)."""
    return detected_at + timedelta(hours=CERT_IN_REPORT_HOURS)


def cert_in_state(due_at, reported_at, now, due_soon_minutes=DEFAULT_DUE_SOON_MINUTES):
    """Where one reportable alert stands against its deadline.

    reported_on_time / reported_late   a report was recorded (at or before / after the deadline)
    overdue                            not reported and now is past the deadline (the SLA is breached)
    due_soon                           not reported and the deadline is no more than due_soon_minutes away
    on_track                           not reported and the deadline is further away than that
    Being exactly at the deadline is not yet a breach."""
    if reported_at is not None:
        return "reported_on_time" if reported_at <= due_at else "reported_late"
    if now > due_at:
        return "overdue"
    if due_at - now <= timedelta(minutes=due_soon_minutes):
        return "due_soon"
    return "on_track"


# Suricata's alert priority (1 is the most severe) to this app's severity.
SURICATA_PRIORITY = {1: "high", 2: "medium", 3: "low"}
_OFFSET = re.compile(r"([+-]\d{2})(\d{2})$")


def categorize(rule, summary="", detail=""):
    """The threat category for an alert: the rule's own mapping first, then keywords in its text, else 'other'."""
    if rule in RULE_CATEGORY:
        return RULE_CATEGORY[rule]
    text = f"{summary} {detail}".lower()
    for word, category in KEYWORD_CATEGORY:
        if word in text:
            return category
    return "other"


def _utc(value):
    """A UTC-aware datetime from either a 'YYYY-MM-DDTHH:MM:SS' string (alerts.created) or a datetime (timestamptz)."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def sla_status(severity, created, status, verdict_at, now):
    """(target minutes, breached) for one alert. Times are UTC datetimes (timestamptz) or 'YYYY-MM-DDTHH:MM:SS' text, or None.
    An open alert is breached once now passes its deadline. A closed alert is breached when its verdict came after
    the deadline; a closed alert with no verdict time is not judged (None)."""
    target = SLA_MINUTES.get(severity)
    if target is None or not created:
        return None, None
    deadline = _utc(created) + timedelta(minutes=target)
    if status == "closed":
        if not verdict_at:
            return target, None
        return target, _utc(verdict_at) > deadline
    return target, now > deadline


def max_ntp_skew_seconds():
    """MAX_NTP_SKEW_SECONDS: how far a source's event times may drift from this server's clock. Default 5 (CERT-In
    expects clocks synchronised to a trusted NTP source)."""
    try:
        return float(os.environ.get("MAX_NTP_SKEW_SECONDS") or 5)
    except ValueError:
        return 5.0


def medical_networks(raw):
    """MEDICAL_NET_CIDRS: comma-separated CIDRs of the medical device networks monitored passively, e.g. 10.20.0.0/16."""
    nets = []
    for part in (raw or "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def suricata_time(text):
    """Suricata timestamps look like 2026-11-28T09:20:00.123456+0000. Return the form with a colon in the offset."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("timestamp is missing")
    return _OFFSET.sub(r"\1:\2", text.strip())


def normalize_suricata(record, medical_nets):
    """One Suricata EVE record to the normalized event the ingest pipeline stores. Returns None for records that are
    not alerts (flow, stats and so on), so they are counted and ignored.

    Passive monitoring: the sensor only observes the medical VLAN, so the signal is what leaves it. A medical device
    sending to a public address is `medical_device_unexpected_egress`."""
    if not isinstance(record, dict) or record.get("event_type") != "alert":
        return None
    alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}
    try:
        src = ipaddress.ip_address(record.get("src_ip"))
        dst = ipaddress.ip_address(record.get("dest_ip"))
    except ValueError:
        raise ValueError("src_ip and dest_ip must be IP addresses")
    sid = alert.get("signature_id")
    signature = str(alert.get("signature") or "unnamed signature")[:200]
    priority = alert.get("severity")
    severity = SURICATA_PRIORITY.get(priority, "medium")
    egress = any(src in net for net in medical_nets) and dst.is_global
    if egress:
        category = "medical_device_unexpected_egress"
        severity = "critical" if priority == 1 else "high"
    else:
        category = categorize("", signature, str(alert.get("category") or ""))
    event = {
        "ts": suricata_time(record.get("timestamp")),
        "source": "suricata",
        "type": "suricata_alert",
        "host": str(src),
        "ip": str(dst),
        "detail": f"{signature} | {record.get('proto', '')} port {record.get('dest_port', '')} | sid {sid}"[:500],
        "attack_id": None,
        "threat_category": category,
        "severity": severity,
        "signature": signature,
        "sid": sid,
    }
    if record.get("flow_id") is not None and sid is not None:
        event["source_event_id"] = f"{record['flow_id']}:{sid}"
    return event
