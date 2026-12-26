"""Parse a small, explicit subset of Wazuh JSON alert formats."""
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone


class InvalidAlert(ValueError):
    pass


class UnsupportedAlert(InvalidAlert):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def path(obj, *keys):
    for key in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def source_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise InvalidAlert("missing or invalid source address")
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise InvalidAlert("invalid source address") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise InvalidAlert("non-actionable source address")
    return str(ip)


@dataclass(frozen=True)
class Event:
    event_key: str
    ts: float
    agent: str
    source: str
    kind: str


def normalize(raw, correlation_rule="100100"):
    if not isinstance(raw, dict):
        raise InvalidAlert("alert must be an object")
    agent = path(raw, "agent", "id")
    if not isinstance(agent, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", agent):
        raise InvalidAlert("missing or invalid agent.id")
    if agent == "000":
        raise InvalidAlert("manager-local alerts are not endpoint events")
    timestamp = raw.get("timestamp")
    if not isinstance(timestamp, str):
        raise InvalidAlert("missing timestamp")
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError("timezone required")
        ts = dt.astimezone(timezone.utc).timestamp()
    except (ValueError, OverflowError, OSError) as exc:
        raise InvalidAlert("invalid timezone-aware timestamp") from exc
    rule = str(path(raw, "rule", "id"))
    eid = str(path(raw, "data", "win", "system", "eventID"))
    ip_value = path(raw, "data", "win", "eventdata", "ipAddress")
    if rule == correlation_rule:
        try:
            if int(path(raw, "rule", "level")) < 10:
                raise InvalidAlert("correlation level below 10")
        except (TypeError, ValueError) as exc:
            raise InvalidAlert("invalid correlation rule level") from exc
        kind = "wazuh-correlation"
        if ip_value in (None, "", "-"):
            ip_value = path(raw, "data", "srcip")
    elif eid == "4625":
        kind = "failed-logon"
    else:
        raise UnsupportedAlert("unsupported event or rule")
    source = source_ip(ip_value)
    wazuh_id = raw.get("id")
    if isinstance(wazuh_id, (str, int)) and str(wazuh_id).strip():
        identity = [agent, str(wazuh_id)]
    else:
        record = path(raw, "data", "win", "system", "eventRecordID")
        identity = [agent, ts, source, kind, str(record)]
    key = hashlib.sha256(canonical(identity).encode()).hexdigest()
    return Event(key, ts, agent, source, kind)
