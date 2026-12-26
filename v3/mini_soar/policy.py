"""Fail-closed response policy and offline threat context."""
import ipaddress
import json
import re
from dataclasses import dataclass

PRIVATE = tuple(map(ipaddress.ip_network, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]))


@dataclass(frozen=True)
class Policy:
    allowed_agents: tuple
    lab_networks: tuple
    protected_networks: tuple
    indicators: dict
    threshold: int
    window_seconds: int
    live_agent: str
    live_hostname: str
    lab_interface: str
    response_max_age: int

    @classmethod
    def load(cls, filename):
        with open(filename, encoding="utf-8-sig") as handle:
            raw = json.load(handle)
        agents = raw["allowed_agents"]
        if not isinstance(agents, list) or not agents or any(
            not isinstance(x, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", x) for x in agents
        ):
            raise ValueError("invalid allowed_agents")
        lab = tuple(ipaddress.ip_network(x, strict=True) for x in raw["lab_networks"])
        protected = tuple(ipaddress.ip_network(x, strict=True) for x in raw["protected_networks"])
        if not lab or any(n.version != 4 or n.prefixlen < 24 or not any(n.subnet_of(p) for p in PRIVATE) for n in lab):
            raise ValueError("lab networks must be narrow RFC1918 IPv4 subnets (/24 or smaller)")
        if not protected:
            raise ValueError("configure protected IPs before using this policy")
        threshold, window, age = (raw.get("threshold", 5), raw.get("window_seconds", 60), raw.get("response_max_age", 600))
        if any(type(x) is not int for x in (threshold, window, age)) or not (2 <= threshold <= 100 and 10 <= window <= 600 and 60 <= age <= 3600):
            raise ValueError("threshold, window or response age outside supported range")
        indicators = raw.get("indicators", {})
        if not isinstance(indicators, dict) or any(not isinstance(v, str) or len(v) > 250 for v in indicators.values()):
            raise ValueError("indicators must map IP addresses to short notes")
        indicators = {str(ipaddress.ip_address(k)): v for k, v in indicators.items()}
        live = raw.get("live", {})
        vals = tuple(live.get(k, "") for k in ("agent", "hostname", "interface"))
        if any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_. -]{0,80}", v) for v in vals):
            raise ValueError("invalid live configuration")
        return cls(tuple(agents), lab, protected, indicators, threshold, window, *vals, age)

    def decision(self, agent, source):
        ip = ipaddress.ip_address(source)
        if agent not in self.allowed_agents:
            return "agent is outside response scope"
        if any(ip in n for n in self.protected_networks):
            return "source is protected by allowlist"
        if not any(ip in n and ip not in (n.network_address, n.broadcast_address) for n in self.lab_networks):
            return "source is outside permitted lab host addresses"
        return None

    def enrich(self, source):
        ip = ipaddress.ip_address(source)
        scope = "RFC1918" if any(ip in n for n in PRIVATE) else "other"
        return {"scope": scope, "indicator": self.indicators.get(source, "No local indicator match"),
                "provider": "offline operator-supplied indicators"}
