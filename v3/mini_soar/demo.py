"""Generate repeatable, clearly synthetic Wazuh-compatible alerts."""
from datetime import datetime, timezone
from .wazuh import canonical
import time


def event(ts, source, agent, num, correlated=False):
    return {
        "timestamp": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
        "id": f"demo-{int(ts*1000)}-{agent}-{source}-{num}",
        "agent": {"id": agent, "name": "synthetic-windows"},
        "rule": {"id": "100100" if correlated else "60122", "level": 10 if correlated else 5},
        "data": {"win": {"system": {"eventID": "4625", "eventRecordID": str(num)},
                         "eventdata": {"ipAddress": source}}}
    }


def fixtures(now=None):
    now = time.time() if now is None else now
    return [event(now-30+i*5, ip, agent, i)
            for ip, agent, count in [("192.168.56.50", "001", 5), ("192.168.56.1", "001", 5),
                                      ("192.168.56.60", "002", 3), ("192.168.56.77", "999", 5)]
            for i in range(count)] + [event(now-5, "192.168.56.51", "001", 50, True)]
