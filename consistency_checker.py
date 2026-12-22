"""
SDN IDS/IPS consistency checker.

Detects hidden malicious flow rules by comparing the controller's
northbound view (flows reported by the ONOS REST API) against the
southbound reality (flow tables read from OpenFlow switches).
A persistent mismatch means a rule exists on a switch that the
controller does not know about -- it is flagged and removed.

Kent State University, Computer Network Security, Spring 2026.
"""
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class FlowRule:
    switch_id: str
    priority: int
    match: str          # e.g. "in_port=1,eth_dst=aa:bb:cc:dd:ee:ff"
    action: str         # e.g. "output=2" or "drop"


class OnosClient:
    """Reads the controller's northbound view via the ONOS REST API."""

    def __init__(self, base_url="http://localhost:8181/onos/v1",
                 username="onos", password="rocks"):
        self.base_url = base_url
        self.auth = (username, password)

    def controller_flows(self):
        import requests
        resp = requests.get(f"{self.base_url}/flows", auth=self.auth, timeout=10)
        resp.raise_for_status()
        flows = set()
        for flow in resp.json().get("flows", []):
            criteria = ",".join(
                f"{c['type']}={c.get('mac') or c.get('port') or ''}"
                for c in flow["selector"]["criteria"]
            )
            action = ",".join(
                t["type"] for t in flow["treatment"]["instructions"]
            )
            flows.add(FlowRule(flow["deviceId"], flow["priority"], criteria, action))
        return flows


def switch_flows(switch_id):
    """Reads a switch's real flow table (southbound view) via ovs-ofctl."""
    import subprocess
    out = subprocess.run(
        ["sudo", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch_id],
        capture_output=True, text=True, check=True,
    ).stdout
    flows = set()
    for line in out.splitlines():
        if "priority=" not in line:
            continue
        parts = [p.strip() for p in line.split(",")]
        priority = int(next(p.split("=")[1] for p in parts if p.startswith("priority=")))
        match = ",".join(p for p in parts if "=" in p and not p.split("=")[0] in
                         ("cookie", "duration", "table", "n_packets", "n_bytes",
                          "idle_age", "priority", "actions"))
        action = next((p.split("actions=")[1] for p in parts if "actions=" in p), "")
        flows.add(FlowRule(switch_id, priority, match, action))
    return flows


def remove_flow(rule):
    """Deletes an unauthorized flow rule from its switch."""
    import subprocess
    spec = f"priority={rule.priority},{rule.match}"
    subprocess.run(
        ["sudo", "ovs-ofctl", "-O", "OpenFlow13", "del-flows", rule.switch_id, spec],
        check=True,
    )
    print(f"[IPS] Removed hidden flow on {rule.switch_id}: {spec} -> {rule.action}")


def check_once(onos, switches, seen, confirmations=3):
    """One consistency-check round.

    Temporal consistency: a mismatch must persist across `confirmations`
    consecutive rounds before it is treated as an attack, so legitimate
    rapid flow updates do not raise false alerts.
    """
    known = onos.controller_flows()
    alerts = []
    for switch in switches:
        for rule in switch_flows(switch):
            if rule not in known:
                seen[rule] = seen.get(rule, 0) + 1
                if seen[rule] >= confirmations:
                    print(f"[IDS] Hidden flow confirmed on {switch}: {rule}")
                    remove_flow(rule)
                    alerts.append(rule)
                    seen.pop(rule, None)
            else:
                seen.pop(rule, None)
    return alerts


def main():
    onos = OnosClient()
    switches = ["s1", "s2", "s3"]  # Mininet topology switches
    seen = {}
    print("SDN consistency checker running (Ctrl+C to stop)...")
    while True:
        check_once(onos, switches, seen)
        time.sleep(2)


if __name__ == "__main__":
    main()
