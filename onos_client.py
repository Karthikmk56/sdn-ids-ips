"""Reads the controller's northbound view via the ONOS REST API."""
import requests

from models import FlowRule


class OnosClient:
    def __init__(self, base_url="http://localhost:8181/onos/v1",
                 username="onos", password="rocks"):
        self.base_url = base_url
        self.auth = (username, password)

    def controller_flows(self):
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
