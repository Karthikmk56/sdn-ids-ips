"""
SDN IDS/IPS consistency checker.

Detects hidden malicious flow rules by comparing the controller's
northbound view (flows reported by the ONOS REST API) against the
southbound reality (flow tables read from OpenFlow switches).
A persistent mismatch means a rule exists on a switch that the
controller does not know about -- it is flagged and removed.

Kent State University, Computer Network Security, Spring 2026.
Usage: python main.py
"""
import time

from checker import check_once
from onos_client import OnosClient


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
