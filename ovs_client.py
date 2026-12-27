"""Reads and modifies switch flow tables (southbound view) via ovs-ofctl."""
import subprocess

from models import FlowRule

_SKIP = ("cookie", "duration", "table", "n_packets", "n_bytes",
         "idle_age", "priority", "actions")


def switch_flows(switch_id):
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
        match = ",".join(p for p in parts if "=" in p and p.split("=")[0] not in _SKIP)
        action = next((p.split("actions=")[1] for p in parts if "actions=" in p), "")
        flows.add(FlowRule(switch_id, priority, match, action))
    return flows


def remove_flow(rule):
    """Deletes an unauthorized flow rule from its switch."""
    spec = f"priority={rule.priority},{rule.match}"
    subprocess.run(
        ["sudo", "ovs-ofctl", "-O", "OpenFlow13", "del-flows", rule.switch_id, spec],
        check=True,
    )
    print(f"[IPS] Removed hidden flow on {rule.switch_id}: {spec} -> {rule.action}")
