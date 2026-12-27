"""Consistency-check logic: northbound view vs southbound reality."""
from ovs_client import remove_flow, switch_flows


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
