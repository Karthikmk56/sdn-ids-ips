"""Shared data model for flow rules."""
from dataclasses import dataclass


@dataclass(frozen=True)
class FlowRule:
    switch_id: str
    priority: int
    match: str          # e.g. "in_port=1,eth_dst=aa:bb:cc:dd:ee:ff"
    action: str         # e.g. "output=2" or "drop"
