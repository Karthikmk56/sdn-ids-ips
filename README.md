# Preventing Malicious SDN Applications from Hiding Adverse Network Manipulations

An IDS/IPS for software-defined networks that detects hidden malicious flow rules by consistency-checking two views of the network against each other.

**Kent State University, Computer Network Security, Spring 2026 · 2-member team**

## The problem
A malicious SDN application can install flow rules directly on switches, hiding them from the controller. The controller's view of the network then looks clean while traffic is secretly manipulated.

## How it works
- Reads the controller's northbound view: flows reported through the ONOS REST API
- Reads the southbound reality: flow tables on the OpenFlow switches
- Compares the two; a persistent mismatch means a hidden rule exists
- Flags the mismatch as an attack and automatically blocks/removes the unauthorized rule
- Temporal consistency checking reduces false positives during rapid legitimate flow updates

## Tech stack
Python · Mininet · ONOS · OpenFlow 1.3 · Open vSwitch · Docker

## Results
Tested on single and linear topologies:
- Legitimate traffic: no false alerts
- Malicious traffic: hidden flows detected and removed
