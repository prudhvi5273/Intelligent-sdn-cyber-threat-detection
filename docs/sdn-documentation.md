# SDN Environment Documentation (Mininet, Open vSwitch & Ryu)

## Topology (`src/sdn/mininet_topology.py`)
A loop-free 3-switch OpenFlow 1.3 topology (`CyberDefenseTopo`):
- `s1` (Core OVS): connects target server `h4` (`10.0.0.100/24`, port `s1-eth1`), `s2`, and `s3`.
- `s2` (Normal Access OVS): connects normal client hosts `h1` (`10.0.0.1/24`) and `h2` (`10.0.0.2/24`).
- `s3` (Test Access OVS): connects controlled attack host `h3` (`10.0.0.3/24`).

## Ryu OpenFlow 1.3 Controller (`src/sdn/ryu_controller.py`)
- **Port Configuration:** OpenFlow TCP `6653`, WSGI REST API `8080`.
- **Normal Forwarding:** Installs table-miss (`priority=0`) on `EventOFPSwitchFeatures` and installs L2 forwarding rules (`priority=10`, `idle_timeout=30`) on `EventOFPPacketIn`.
- **Automated Mitigation Rules:** Installed via `POST /ids/mitigate` with `priority=100` (higher than L2 forwarding rules), `idle_timeout=60`, `hard_timeout=120`, and empty OpenFlow 1.3 actions (`actions=[]` -> `DROP`).
- **Safety Guarantees:**
  - Protected target server IPs (`PROTECTED_IPS = {"10.0.0.100"}`) are rejected if passed as `src_ip` to prevent self-DoS.
  - Exact 4-tuple `(src_ip, dst_ip, protocol, dst_port)` matching avoids blocking unrelated legitimate traffic.
  - Active block cache prevents duplicate `OFPFlowMod` installations.
  - Supports both `ryu-manager` and `osken-manager` (Python 3.12+).
