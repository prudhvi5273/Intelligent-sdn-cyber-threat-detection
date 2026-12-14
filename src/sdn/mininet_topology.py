"""Mininet Open vSwitch multi-switch SDN topology for IDS testing & mitigation experiments.

Topology (loop-free hierarchical 3-switch OpenFlow 1.3 SDN):
    s1 (Core OVS)
     |-- h4 (10.0.0.100/24) : Protected Target Server (HTTP/TCP service)
     |-- s2 (Normal Access OVS)
     |    |-- h1 (10.0.0.1/24) : Normal User Host 1
     |    |-- h2 (10.0.0.2/24) : Normal User Host 2
     |-- s3 (External / Attack Test OVS)
          |-- h3 (10.0.0.3/24) : Controlled Attack Test Host

Run inside Ubuntu/Linux with root privileges:
  sudo python3 src/sdn/mininet_topology.py --controller-ip 127.0.0.1 --controller-port 6653
"""

from __future__ import annotations

import argparse
from typing import Tuple

try:
    from mininet.cli import CLI
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from mininet.topo import Topo
    MININET_AVAILABLE = True
except ImportError:
    MININET_AVAILABLE = False
    Topo = object  # type: ignore[misc, assignment]


class CyberDefenseTopo(Topo):
    """Multi-switch Open vSwitch topology separating normal hosts, attack host, and target server."""

    def build(self) -> None:
        s1 = self.addSwitch("s1", protocols="OpenFlow13")
        s2 = self.addSwitch("s2", protocols="OpenFlow13")
        s3 = self.addSwitch("s3", protocols="OpenFlow13")

        h1 = self.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
        h2 = self.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
        h3 = self.addHost("h3", ip="10.0.0.3/24", mac="00:00:00:00:00:03")
        h4 = self.addHost("h4", ip="10.0.0.100/24", mac="00:00:00:00:00:04")

        self.addLink(h4, s1, bw=100, delay="1ms")
        self.addLink(s1, s2, bw=100, delay="2ms")
        self.addLink(s1, s3, bw=100, delay="2ms")
        self.addLink(h1, s2, bw=50, delay="2ms")
        self.addLink(h2, s2, bw=50, delay="2ms")
        self.addLink(h3, s3, bw=50, delay="2ms")


def create_network(
    controller_ip: str = "127.0.0.1",
    controller_port: int = 6653,
) -> "Mininet":
    """Instantiate and start the Mininet network connected to the remote Ryu controller."""
    if not MININET_AVAILABLE:
        raise RuntimeError(
            "Mininet Python package is not available on this OS. Run this inside Ubuntu/Linux with Mininet + Open vSwitch installed."
        )

    topo = CyberDefenseTopo()
    net = Mininet(
        topo=topo,
        controller=lambda name: RemoteController(name, ip=controller_ip, port=controller_port),
        switch=OVSSwitch,
        link=TCLink,
        autoSetMacs=False,
        autoStaticArp=True,
    )
    net.start()
    return net


def verify_connectivity(net: "Mininet") -> Tuple[bool, float]:
    """Verify full host-to-host reachability via Mininet pingAll."""
    loss_pct = float(net.pingAll())
    return (loss_pct == 0.0), loss_pct


def main() -> None:
    parser = argparse.ArgumentParser(description="Start CyberDefense Mininet SDN Topology")
    parser.add_argument("--controller-ip", default="127.0.0.1")
    parser.add_argument("--controller-port", type=int, default=6653)
    args = parser.parse_args()

    setLogLevel("info")
    net = create_network(args.controller_ip, args.controller_port)
    try:
        ok, loss = verify_connectivity(net)
        print(f"Connectivity verification: ok={ok}, packet_loss={loss:.1f}%")
        CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
