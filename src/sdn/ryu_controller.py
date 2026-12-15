"""Ryu OpenFlow 1.3 SDN Controller with automated REST-driven flow blocking/dropping.

Supports both classic `ryu` (Python <= 3.11) and `os_ken` (maintained OpenFlow 1.3 fork on Python 3.12+).
Run with:
  ryu-manager src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653
or:
  osken-manager src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653
"""

from __future__ import annotations

import ipaddress
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from ryu.app.wsgi import ControllerBase, Response, WSGIApplication, route
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from ryu.lib.packet import ethernet, ether_types, packet
    from ryu.ofproto import ofproto_v1_3
except ImportError:
    from os_ken.app.wsgi import ControllerBase, Response, WSGIApplication, route
    from os_ken.base import app_manager
    from os_ken.controller import ofp_event
    from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from os_ken.lib.packet import ethernet, ether_types, packet
    from os_ken.ofproto import ofproto_v1_3

from src.config import (
    DEFAULT_DROP_HARD_TIMEOUT,
    DEFAULT_DROP_IDLE_TIMEOUT,
    DEFAULT_DROP_PRIORITY,
    PROTECTED_IPS,
)
from src.dashboard.telemetry_store import TelemetryStore
from src.utils.logger import append_jsonl_event, get_logger

logger = get_logger("sdn.ryu_controller", log_filename="ryu_controller.log")

CONTROLLER_INSTANCE_NAME = "ids_sdn_mitigation_app"


class IDSSDNController(app_manager.RyuApp):
    """OpenFlow 1.3 learning switch + automated IDS flow mitigation controller."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.datapaths: Dict[int, Any] = {}
        self.active_blocks: Dict[tuple, Dict[str, Any]] = {}
        self.packet_in_count: int = 0
        self.mitigation_count: int = 0
        self.duplicate_skips: int = 0
        self.telemetry = TelemetryStore()

        wsgi = kwargs["wsgi"]
        wsgi.register(IDSMitigationRestController, {CONTROLLER_INSTANCE_NAME: self})
        self._log_event("CONTROLLER_START", "Ryu OpenFlow 1.3 IDS Mitigation Controller initialized.")

    def _log_event(self, event_type: str, message: str) -> None:
        logger.info("[%s] %s", event_type, message)
        append_jsonl_event("ryu_events.jsonl", {"event_type": event_type, "message": message})
        try:
            self.telemetry.record_controller_event("ryu_controller", event_type, message)
        except Exception as exc:
            logger.debug("Telemetry write skipped: %s", exc)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev: Any) -> None:
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id

        self.datapaths[dpid] = datapath
        self.mac_to_port.setdefault(dpid, {})

        # Install table-miss flow entry so unmatched packets go to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, priority=0, match=match, actions=actions)
        self._log_event("SWITCH_CONNECTED", f"OVS switch connected with DPID={dpid}; table-miss rule installed.")

    def add_flow(
        self,
        datapath: Any,
        priority: int,
        match: Any,
        actions: list,
        idle_timeout: int = 0,
        hard_timeout: int = 0,
        buffer_id: int | None = None,
    ) -> None:
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        kwargs: Dict[str, Any] = {
            "datapath": datapath,
            "priority": priority,
            "match": match,
            "instructions": inst,
            "idle_timeout": idle_timeout,
            "hard_timeout": hard_timeout,
        }
        if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs["buffer_id"] = buffer_id
        mod = parser.OFPFlowMod(**kwargs)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev: Any) -> None:
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]
        dpid = datapath.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        self.packet_in_count += 1
        dst = eth.dst
        src = eth.src
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            # Low priority (10) so IDS drop rules (priority >= 100) always take precedence
            self.add_flow(
                datapath,
                priority=10,
                match=match,
                actions=actions,
                idle_timeout=30,
                buffer_id=msg.buffer_id,
            )
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                return

        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    def _prune_expired_blocks(self) -> None:
        now = time.time()
        expired = [k for k, v in self.active_blocks.items() if now >= v["expires_at"]]
        for k in expired:
            del self.active_blocks[k]

    def _build_match(self, parser: Any, src_ip: str, dst_ip: str, protocol: str, dst_port: int) -> Any:
        match_kwargs: Dict[str, Any] = {
            "eth_type": 0x0800,
            "ipv4_src": src_ip,
            "ipv4_dst": dst_ip,
        }
        if protocol == "TCP":
            match_kwargs["ip_proto"] = 6
            if dst_port > 0:
                match_kwargs["tcp_dst"] = dst_port
        elif protocol == "UDP":
            match_kwargs["ip_proto"] = 17
            if dst_port > 0:
                match_kwargs["udp_dst"] = dst_port
        elif protocol == "ICMP":
            match_kwargs["ip_proto"] = 1
        return parser.OFPMatch(**match_kwargs)

    def install_drop_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Validate flow request, deduplicate, and install OpenFlow DROP rule across connected switches."""
        self._prune_expired_blocks()
        src_ip = str(ipaddress.ip_address(str(payload["src_ip"])))
        dst_ip = str(ipaddress.ip_address(str(payload["dst_ip"])))
        protocol = str(payload.get("protocol", "TCP")).upper()
        dst_port = int(payload.get("dst_port", 0))
        priority = int(payload.get("priority", DEFAULT_DROP_PRIORITY))
        idle_timeout = int(payload.get("idle_timeout", DEFAULT_DROP_IDLE_TIMEOUT))
        hard_timeout = int(payload.get("hard_timeout", DEFAULT_DROP_HARD_TIMEOUT))
        attack_category = str(payload.get("attack_category", "Unknown"))
        confidence = float(payload.get("confidence", 0.0))

        # For host-level PortScan sweeps, block attacker->target across all ports on that protocol
        if "PORTSCAN" in attack_category.upper():
            dst_port = 0

        # Safety guard: never globally block a protected target server acting as responder
        if src_ip in PROTECTED_IPS:
            msg = f"Rejected block request for protected server IP {src_ip} -> {dst_ip}"
            self._log_event("MITIGATION_REJECTED", msg)
            return {"status": "rejected", "reason": msg}

        block_key = (src_ip, dst_ip, protocol, dst_port)
        if block_key in self.active_blocks:
            self.duplicate_skips += 1
            return {
                "status": "already_blocked",
                "rule": self.active_blocks[block_key],
                "duplicate_skips": self.duplicate_skips,
            }

        if not self.datapaths:
            msg = "No Open vSwitch datapaths connected to Ryu controller."
            self._log_event("MITIGATION_FAILED", msg)
            return {"status": "failed", "reason": msg}

        dpids_updated = []
        for dpid, datapath in self.datapaths.items():
            parser = datapath.ofproto_parser
            match = self._build_match(parser, src_ip, dst_ip, protocol, dst_port)
            # Empty actions list in OpenFlow 1.3 explicitly drops matching packets
            self.add_flow(
                datapath,
                priority=priority,
                match=match,
                actions=[],
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
            )
            dpids_updated.append(dpid)

        self.mitigation_count += 1
        now = time.time()
        rule_info = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "dst_port": dst_port,
            "attack_category": attack_category,
            "confidence": confidence,
            "priority": priority,
            "idle_timeout": idle_timeout,
            "hard_timeout": hard_timeout,
            "dpids": dpids_updated,
            "installed_at": now,
            "expires_at": now + (hard_timeout if hard_timeout > 0 else 3600),
        }
        self.active_blocks[block_key] = rule_info
        self._log_event(
            "FLOW_BLOCKED",
            f"Installed OpenFlow DROP rule ({src_ip} -> {dst_ip} {protocol}:{dst_port}) "
            f"for {attack_category} (conf={confidence:.2f}) on DPIDs={dpids_updated}",
        )
        return {"status": "blocked", "rule": rule_info}

    def remove_drop_rule(self, src_ip: str, dst_ip: str, protocol: str = "TCP", dst_port: int = 0) -> Dict[str, Any]:
        block_key = (src_ip, dst_ip, protocol.upper(), int(dst_port))
        for dpid, datapath in self.datapaths.items():
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            match = self._build_match(parser, src_ip, dst_ip, protocol.upper(), int(dst_port))
            mod = parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=match,
            )
            datapath.send_msg(mod)
        removed = self.active_blocks.pop(block_key, None)
        self._log_event("FLOW_UNBLOCKED", f"Removed OpenFlow DROP rule for {block_key}")
        return {"status": "unblocked", "removed": removed is not None}


class IDSMitigationRestController(ControllerBase):
    """REST endpoints exposed by Ryu for IDS detection integration and status inspection."""

    def __init__(self, req: Any, link: Any, data: Dict[str, Any], **config: Any) -> None:
        super().__init__(req, link, data, **config)
        self.controller: IDSSDNController = data[CONTROLLER_INSTANCE_NAME]

    @route("ids", "/ids/status", methods=["GET"])
    def get_status(self, req: Any, **kwargs: Any) -> Response:
        self.controller._prune_expired_blocks()
        body = {
            "controller": "Ryu OpenFlow 1.3",
            "connected_dpids": sorted(self.controller.datapaths.keys()),
            "packet_in_count": self.controller.packet_in_count,
            "mitigation_count": self.controller.mitigation_count,
            "duplicate_skips": self.controller.duplicate_skips,
            "active_blocked_count": len(self.controller.active_blocks),
            "active_blocks": list(self.controller.active_blocks.values()),
        }
        return Response(content_type="application/json", body=json.dumps(body))

    @route("ids", "/ids/blocked", methods=["GET"])
    def get_blocked(self, req: Any, **kwargs: Any) -> Response:
        self.controller._prune_expired_blocks()
        return Response(
            content_type="application/json",
            body=json.dumps({"blocked_flows": list(self.controller.active_blocks.values())}),
        )

    @route("ids", "/ids/mitigate", methods=["POST"])
    def post_mitigate(self, req: Any, **kwargs: Any) -> Response:
        try:
            payload = req.json if req.body else {}
        except ValueError:
            return Response(status=400, content_type="application/json", body=json.dumps({"error": "Invalid JSON"}))

        required = ("src_ip", "dst_ip", "attack_category")
        missing = [k for k in required if k not in payload]
        if missing:
            return Response(
                status=400,
                content_type="application/json",
                body=json.dumps({"error": f"Missing required fields: {missing}"}),
            )

        try:
            result = self.controller.install_drop_rule(payload)
            status_code = 200 if result["status"] in ("blocked", "already_blocked") else 400
            return Response(status=status_code, content_type="application/json", body=json.dumps(result))
        except Exception as exc:
            return Response(status=400, content_type="application/json", body=json.dumps({"error": str(exc)}))

    @route("ids", "/ids/unblock", methods=["POST"])
    def post_unblock(self, req: Any, **kwargs: Any) -> Response:
        try:
            payload = req.json if req.body else {}
            res = self.controller.remove_drop_rule(
                src_ip=str(payload["src_ip"]),
                dst_ip=str(payload["dst_ip"]),
                protocol=str(payload.get("protocol", "TCP")),
                dst_port=int(payload.get("dst_port", 0)),
            )
            return Response(status=200, content_type="application/json", body=json.dumps(res))
        except Exception as exc:
            return Response(status=400, content_type="application/json", body=json.dumps({"error": str(exc)}))
