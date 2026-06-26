"""
flows.py - Flow data structures and reconstruction from raw packets.

A "flow" is a group of packets sharing the same 5-tuple:
(src_ip, dst_ip, src_port, dst_port, protocol)

CHANGES:
  - Added sub-score fields (beacon_cv_score, beacon_period_score,
    entropy_sustained, entropy_exfil, asymmetry_ratio) so the HTML
    report can show per-signal breakdown instead of just the fused total.
"""

from dataclasses import dataclass, field
from typing import List, Tuple, Optional
import hashlib


@dataclass
class Packet:
    """A single packet record extracted from a PCAP."""
    timestamp: float       # Unix epoch, float for sub-second precision
    size: int              # Total packet size in bytes
    direction: str         # 'out' (client->server) or 'in' (server->client)
    payload: bytes         # Raw payload bytes, capped at MAX_PAYLOAD_BYTES


@dataclass
class DNSQuery:
    """A single DNS query extracted from the PCAP."""
    timestamp: float
    qname: str             # Full query name e.g. "abc123.evil.com"
    qtype: str             # Query type: A, AAAA, TXT, MX, etc.
    src_ip: str
    dst_ip: str


@dataclass
class Flow:
    """
    A reconstructed network flow — all packets sharing the same 5-tuple.
    Direction is normalized so the first-seen side is always 'out'.
    """
    src_ip:   str
    dst_ip:   str
    src_port: int
    dst_port: int
    protocol: str          # 'tcp', 'udp', 'icmp', 'other'
    packets:  List[Packet] = field(default_factory=list)

    # Top-level fused scores (filled in by fusion.py)
    beacon_score:    float = 0.0
    entropy_score:   float = 0.0
    asymmetry_score: float = 0.0
    dns_score:       float = 0.0
    fused_score:     float = 0.0
    threat_label:    str   = "CLEAN"

    # Sub-scores — populated by fusion.run_all_detectors so the report
    # can show the individual components that drove the fused score.
    beacon_cv_score:     float = 0.0   # coefficient-of-variation component
    beacon_period_score: float = 0.0   # periodogram component
    entropy_sustained:   float = 0.0   # sustained encryption signal
    entropy_exfil:       float = 0.0   # outbound-specific exfil signal
    asymmetry_ratio:     float = 0.0   # raw outbound/inbound byte ratio
    dns_query_count:     int   = 0     # how many DNS queries from this src
    dns_count_confidence: float = 0.0  # scaling factor applied to dns score

    @property
    def flow_id(self) -> str:
        """Unique human-readable string ID for this flow."""
        return (f"{self.src_ip}:{self.src_port} → "
                f"{self.dst_ip}:{self.dst_port} [{self.protocol.upper()}]")

    @property
    def key(self) -> Tuple:
        """Canonical tuple key (normalized so smaller IP is always first)."""
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def total_bytes(self) -> int:
        return sum(p.size for p in self.packets)

    @property
    def outbound_bytes(self) -> int:
        return sum(p.size for p in self.packets if p.direction == 'out')

    @property
    def inbound_bytes(self) -> int:
        return sum(p.size for p in self.packets if p.direction == 'in')

    @property
    def timestamps(self) -> List[float]:
        return [p.timestamp for p in self.packets]

    @property
    def duration_seconds(self) -> float:
        ts = self.timestamps
        if len(ts) < 2:
            return 0.0
        return ts[-1] - ts[0]

    @property
    def outbound_payload(self) -> bytes:
        """Concatenated outbound payload bytes."""
        return b''.join(p.payload for p in self.packets if p.direction == 'out')

    @property
    def inbound_payload(self) -> bytes:
        """Concatenated inbound payload bytes."""
        return b''.join(p.payload for p in self.packets if p.direction == 'in')

    @property
    def all_payload(self) -> bytes:
        """All payload bytes in timestamp order."""
        return b''.join(p.payload for p in self.packets)

    def summary(self) -> dict:
        """Return a flat dict summary for reporting."""
        return {
            "flow_id":             self.flow_id,
            "src_ip":              self.src_ip,
            "dst_ip":              self.dst_ip,
            "src_port":            self.src_port,
            "dst_port":            self.dst_port,
            "protocol":            self.protocol,
            "packets":             self.packet_count,
            "total_bytes":         self.total_bytes,
            "duration_s":          round(self.duration_seconds, 2),
            # Top-level scores
            "beacon_score":        round(self.beacon_score, 3),
            "entropy_score":       round(self.entropy_score, 3),
            "asymmetry_score":     round(self.asymmetry_score, 3),
            "dns_score":           round(self.dns_score, 3),
            "fused_score":         round(self.fused_score, 3),
            "threat_label":        self.threat_label,
            # Sub-scores for drill-down in reports
            "beacon_cv_score":     round(self.beacon_cv_score, 3),
            "beacon_period_score": round(self.beacon_period_score, 3),
            "entropy_sustained":   round(self.entropy_sustained, 3),
            "entropy_exfil":       round(self.entropy_exfil, 3),
            "asymmetry_ratio":     round(self.asymmetry_ratio, 3),
            "dns_query_count":     self.dns_query_count,
            "dns_count_confidence": round(self.dns_count_confidence, 3),
        }


def make_flow_key(src_ip: str, dst_ip: str,
                  src_port: int, dst_port: int,
                  protocol: str) -> Tuple:
    """
    Produce a canonical bidirectional flow key.
    The same flow seen in both directions maps to the same key.
    We normalize by always putting the lexicographically smaller
    (ip, port) pair first.
    """
    side_a = (src_ip, src_port)
    side_b = (dst_ip, dst_port)
    if side_a <= side_b:
        return (src_ip, dst_ip, src_port, dst_port, protocol)
    else:
        return (dst_ip, src_ip, dst_port, src_port, protocol)
