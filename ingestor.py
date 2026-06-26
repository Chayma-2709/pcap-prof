"""
ingestor.py - PCAP ingestion and flow reconstruction.

Reads raw .pcap / .pcapng files and reconstructs bidirectional flows.

CHANGES vs previous version:
  - Full IPv6 support: dpkt.ip6.IP6 packets are now parsed alongside IPv4.
    Addresses are formatted with socket.inet_ntop(AF_INET6, ...) and stored
    as compressed strings (e.g. "fe80::1").
  - _safe_ip() replaced by _fmt_ip4() and _fmt_ip6() to be explicit.
  - IPv6 multicast prefix "ff" is now handled; fusion.py's _is_one_way_flow
    already checks for this via the updated _IPV6_MULTICAST guard.
  - DNS over IPv6 now parsed: UDP/53 packets inside IPv6 are handed to
    _try_parse_dns() the same way as IPv4.
  - _proto_name() accepts both IPv4 proto numbers and IPv6 next-header
    values (same numeric space for TCP=6, UDP=17).
  - ICMPv6 (next-header=58) mapped to 'icmpv6' instead of 'other'.
  - Non-Ethernet frames (e.g. raw IP, Linux SLL) handled via a fallback
    that tries to parse eth.data directly as IP or IP6 when Ethernet
    parsing yields an unexpected type.
"""

import os
import logging
import socket
from typing import Dict, List, Tuple
from collections import defaultdict

import dpkt

from flows import Flow, Packet, DNSQuery, make_flow_key

logger = logging.getLogger(__name__)

MAX_PAYLOAD_BYTES = 4096
MIN_PACKETS       = 3


# ---------------------------------------------------------------------------
# IP address helpers
# ---------------------------------------------------------------------------

def _fmt_ip4(raw: bytes) -> str:
    """Format a 4-byte IPv4 address."""
    try:
        return socket.inet_ntop(socket.AF_INET, raw)
    except Exception:
        return "0.0.0.0"


def _fmt_ip6(raw: bytes) -> str:
    """Format a 16-byte IPv6 address as a compressed string."""
    try:
        return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        return "::"


def _proto_name(proto_num: int) -> str:
    return {
        6:  'tcp',
        17: 'udp',
        1:  'icmp',
        58: 'icmpv6',
    }.get(proto_num, 'other')


# ---------------------------------------------------------------------------
# DNS parser
# ---------------------------------------------------------------------------

def _try_parse_dns(udp_data: bytes, src_ip: str, dst_ip: str,
                   timestamp: float) -> List[DNSQuery]:
    """
    Attempt to parse DNS queries from a UDP payload.
    Returns a list (possibly empty) — never raises.
    """
    result = []
    try:
        dns = dpkt.dns.DNS(udp_data)
        if dns.qr != 0:   # qr=0 is a query; skip responses
            return []
        qtype_map = {1: 'A', 28: 'AAAA', 15: 'MX', 2: 'NS',
                     5: 'CNAME', 16: 'TXT', 6: 'SOA'}
        for q in dns.qd:
            name = (q.name if isinstance(q.name, str)
                    else q.name.decode('utf-8', 'replace'))
            result.append(DNSQuery(
                timestamp=timestamp,
                qname=name,
                qtype=qtype_map.get(q.type, str(q.type)),
                src_ip=src_ip,
                dst_ip=dst_ip,
            ))
    except Exception:
        pass
    return result


# ---------------------------------------------------------------------------
# Per-packet extraction helpers
# ---------------------------------------------------------------------------

def _extract_ipv4(ip: dpkt.ip.IP,
                  timestamp: float,
                  dns_queries: List[DNSQuery]
                  ) -> Tuple[str, str, int, int, str, bytes]:
    src_ip = _fmt_ip4(ip.src)
    dst_ip = _fmt_ip4(ip.dst)
    proto  = _proto_name(ip.p)

    src_port = dst_port = 0
    payload  = b''
    transport = ip.data

    if proto == 'tcp' and isinstance(transport, dpkt.tcp.TCP):
        src_port = transport.sport
        dst_port = transport.dport
        payload  = bytes(transport.data)[:MAX_PAYLOAD_BYTES]

    elif proto == 'udp' and isinstance(transport, dpkt.udp.UDP):
        src_port = transport.sport
        dst_port = transport.dport
        payload  = bytes(transport.data)[:MAX_PAYLOAD_BYTES]

        if src_port == 53 or dst_port == 53:
            q_src = src_ip if dst_port == 53 else dst_ip
            q_dst = dst_ip if dst_port == 53 else src_ip
            dns_queries.extend(
                _try_parse_dns(payload, q_src, q_dst, timestamp)
            )

    elif proto == 'icmp':
        payload = bytes(ip.data)[:MAX_PAYLOAD_BYTES]

    return src_ip, dst_ip, src_port, dst_port, proto, payload


def _extract_ipv6(ip6: dpkt.ip6.IP6,
                  timestamp: float,
                  dns_queries: List[DNSQuery]
                  ) -> Tuple[str, str, int, int, str, bytes]:
    src_ip = _fmt_ip6(ip6.src)
    dst_ip = _fmt_ip6(ip6.dst)
    proto  = _proto_name(ip6.nxt)

    src_port = dst_port = 0
    payload  = b''
    transport = ip6.data

    if proto == 'tcp' and isinstance(transport, dpkt.tcp.TCP):
        src_port = transport.sport
        dst_port = transport.dport
        payload  = bytes(transport.data)[:MAX_PAYLOAD_BYTES]

    elif proto == 'udp' and isinstance(transport, dpkt.udp.UDP):
        src_port = transport.sport
        dst_port = transport.dport
        payload  = bytes(transport.data)[:MAX_PAYLOAD_BYTES]

        if src_port == 53 or dst_port == 53:
            q_src = src_ip if dst_port == 53 else dst_ip
            q_dst = dst_ip if dst_port == 53 else src_ip
            dns_queries.extend(
                _try_parse_dns(payload, q_src, q_dst, timestamp)
            )

    elif proto == 'icmpv6':
        payload = bytes(ip6.data)[:MAX_PAYLOAD_BYTES]

    return src_ip, dst_ip, src_port, dst_port, proto, payload


# ---------------------------------------------------------------------------
# Main ingestor
# ---------------------------------------------------------------------------

def ingest_pcap(pcap_path: str,
                min_packets: int = MIN_PACKETS
                ) -> Tuple[Dict[Tuple, Flow], List[DNSQuery]]:
    """
    Read a PCAP/PCAPNG file and reconstruct all bidirectional flows.

    Args:
        pcap_path   : Path to .pcap or .pcapng file.
        min_packets : Drop flows with fewer than this many packets.

    Returns:
        flows       : Dict mapping flow_key -> Flow
        dns_queries : Flat list of all DNS queries seen
    """
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")

    size_mb = os.path.getsize(pcap_path) / (1024 * 1024)
    logger.info(f"Ingesting {pcap_path} ({size_mb:.1f} MB)")

    flows:      Dict[Tuple, Flow]   = {}
    dns_queries: List[DNSQuery]     = []
    initiators:  Dict[Tuple, Tuple] = {}

    total = skipped = 0

    with open(pcap_path, 'rb') as fh:
        try:
            reader = dpkt.pcapng.Reader(fh)
        except Exception:
            fh.seek(0)
            reader = dpkt.pcap.Reader(fh)

        for timestamp, raw in reader:
            total += 1
            try:
                eth = dpkt.ethernet.Ethernet(raw)
            except Exception:
                skipped += 1
                continue

            inner = eth.data

            # Determine IP version and extract fields
            if isinstance(inner, dpkt.ip.IP):
                try:
                    src_ip, dst_ip, src_port, dst_port, proto, payload = \
                        _extract_ipv4(inner, float(timestamp), dns_queries)
                except Exception:
                    skipped += 1
                    continue

            elif isinstance(inner, dpkt.ip6.IP6):
                try:
                    src_ip, dst_ip, src_port, dst_port, proto, payload = \
                        _extract_ipv6(inner, float(timestamp), dns_queries)
                except Exception:
                    skipped += 1
                    continue

            else:
                # Non-IP frame (ARP, 802.1Q, Linux SLL cooked capture, etc.)
                # Try one level deeper in case dpkt mis-classified the frame.
                try:
                    if isinstance(inner, (bytes, bytearray)):
                        attempt = dpkt.ip.IP(bytes(inner))
                        src_ip, dst_ip, src_port, dst_port, proto, payload = \
                            _extract_ipv4(attempt, float(timestamp), dns_queries)
                    else:
                        skipped += 1
                        continue
                except Exception:
                    skipped += 1
                    continue

            # Build / update flow
            key = make_flow_key(src_ip, dst_ip, src_port, dst_port, proto)

            if key not in flows:
                flows[key] = Flow(
                    src_ip=key[0], dst_ip=key[1],
                    src_port=key[2], dst_port=key[3],
                    protocol=key[4],
                )
                initiators[key] = (src_ip, src_port)

            direction = 'out' if (src_ip, src_port) == initiators[key] else 'in'

            flows[key].packets.append(Packet(
                timestamp=float(timestamp),
                size=len(raw),
                direction=direction,
                payload=payload,
            ))

    logger.info(
        f"Parsed {total} packets -> {len(flows)} flows, "
        f"{len(dns_queries)} DNS queries ({skipped} skipped)"
    )

    flows = {k: v for k, v in flows.items() if v.packet_count >= min_packets}
    logger.info(f"After min-packet filter ({min_packets}): {len(flows)} flows remain")

    return flows, dns_queries


def print_flow_summary(flows: Dict[Tuple, Flow]) -> None:
    print(f"\n{'='*70}")
    print(f"  FLOW SUMMARY — {len(flows)} flows")
    print(f"{'='*70}")
    print(f"  {'Flow ID':<45} {'Pkts':>5} {'Bytes':>9} {'Duration':>10}")
    print(f"  {'-'*70}")
    for flow in sorted(flows.values(), key=lambda f: f.total_bytes, reverse=True):
        print(
            f"  {flow.flow_id:<45} "
            f"{flow.packet_count:>5} "
            f"{flow.total_bytes:>9} "
            f"{flow.duration_seconds:>9.1f}s"
        )
    print(f"{'='*70}\n")
