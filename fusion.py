"""
fusion.py - Signal fusion layer.

Combines the four detector scores into a single fused threat score
and assigns a MITRE ATT&CK-mapped threat label.

Base weights (when all detectors fire):
  Beacon regularity : 0.35
  DNS cadence       : 0.30
  Payload entropy   : 0.20
  Flow asymmetry    : 0.15

CHANGES in this version:
  1. Added SPAMBOT label + SMTP_PORTS set.
  2. Relaxed lateral movement entropy gate from e > 0.4 to e > 0.15.
  3. Added dst_ip connection-count boost (_connection_count_boost).
  4. High-asymmetry floor: lifts fused to threshold when a_score >= 0.8.
  5. High-beacon floor on SMTP ports: lifts fused to threshold when
     beacon >= 0.15 on a mail port, so SPAMBOT always triggers.
  6. DNS score bleeding fix: only UDP/port-53 flows inherit DNS scores.
  7. Proper RFC1918 check via _INTERNAL_PREFIXES tuple.
  8. Fixed indentation inconsistency in DNS comment block.
"""

from typing import Dict, Any, List, Tuple
from collections import defaultdict

from flows import Flow, DNSQuery
from detectors import beacon, entropy, asymmetry, dns_tunnel

WEIGHTS = {
    'beacon':    0.35,
    'dns':       0.30,
    'entropy':   0.20,
    'asymmetry': 0.15,
}

THRESHOLD_HIGH   = 0.70
THRESHOLD_MEDIUM = 0.50
THRESHOLD_LOW    = 0.30

MITRE_MAP = {
    'C2_BEACON':         'T1071 / T1132',
    'DNS_TUNNEL':        'T1071.004 / T1048.003',
    'DATA_EXFIL':        'T1048',
    'ENCRYPTED_CHANNEL': 'T1573',
    'LATERAL_MOVEMENT':  'T1021 / T1570',
    'SPAMBOT':           'T1566 / T1071',
    'SUSPICIOUS':        'N/A',
    'CLEAN':             'N/A',
}

# Ports associated with lateral movement protocols
LATERAL_MOVEMENT_PORTS = {5985, 5986, 3389, 445, 139, 22, 135}

# SMTP ports — used to detect spambot / mass-mailer C2 activity
SMTP_PORTS = {25, 465, 587, 2525}

# Destination IPs / prefixes where a missing reply is by design
_MULTICAST_PREFIXES = ('224.', '225.', '226.', '227.', '228.', '229.',
                       '230.', '231.', '232.', '233.', '234.', '235.',
                       '236.', '237.', '238.', '239.')
_BROADCAST_SUFFIXES = ('.255',)
_ONE_WAY_DST_IPS    = {'255.255.255.255'}

# UDP ports that are inherently one-way / request-only
_ONE_WAY_UDP_PORTS = {5353, 1900, 123, 67, 68, 514}

# RFC 1918 + loopback — used to skip connection-count boost on internal hosts
_INTERNAL_PREFIXES = (
    '10.', '127.', '192.168.',
    '172.16.', '172.17.', '172.18.', '172.19.',
    '172.20.', '172.21.', '172.22.', '172.23.',
    '172.24.', '172.25.', '172.26.', '172.27.',
    '172.28.', '172.29.', '172.30.', '172.31.',
)

# How many flows to the same dst_ip triggers a connection-count boost
_CLUSTER_THRESHOLD = 4
# Maximum multiplicative boost for clustered connections
_CLUSTER_MAX_BOOST = 1.30


def _is_internal(ip: str) -> bool:
    """Return True if ip is RFC1918 or loopback."""
    return any(ip.startswith(p) for p in _INTERNAL_PREFIXES)


def _is_one_way_flow(flow: Flow) -> bool:
    """Return True if this flow's destination makes a missing reply normal."""
    dst = flow.dst_ip
    if dst in _ONE_WAY_DST_IPS:
        return True
    if any(dst.startswith(p) for p in _MULTICAST_PREFIXES):
        return True
    if any(dst.endswith(s) for s in _BROADCAST_SUFFIXES):
        return True
    if dst.startswith('ff'):   # IPv6 multicast
        return True
    if flow.protocol == 'udp' and (
        flow.dst_port in _ONE_WAY_UDP_PORTS or
        flow.src_port in _ONE_WAY_UDP_PORTS
    ):
        return True
    return False


def _is_dns_flow(flow: Flow) -> bool:
    """
    Return True only when this flow is plausibly DNS traffic.

    TCP flows to arbitrary ports must never inherit a DNS score just
    because the src_ip happens to make DNS queries.
    """
    return (
        flow.dst_port == 53
        or flow.src_port == 53
        or flow.protocol == 'udp'
    )


def _connection_count_boost(flow: Flow,
                             flows_by_dst: Dict[str, List[Flow]]) -> float:
    """
    Return a multiplier > 1.0 when many flows share this flow's dst_ip.

    Repeated connections to the same external host is a strong C2 indicator.
    Boost scales linearly from 1.0 at _CLUSTER_THRESHOLD flows up to
    _CLUSTER_MAX_BOOST at 3x that count, then caps.
    """
    count = len(flows_by_dst.get(flow.dst_ip, []))
    if count < _CLUSTER_THRESHOLD:
        return 1.0
    ramp = (count - _CLUSTER_THRESHOLD) / (2 * _CLUSTER_THRESHOLD)
    return min(_CLUSTER_MAX_BOOST, 1.0 + (_CLUSTER_MAX_BOOST - 1.0) * ramp)


def _dominant_detector(scores: Dict[str, float]) -> str:
    weighted = {k: scores[k] * WEIGHTS[k] for k in WEIGHTS}
    return max(weighted, key=weighted.get)


def _fuse(b: float, d: float, e: float, a: float) -> float:
    """
    Weighted fusion with adaptive redistribution when beacon is muted.

    When beacon=0.0 (< 10 packets), redistribute its weight proportionally
    to the remaining three detectors so the fused score isn't artificially
    diluted on short flows.
    """
    w = dict(WEIGHTS)
    if b == 0.0:
        surplus = w['beacon']
        other_keys = ('dns', 'entropy', 'asymmetry')
        total_other = sum(w[k] for k in other_keys)
        for k in other_keys:
            w[k] += surplus * (w[k] / total_other)
        w['beacon'] = 0.0
    return min(1.0, b * w['beacon'] + d * w['dns'] + e * w['entropy'] + a * w['asymmetry'])


def _assign_label(fused: float, b: float, d: float,
                  e: float, a: float,
                  threshold: float = THRESHOLD_LOW,
                  dst_port: int = 0,
                  src_port: int = 0) -> str:
    """
    Assign a threat label based on fused score and per-signal values.

    Label priority (checked in order):
      1. CLEAN            — fused below threshold
      2. SPAMBOT          — beacon-dominant on an SMTP port
      3. LATERAL_MOVEMENT — admin protocol port + corroborating signal
      4. DATA_EXFIL       — entropy dominant + high asymmetry
      5. dominant signal map
    """
    if fused < threshold:
        return 'CLEAN'

    ports_in_use = {dst_port, src_port} - {0}

    # Spambot: regular inter-arrival timing on SMTP ports
    if ports_in_use & SMTP_PORTS and b > 0.15:
        return 'SPAMBOT'

    # Lateral movement: known admin protocol port + corroborating signal
    # Relaxed entropy gate: SMB/RPC carry structured low-entropy data
    if ports_in_use & LATERAL_MOVEMENT_PORTS:
        corroboration = b > 0.10 or a > 0.10 or e > 0.15
        if corroboration:
            return 'LATERAL_MOVEMENT'

    dominant = _dominant_detector({'beacon': b, 'dns': d, 'entropy': e, 'asymmetry': a})
    label_map = {
        'beacon':    'C2_BEACON',
        'dns':       'DNS_TUNNEL',
        'entropy':   'ENCRYPTED_CHANNEL',
        'asymmetry': 'DATA_EXFIL',
    }

    # Entropy dominant but asymmetry also elevated → exfil over encrypted channel
    if dominant == 'entropy' and a > 0.4:
        return 'DATA_EXFIL'

    return label_map.get(dominant, 'SUSPICIOUS')


def run_all_detectors(flows: Dict[Tuple, Flow],
                      dns_queries: List[DNSQuery],
                      threshold: float = THRESHOLD_LOW) -> List[Flow]:
    """
    Run all four detectors over every flow and fuse results.

    Args:
        flows       : Dict of flow_key -> Flow from the ingestor.
        dns_queries : Flat list of all DNS queries from the ingestor.
        threshold   : Fused-score cutoff passed in from the CLI (--threshold).

    Returns flows sorted by fused_score descending.
    """

    # Pre-group for multi-session asymmetry and connection-count boost
    flows_by_dst: Dict[str, List[Flow]] = defaultdict(list)
    for f in flows.values():
        flows_by_dst[f.dst_ip].append(f)

    # Pre-compute DNS scores per source IP
    dns_by_src: Dict[str, List[DNSQuery]] = defaultdict(list)
    for q in dns_queries:
        dns_by_src[q.src_ip].append(q)

    dns_scores_by_src: Dict[str, float] = {}
    dns_results_by_src: Dict[str, Dict] = {}
    for src_ip, queries in dns_by_src.items():
        result = dns_tunnel.score(queries, src_ip=src_ip)
        dns_scores_by_src[src_ip] = result['score']
        dns_results_by_src[src_ip] = result

    # Score every surviving flow
    scored: List[Flow] = []

    for flow in flows.values():

        # --- Beacon ---
        b_res   = beacon.score(flow.timestamps)
        b_score = b_res['score']

        # --- Entropy ---
        e_res   = entropy.score(flow.all_payload,
                                flow.outbound_payload,
                                flow.inbound_payload)
        e_score = e_res['score']

        # --- Asymmetry: skip multicast/broadcast/discovery flows ---
        if _is_one_way_flow(flow):
            a_single = {'score': 0.0, 'ratio': 0.0}
            a_score  = 0.0
        else:
            a_single = asymmetry.score_single_flow(flow.outbound_bytes, flow.inbound_bytes)
            a_multi  = asymmetry.score_flow_group(flows_by_dst[flow.dst_ip])
            a_score  = max(a_single['score'], a_multi['multi_session_score'] * 0.7)

        # --- DNS: only inherit score on plausible DNS flows ---
        # TCP flows to arbitrary ports must never inherit a DNS score just
        # because the src_ip happens to make DNS queries.
        if _is_dns_flow(flow):
            d_score    = dns_scores_by_src.get(flow.src_ip, 0.0)
            dns_result = dns_results_by_src.get(flow.src_ip, {})
            if dns_by_src.get(flow.src_ip) and len(dns_by_src[flow.src_ip]) < 15:
                d_score = 0.0
        else:
            d_score    = 0.0
            dns_result = {}

        # --- Base fused score ---
        fused = _fuse(b_score, d_score, e_score, a_score)

        # --- Connection-count boost (external destinations only) ---
        if not _is_internal(flow.dst_ip) and not _is_one_way_flow(flow):
            boost = _connection_count_boost(flow, flows_by_dst)
            fused = min(1.0, fused * boost)

        # --- High-asymmetry floor ---
        # Redline Stealer: asymmetry=1.0, entropy=0, beacon=0 → fused too low.
        # Lift to threshold so the flow gets labelled instead of missed.
        if a_score >= 0.80 and fused < threshold:
            fused = threshold

        # --- High-beacon floor on SMTP ports (SPAMBOT) ---
        # Emotet spambot: beacon=0.46 on port 587, but fused=0.162 < threshold
        # because entropy and asymmetry are both 0. Lift to threshold so
        # _assign_label can apply the SPAMBOT label.
        if b_score >= 0.15 and fused < threshold:
            if flow.dst_port in SMTP_PORTS or flow.src_port in SMTP_PORTS:
                fused = threshold

        # --- Assign label ---
        label = _assign_label(fused, b_score, d_score,
                              e_score, a_score, threshold,
                              dst_port=flow.dst_port,
                              src_port=flow.src_port)

        flow.beacon_score    = round(b_score, 4)
        flow.entropy_score   = round(e_score, 4)
        flow.asymmetry_score = round(a_score, 4)
        flow.dns_score       = round(d_score, 4)
        flow.fused_score     = round(fused, 4)
        flow.threat_label    = label

        # Sub-scores for drill-down reporting
        flow.beacon_cv_score      = round(b_res.get('cv_score', 0.0), 4)
        flow.beacon_period_score  = round(b_res.get('period_score', 0.0), 4)
        flow.entropy_sustained    = round(e_res.get('sustained_score', 0.0), 4)
        flow.entropy_exfil        = round(e_res.get('exfil_score', 0.0), 4)
        flow.asymmetry_ratio      = round(a_single.get('ratio', 0.0), 4)
        flow.dns_query_count      = len(dns_by_src.get(flow.src_ip, []))
        flow.dns_count_confidence = round(dns_result.get('count_confidence', 0.0), 4)

        scored.append(flow)

    # Synthesise a flow entry for DNS-tunnel-only src IPs
    existing_src_ips = {f.src_ip for f in scored}

    for src_ip, d_score in dns_scores_by_src.items():
        if d_score < THRESHOLD_LOW:
            continue
        if src_ip in existing_src_ips:
            continue

        synth = Flow(
            src_ip=src_ip,
            dst_ip='8.8.8.8',
            src_port=0,
            dst_port=53,
            protocol='udp',
        )
        synth.beacon_score    = 0.0
        synth.entropy_score   = 0.0
        synth.asymmetry_score = 0.0
        synth.dns_score       = round(d_score, 4)
        fused = _fuse(0.0, d_score, 0.0, 0.0)
        synth.fused_score  = round(fused, 4)
        synth.threat_label = _assign_label(fused, 0.0, d_score,
                                           0.0, 0.0, threshold,
                                           dst_port=53)
        dns_result = dns_results_by_src.get(src_ip, {})
        synth.dns_query_count      = len(dns_by_src.get(src_ip, []))
        synth.dns_count_confidence = round(dns_result.get('count_confidence', 0.0), 4)
        scored.append(synth)

    scored.sort(key=lambda f: f.fused_score, reverse=True)
    return scored
