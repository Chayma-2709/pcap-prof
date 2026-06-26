"""
tests/test_fusion.py - Integration tests for the fusion layer.
Tests that scores combine correctly and labels are assigned properly.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import numpy as np
import pytest
from flows import Flow, Packet, DNSQuery
from fusion import run_all_detectors, _assign_label, WEIGHTS


def make_flow_with_data(src_ip='10.0.0.1', dst_ip='1.2.3.4',
                         protocol='tcp', dst_port=443,
                         n_packets=50, interval=30.0, jitter=0.05,
                         out_bytes=1024, in_bytes=100_000,
                         payload_factory=None) -> Flow:
    """Create a fully populated Flow for integration testing."""
    rng = np.random.default_rng(42)
    flow = Flow(src_ip=src_ip, dst_ip=dst_ip,
                src_port=50000, dst_port=dst_port, protocol=protocol)
    t = 0.0
    for i in range(n_packets):
        jitter_val = rng.uniform(-jitter, jitter) * interval
        t += interval + jitter_val
        direction = 'out' if i % 3 == 0 else 'in'
        size = out_bytes if direction == 'out' else in_bytes
        if payload_factory:
            payload = payload_factory(min(size, 4096))
        else:
            payload = bytes(rng.integers(0, 256, min(size, 4096), dtype=np.uint8))
        flow.packets.append(Packet(
            timestamp=t, size=size,
            direction=direction, payload=payload
        ))
    return flow


def make_dns_tunnel_queries(n=100, src_ip='10.0.0.1') -> list:
    import base64
    queries = []
    t = 0.0
    rng = np.random.default_rng(7)
    for _ in range(n):
        chunk = base64.b32encode(bytes(rng.integers(0,256,30,dtype=np.uint8))).decode().lower().rstrip('=')
        queries.append(DNSQuery(
            timestamp=t, qname=f"{chunk}.tunnel.evil.com",
            qtype='A', src_ip=src_ip, dst_ip='8.8.8.8'
        ))
        t += 0.05
    return queries


class TestAssignLabel:
    def test_beacon_label(self):
        label = _assign_label(0.8, beacon_s=0.9, dns_s=0.1, entropy_s=0.2, asymmetry_s=0.1)
        assert label == 'C2_BEACON'

    def test_dns_tunnel_label(self):
        label = _assign_label(0.8, beacon_s=0.1, dns_s=0.9, entropy_s=0.2, asymmetry_s=0.1)
        assert label == 'DNS_TUNNEL'

    def test_exfil_label_from_entropy_plus_asymmetry(self):
        label = _assign_label(0.7, beacon_s=0.1, dns_s=0.1, entropy_s=0.7, asymmetry_s=0.6)
        assert label == 'DATA_EXFIL'

    def test_clean_label_low_score(self):
        label = _assign_label(0.1, beacon_s=0.1, dns_s=0.05, entropy_s=0.05, asymmetry_s=0.05)
        assert label == 'CLEAN'


class TestRunAllDetectors:
    def test_returns_sorted_list(self):
        flows = {
            ('a','b',1,2,'tcp'): make_flow_with_data(interval=30.0, jitter=0.02),
            ('c','d',3,4,'tcp'): make_flow_with_data(interval=1.0,  jitter=0.80),
        }
        result = run_all_detectors(flows, dns_queries=[])
        scores = [f.fused_score for f in result]
        assert scores == sorted(scores, reverse=True), "Results must be sorted descending"

    def test_scores_written_to_flow(self):
        flow = make_flow_with_data()
        flows = {('a','b',1,2,'tcp'): flow}
        result = run_all_detectors(flows, [])
        f = result[0]
        assert 0.0 <= f.beacon_score    <= 1.0
        assert 0.0 <= f.entropy_score   <= 1.0
        assert 0.0 <= f.asymmetry_score <= 1.0
        assert 0.0 <= f.dns_score       <= 1.0
        assert 0.0 <= f.fused_score     <= 1.0

    def test_beacon_flow_gets_high_score(self):
        """A perfectly regular flow should get a high fused score."""
        flow = make_flow_with_data(
            n_packets=80, interval=30.0, jitter=0.02,
            out_bytes=512, in_bytes=512,
        )
        flows = {('a','b',1,443,'tcp'): flow}
        result = run_all_detectors(flows, [])
        assert result[0].beacon_score >= 0.60

    def test_dns_tunnel_raises_dns_score(self):
        """DNS tunnel queries should elevate dns_score for that src_ip."""
        flow = make_flow_with_data(src_ip='10.0.0.1', n_packets=20, interval=5.0)
        flows = {('10.0.0.1','8.8.8.8',50000,53,'udp'): flow}
        dns_q = make_dns_tunnel_queries(n=80, src_ip='10.0.0.1')
        result = run_all_detectors(flows, dns_q)
        assert result[0].dns_score >= 0.40

    def test_empty_flows(self):
        result = run_all_detectors({}, [])
        assert result == []

    def test_label_assigned(self):
        flow = make_flow_with_data(n_packets=60, interval=30.0, jitter=0.02)
        flows = {('a','b',1,2,'tcp'): flow}
        result = run_all_detectors(flows, [])
        assert result[0].threat_label in (
            'C2_BEACON', 'DNS_TUNNEL', 'DATA_EXFIL',
            'ENCRYPTED_CHANNEL', 'SUSPICIOUS', 'CLEAN'
        )

    def test_weights_sum_to_one(self):
        total = sum(WEIGHTS.values())
        assert total == pytest.approx(1.0, abs=0.001)
