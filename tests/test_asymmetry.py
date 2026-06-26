"""
tests/test_asymmetry.py - Unit tests for the flow asymmetry detector.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pytest
from detectors.asymmetry import score_single_flow, score_flow_group
from flows import Flow, Packet


def make_flow(out_bytes: int, in_bytes: int,
              src_ip='10.0.0.1', dst_ip='1.2.3.4',
              dst_port=443) -> Flow:
    """Helper: create a minimal Flow with specific byte counts."""
    flow = Flow(src_ip=src_ip, dst_ip=dst_ip,
                src_port=50000, dst_port=dst_port, protocol='tcp')
    # Add outbound packet
    if out_bytes > 0:
        flow.packets.append(Packet(
            timestamp=1.0, size=out_bytes,
            direction='out', payload=b'\x00' * min(out_bytes, 4096)
        ))
    # Add inbound packet
    if in_bytes > 0:
        flow.packets.append(Packet(
            timestamp=2.0, size=in_bytes,
            direction='in', payload=b'\x00' * min(in_bytes, 4096)
        ))
    return flow


class TestSingleFlowScore:
    def test_heavy_upload_scores_high(self):
        # 50MB upload, 1KB response → exfiltration
        result = score_single_flow(50 * 1024 * 1024, 1024)
        assert result['score'] >= 0.70
        assert 'EXFIL' in result['verdict'] or 'ASYMMETRY' in result['verdict']

    def test_normal_web_scores_low(self):
        # 1KB request, 500KB response → normal web
        result = score_single_flow(1024, 500 * 1024)
        assert result['score'] <= 0.15
        assert result['verdict'] == 'CLEAN'

    def test_equal_bidirectional_scores_low(self):
        # Same bytes both ways → suspicious ratio = 1.0 (below threshold 2.0)
        result = score_single_flow(10_000, 10_000)
        assert result['score'] <= 0.20

    def test_too_few_bytes(self):
        result = score_single_flow(100, 100)
        assert result['score'] == 0.0
        assert 'TOO_FEW_BYTES' in result['verdict']

    def test_no_inbound_high_score(self):
        # Purely outbound, no response
        result = score_single_flow(100_000, 0)
        assert result['score'] >= 0.70

    def test_score_bounded(self):
        for out, in_ in [(1024, 1024), (1_000_000, 512), (512, 1_000_000)]:
            result = score_single_flow(out, in_)
            assert 0.0 <= result['score'] <= 1.0

    def test_result_keys_present(self):
        result = score_single_flow(10_000, 1_000)
        for key in ('score', 'ratio', 'outbound_bytes', 'inbound_bytes', 'verdict'):
            assert key in result

    def test_moderate_ratio_medium_score(self):
        # 5× more upload than download: between suspicious and high
        result = score_single_flow(5_000, 1_000)
        assert 0.20 <= result['score'] <= 0.80


class TestMultiSessionScore:
    def test_repeated_exfil_sessions_score_high(self):
        flows = [
            make_flow(out_bytes=500_000, in_bytes=1_000, dst_ip='1.2.3.4')
            for _ in range(6)
        ]
        result = score_flow_group(flows)
        assert result['multi_session_score'] >= 0.40

    def test_normal_sessions_score_low(self):
        flows = [
            make_flow(out_bytes=1_024, in_bytes=200_000, dst_ip='1.2.3.4')
            for _ in range(6)
        ]
        result = score_flow_group(flows)
        assert result['multi_session_score'] <= 0.20

    def test_insufficient_sessions(self):
        flows = [make_flow(500_000, 1_000) for _ in range(2)]
        result = score_flow_group(flows)
        assert result['multi_session_score'] == 0.0
        assert result['verdict'] == 'INSUFFICIENT_SESSIONS'

    def test_result_keys_present(self):
        flows = [make_flow(10_000, 1_000) for _ in range(4)]
        result = score_flow_group(flows)
        for key in ('multi_session_score', 'session_count',
                    'elevated_sessions', 'mean_ratio', 'verdict'):
            assert key in result

    def test_mixed_sessions(self):
        """Some normal, some exfil sessions — should give medium score."""
        normal = [make_flow(1_024, 500_000) for _ in range(3)]
        exfil  = [make_flow(500_000, 1_024) for _ in range(3)]
        result = score_flow_group(normal + exfil)
        assert result['elevated_sessions'] == 3
