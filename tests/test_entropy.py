"""
tests/test_entropy.py - Unit tests for the payload entropy analyser.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import numpy as np
import pytest
from detectors.entropy import score, shannon_entropy, entropy_profile


def make_encrypted_bytes(n=4096) -> bytes:
    """Simulate AES-encrypted data: near-uniform byte distribution."""
    rng = np.random.default_rng(42)
    return bytes(rng.integers(0, 256, size=n, dtype=np.uint8))


def make_plaintext_bytes(n=4096) -> bytes:
    """Simulate English plaintext: low entropy, skewed byte distribution."""
    text = "the quick brown fox jumps over the lazy dog " * (n // 44 + 1)
    return text.encode('utf-8')[:n]


def make_json_bytes(n=4096) -> bytes:
    """Simulate JSON API response: medium entropy."""
    chunk = b'{"status":"ok","data":{"id":12345,"name":"test","value":99.5}}'
    return (chunk * (n // len(chunk) + 1))[:n]


class TestShannonEntropy:
    def test_uniform_bytes_high_entropy(self):
        data = bytes(range(256))
        ent = shannon_entropy(data)
        assert ent == pytest.approx(8.0, abs=0.01)

    def test_single_byte_zero_entropy(self):
        data = bytes([0xFF] * 256)
        ent = shannon_entropy(data)
        assert ent == pytest.approx(0.0, abs=0.001)

    def test_empty_returns_zero(self):
        assert shannon_entropy(b'') == 0.0

    def test_english_text_medium_entropy(self):
        data = b'hello world this is a test of entropy calculation ' * 20
        ent = shannon_entropy(data)
        assert 3.5 < ent < 5.5

    def test_encrypted_near_eight(self):
        data = make_encrypted_bytes(2048)
        ent = shannon_entropy(data)
        assert ent > 7.0


class TestEntropyProfile:
    def test_returns_list(self):
        data = make_encrypted_bytes(2048)
        profile = entropy_profile(data)
        assert isinstance(profile, list)
        assert len(profile) > 0

    def test_short_data_single_value(self):
        data = b'short'
        profile = entropy_profile(data, window=512)
        assert len(profile) == 1

    def test_encrypted_profile_high_mean(self):
        data = make_encrypted_bytes(8192)
        profile = entropy_profile(data)
        assert np.mean(profile) > 7.0

    def test_plaintext_profile_low_mean(self):
        data = make_plaintext_bytes(8192)
        profile = entropy_profile(data)
        assert np.mean(profile) < 5.5


class TestEntropyScore:
    def test_encrypted_channel_scores_high(self):
        enc = make_encrypted_bytes(8192)
        result = score(
            all_payload=enc,
            outbound_payload=enc[:2048],
            inbound_payload=enc[2048:]
        )
        assert result['score'] >= 0.55
        assert result['verdict'] != 'CLEAN'

    def test_plaintext_scores_low(self):
        plain = make_plaintext_bytes(8192)
        result = score(
            all_payload=plain,
            outbound_payload=plain[:2048],
            inbound_payload=plain[2048:]
        )
        assert result['score'] <= 0.35
        assert result['verdict'] == 'CLEAN'

    def test_exfiltration_signal(self):
        """High outbound entropy with low inbound = exfiltration."""
        enc_out = make_encrypted_bytes(4096)
        plain_in = make_plaintext_bytes(512)
        result = score(
            all_payload=enc_out + plain_in,
            outbound_payload=enc_out,
            inbound_payload=plain_in
        )
        assert result['outbound_entropy'] > 7.0

    def test_too_few_bytes(self):
        result = score(b'\x00' * 10, b'', b'')
        assert result['score'] == 0.0
        assert 'TOO_FEW_BYTES' in result['verdict']

    def test_score_bounded(self):
        for maker in [make_encrypted_bytes, make_plaintext_bytes, make_json_bytes]:
            data = maker(4096)
            result = score(data, data[:1024], data[1024:])
            assert 0.0 <= result['score'] <= 1.0

    def test_result_keys_present(self):
        data = make_encrypted_bytes(2048)
        result = score(data, data[:512], data[512:])
        for key in ('score', 'mean_entropy', 'entropy_variance',
                    'outbound_entropy', 'inbound_entropy',
                    'sustained_score', 'exfil_score', 'verdict'):
            assert key in result
