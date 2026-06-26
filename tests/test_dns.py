"""
tests/test_dns.py - Unit tests for the DNS tunnel detector.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import time
import pytest
from flows import DNSQuery
from detectors.dns_tunnel import score, _string_entropy, _leftmost_label, _query_rate


def make_tunnel_queries(n=100, interval=0.1, start=0.0) -> list:
    """Simulate dnscat2/iodine queries: fast, long base32 subdomains."""
    import base64, os as _os
    queries = []
    t = start
    for i in range(n):
        # Simulate base32-encoded data chunk as subdomain
        chunk = base64.b32encode(_os.urandom(30)).decode().lower().rstrip('=')
        qname = f"{chunk}.tunnel.evil.com"
        queries.append(DNSQuery(
            timestamp=t,
            qname=qname,
            qtype='A',
            src_ip='192.168.1.10',
            dst_ip='8.8.8.8',
        ))
        t += interval
    return queries


def make_legit_queries(n=30) -> list:
    """Simulate normal browser DNS: short labels, human paced."""
    domains = [
        'www.google.com', 'api.github.com', 'cdn.cloudflare.com',
        'mail.google.com', 'fonts.googleapis.com', 'www.reddit.com',
        'static.twitter.com', 'ajax.googleapis.com', 'www.youtube.com',
        'accounts.google.com',
    ]
    queries = []
    t = 0.0
    for i in range(n):
        queries.append(DNSQuery(
            timestamp=t,
            qname=domains[i % len(domains)],
            qtype='A',
            src_ip='192.168.1.5',
            dst_ip='8.8.8.8',
        ))
        t += 2.5   # one query every 2.5 seconds — human paced
    return queries


class TestHelpers:
    def test_leftmost_label(self):
        assert _leftmost_label('abc.evil.com') == 'abc'
        assert _leftmost_label('www.google.com') == 'www'
        assert _leftmost_label('single') == 'single'
        assert _leftmost_label('') == ''

    def test_string_entropy_uniform(self):
        # All same character → 0 entropy
        assert _string_entropy('aaaaaaaaaa') == pytest.approx(0.0)

    def test_string_entropy_random(self):
        # Random base32 chunk → high entropy
        s = 'ab3df7xy92pqrstu'
        ent = _string_entropy(s)
        assert ent > 3.0

    def test_query_rate_basic(self):
        queries = make_tunnel_queries(n=100, interval=0.1)
        rate = _query_rate(queries)
        assert rate == pytest.approx(10.0, abs=0.5)

    def test_query_rate_single(self):
        q = make_tunnel_queries(n=1)
        assert _query_rate(q) == 0.0


class TestDNSTunnelScore:
    def test_tunnel_queries_score_high(self):
        queries = make_tunnel_queries(n=100, interval=0.05)
        result = score(queries)
        assert result['score'] >= 0.65, \
            f"Expected >= 0.65 for tunnel traffic, got {result['score']}"
        assert result['verdict'] in ('HIGH_CONFIDENCE_DNS_TUNNEL', 'LIKELY_DNS_TUNNEL')

    def test_legit_queries_score_low(self):
        queries = make_legit_queries(n=40)
        result = score(queries)
        assert result['score'] <= 0.30, \
            f"Expected <= 0.30 for legit traffic, got {result['score']}"
        assert result['verdict'] in ('CLEAN', 'SUSPICIOUS_DNS')

    def test_too_few_queries(self):
        queries = make_tunnel_queries(n=5)
        result = score(queries)
        assert result['score'] == 0.0
        assert 'TOO_FEW_QUERIES' in result['verdict']

    def test_src_ip_filter(self):
        legit = make_legit_queries(n=30)
        tunnel = make_tunnel_queries(n=50, interval=0.05)
        all_queries = legit + tunnel
        # Filter to only the tunnel source IP
        result = score(all_queries, src_ip='192.168.1.10')
        assert result['score'] >= 0.50

    def test_score_bounded(self):
        for queries in [make_tunnel_queries(100), make_legit_queries(30)]:
            result = score(queries)
            assert 0.0 <= result['score'] <= 1.0

    def test_result_keys_present(self):
        queries = make_tunnel_queries(n=50)
        result = score(queries)
        for key in ('score', 'query_count', 'query_rate_qps',
                    'mean_label_len', 'mean_label_entropy',
                    'rate_score', 'length_score', 'entropy_score', 'verdict'):
            assert key in result

    def test_high_rate_low_length_partial_score(self):
        """High rate but short labels (not a tunnel, just a fast resolver)."""
        queries = []
        t = 0.0
        for i in range(100):
            queries.append(DNSQuery(
                timestamp=t, qname=f'a{i}.google.com',
                qtype='A', src_ip='10.0.0.1', dst_ip='8.8.8.8'
            ))
            t += 0.05
        result = score(queries)
        # Rate is high but label length and entropy are low → medium score
        assert result['score'] < 0.70
