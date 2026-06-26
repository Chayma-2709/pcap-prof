"""
detectors/dns_tunnel.py - DNS tunnelling detector.

Detects DNS-based covert channels (iodine, dnscat2, dns2tcp, etc.)
by analysing three statistical properties of DNS queries:

  1. Query RATE  — tunnels generate far more queries/sec than browsing
  2. Label LENGTH — tunnel subdomains are base32/base64 encoded chunks (long)
  3. Label ENTROPY — encoded data has near-maximum character entropy

FIX: Replaced hard binary MIN_QUERIES cliff with a smooth confidence ramp.
Previously any host with < 15 queries got exactly 0.0 regardless of how
suspicious those queries looked. Now queries in the range [5, 15) receive
a linearly scaled partial score so borderline cases surface instead of
silently disappearing.
"""

import math
import numpy as np
from typing import List, Dict, Any
from flows import DNSQuery


# Hard floor — below this we have no statistical basis at all
MIN_QUERIES_HARD = 5

# Full confidence threshold — at or above this, score is unscaled
MIN_QUERIES_FULL = 15

# Rate thresholds (queries per second, sustained)
RATE_SUSPICIOUS = 2.0     # > 2 q/s sustained -> suspicious
RATE_HIGH       = 10.0    # > 10 q/s -> high confidence tunnel

# Label length thresholds (chars in leftmost subdomain label)
LABEL_LEN_SUSPICIOUS = 20
LABEL_LEN_HIGH       = 40

# Label entropy thresholds (bits per char, max ~5.17 for base32 alphabet)
LABEL_ENTROPY_SUSPICIOUS = 3.5
LABEL_ENTROPY_HIGH       = 4.5


def _string_entropy(s: str) -> float:
    """Shannon entropy of a string (bits per character)."""
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def _leftmost_label(qname: str) -> str:
    """Extract the leftmost label from a domain name."""
    parts = qname.rstrip('.').split('.')
    return parts[0] if parts else ''


def _query_rate(queries: List[DNSQuery]) -> float:
    """Compute mean queries per second over the query window."""
    if len(queries) < 2:
        return 0.0
    timestamps = sorted(q.timestamp for q in queries)
    duration = timestamps[-1] - timestamps[0]
    if duration <= 0:
        return float(len(queries))
    return len(queries) / duration


def score(queries: List[DNSQuery],
          src_ip: str = None) -> Dict[str, Any]:
    """
    Score a list of DNS queries for tunnel behaviour.

    Args:
        queries : List of DNSQuery objects (may be filtered by src_ip).
        src_ip  : Optional — filter queries to only this source IP.

    Returns:
        dict with keys:
            'score'              : float 0.0-1.0
            'query_count'        : int
            'query_rate_qps'     : float queries per second
            'mean_label_len'     : float mean leftmost label length
            'mean_label_entropy' : float mean label entropy
            'rate_score'         : float 0.0-1.0
            'length_score'       : float 0.0-1.0
            'entropy_score'      : float 0.0-1.0
            'count_confidence'   : float 0.0-1.0 (query-count scaling factor)
            'verdict'            : str
    """
    if src_ip:
        queries = [q for q in queries if q.src_ip == src_ip]

    n = len(queries)

    _empty = {
        'score': 0.0,
        'query_count': n,
        'query_rate_qps': 0.0,
        'mean_label_len': 0.0,
        'mean_label_entropy': 0.0,
        'rate_score': 0.0,
        'length_score': 0.0,
        'entropy_score': 0.0,
        'count_confidence': 0.0,
        'verdict': f'TOO_FEW_QUERIES (need {MIN_QUERIES_HARD}, got {n})',
    }

    if n < MIN_QUERIES_HARD:
        return _empty

    # --- Count-based confidence multiplier (smooth ramp, not binary cliff) ---
    # At MIN_QUERIES_HARD queries  -> confidence = 0.0  (linear start)
    # At MIN_QUERIES_FULL queries  -> confidence = 1.0  (full score)
    # Above MIN_QUERIES_FULL       -> confidence = 1.0  (no penalty)
    count_confidence = min(1.0, (n - MIN_QUERIES_HARD) /
                                (MIN_QUERIES_FULL - MIN_QUERIES_HARD))

    # --- Signal 1: Query rate ---
    rate = _query_rate(queries)
    rate_score = min(1.0, max(0.0,
        (rate - RATE_SUSPICIOUS) / (RATE_HIGH - RATE_SUSPICIOUS)
    ))

    # --- Signal 2: Label length ---
    labels  = [_leftmost_label(q.qname) for q in queries]
    lengths = [len(l) for l in labels if l]
    mean_len = float(np.mean(lengths)) if lengths else 0.0
    length_score = min(1.0, max(0.0,
        (mean_len - LABEL_LEN_SUSPICIOUS) / (LABEL_LEN_HIGH - LABEL_LEN_SUSPICIOUS)
    ))

    # --- Signal 3: Label entropy ---
    entropies    = [_string_entropy(l) for l in labels if len(l) >= 4]
    mean_entropy = float(np.mean(entropies)) if entropies else 0.0
    entropy_score = min(1.0, max(0.0,
        (mean_entropy - LABEL_ENTROPY_SUSPICIOUS) /
        (LABEL_ENTROPY_HIGH - LABEL_ENTROPY_SUSPICIOUS)
    ))

    # Weighted combination — length and entropy are more reliable than rate alone
    raw_combined = (rate_score * 0.30) + (length_score * 0.35) + (entropy_score * 0.35)

    # Apply count confidence scaling so partial evidence gives partial score
    combined = raw_combined * count_confidence

    # Verdict
    if combined >= 0.75:
        verdict = 'HIGH_CONFIDENCE_DNS_TUNNEL'
    elif combined >= 0.50:
        verdict = 'LIKELY_DNS_TUNNEL'
    elif combined >= 0.25:
        verdict = 'SUSPICIOUS_DNS'
    else:
        verdict = 'CLEAN'

    return {
        'score':               round(combined, 4),
        'query_count':         n,
        'query_rate_qps':      round(rate, 4),
        'mean_label_len':      round(mean_len, 2),
        'mean_label_entropy':  round(mean_entropy, 4),
        'rate_score':          round(rate_score, 4),
        'length_score':        round(length_score, 4),
        'entropy_score':       round(entropy_score, 4),
        'count_confidence':    round(count_confidence, 4),
        'verdict':             verdict,
    }
