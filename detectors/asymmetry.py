"""
detectors/asymmetry.py - Flow asymmetry detector.

Detects data exfiltration by measuring the upload/download byte ratio.

Normal web traffic: upload << download (small requests, large responses).
Data exfiltration: upload >> download (large data sent out).

Two signals:
  1. Per-flow upload/download ratio
  2. Consistency of elevated ratio across multiple sessions to same dst_ip

FIXES vs previous version:
  - Zero-inbound branch now requires outbound_bytes >= MIN_ZERO_INBOUND_BYTES
    (4096) before scoring 0.8.  Small UDP flows (e.g. 600-byte one-shot
    datagrams with no layer-4 reply visible) no longer trigger HIGH_CONFIDENCE.
    The score is interpolated between 0.3 and 0.8 in the 512–4096 range so
    there is no cliff edge.
  - score_single_flow gains an optional `protocol` parameter.  When protocol
    is 'udp' and inbound_bytes == 0, the score is capped at 0.5 because UDP
    flows routinely lack a visible reply even for legitimate traffic, whereas
    TCP connections missing inbound bytes are a stronger signal.
"""

import numpy as np
from typing import List, Dict, Any, Optional
from flows import Flow

# Minimum bytes in each direction to compute a meaningful ratio
MIN_DIRECTIONAL_BYTES = 512

# Ratio thresholds (outbound / inbound)
RATIO_SUSPICIOUS = 2.0    # 2x more upload than download
RATIO_HIGH       = 10.0   # 10x or more = strong exfil signal

# Minimum outbound bytes before a zero-inbound flow scores the full 0.8.
# Below this the score is linearly interpolated so a 600-byte UDP packet
# with no reply doesn't receive a near-maximum suspicion score.
MIN_ZERO_INBOUND_BYTES = 4096

# For multi-session analysis: how many sessions must show elevation
MIN_SESSIONS_FOR_MULTI = 3


def _asymmetry_ratio(outbound: int, inbound: int) -> float:
    """Compute outbound/inbound ratio safely."""
    if inbound == 0:
        return float(outbound) if outbound > 0 else 0.0
    return outbound / inbound


def score_single_flow(outbound_bytes: int,
                      inbound_bytes: int,
                      protocol: Optional[str] = None) -> Dict[str, Any]:
    """
    Score a single flow for asymmetric data transfer.

    Args:
        outbound_bytes: Total bytes sent client->server.
        inbound_bytes:  Total bytes sent server->client.
        protocol:       'tcp', 'udp', or None.  Used to calibrate the
                        zero-inbound branch — UDP missing a reply is far
                        less suspicious than TCP.

    Returns:
        dict with score, ratio, and verdict.
    """
    total = outbound_bytes + inbound_bytes

    # --- Too few bytes to say anything meaningful --------------------
    if total < MIN_DIRECTIONAL_BYTES:
        return {
            'score': 0.0,
            'ratio': 0.0,
            'outbound_bytes': outbound_bytes,
            'inbound_bytes': inbound_bytes,
            'verdict': f'TOO_FEW_BYTES (need {MIN_DIRECTIONAL_BYTES})',
        }

    # --- Response-dominant flow (normal download / HTTP GET) ---------
    if outbound_bytes < MIN_DIRECTIONAL_BYTES and inbound_bytes >= MIN_DIRECTIONAL_BYTES:
        ratio = _asymmetry_ratio(outbound_bytes, inbound_bytes)
        return {
            'score': 0.0,
            'ratio': round(ratio, 3),
            'outbound_bytes': outbound_bytes,
            'inbound_bytes': inbound_bytes,
            'verdict': 'CLEAN',
        }

    # --- Zero inbound ------------------------------------------------
    if inbound_bytes == 0 and outbound_bytes >= MIN_DIRECTIONAL_BYTES:
        # Interpolate score between 0.3 and 0.8 over the range
        # [MIN_DIRECTIONAL_BYTES, MIN_ZERO_INBOUND_BYTES].
        # Below MIN_ZERO_INBOUND_BYTES (4 KB) a single small UDP burst
        # reaching only 0.3–0.5 is far more appropriate than 0.8.
        t = min(1.0, (outbound_bytes - MIN_DIRECTIONAL_BYTES) /
                     (MIN_ZERO_INBOUND_BYTES - MIN_DIRECTIONAL_BYTES))
        raw_score = 0.3 + 0.5 * t   # 0.3 at 512 B, 0.8 at 4 KB+

        # UDP without a reply is commonplace; cap at 0.5 to avoid
        # flooding the report with spurious one-way UDP alerts.
        if (protocol or '').lower() == 'udp':
            raw_score = min(raw_score, 0.5)

        single_score = round(raw_score, 4)
        verdict = ('HIGH_CONFIDENCE_EXFILTRATION'
                   if single_score >= 0.65 else 'SUSPICIOUS_ASYMMETRY')
        return {
            'score': single_score,
            'ratio': float(outbound_bytes),
            'outbound_bytes': outbound_bytes,
            'inbound_bytes': inbound_bytes,
            'verdict': verdict,
        }

    # --- Outbound dominant with tiny response ------------------------
    if inbound_bytes < MIN_DIRECTIONAL_BYTES and outbound_bytes >= MIN_DIRECTIONAL_BYTES:
        ratio = _asymmetry_ratio(outbound_bytes, inbound_bytes)
        single_score = min(0.5, max(0.0,
            (ratio - RATIO_SUSPICIOUS) / (RATIO_HIGH - RATIO_SUSPICIOUS)
        ))
        verdict = 'SUSPICIOUS_ASYMMETRY' if single_score > 0 else 'CLEAN'
        return {
            'score': round(single_score, 4),
            'ratio': round(ratio, 3),
            'outbound_bytes': outbound_bytes,
            'inbound_bytes': inbound_bytes,
            'verdict': verdict,
        }

    # --- Both sides sufficient — full ratio scoring ------------------
    ratio = _asymmetry_ratio(outbound_bytes, inbound_bytes)
    single_score = min(1.0, max(0.0,
        (ratio - RATIO_SUSPICIOUS) / (RATIO_HIGH - RATIO_SUSPICIOUS)
    ))

    if single_score >= 0.75:
        verdict = 'HIGH_CONFIDENCE_EXFILTRATION'
    elif single_score >= 0.50:
        verdict = 'LIKELY_EXFILTRATION'
    elif single_score >= 0.25:
        verdict = 'SUSPICIOUS_ASYMMETRY'
    else:
        verdict = 'CLEAN'

    return {
        'score': round(single_score, 4),
        'ratio': round(ratio, 3),
        'outbound_bytes': outbound_bytes,
        'inbound_bytes': inbound_bytes,
        'verdict': verdict,
    }


def score_flow_group(flows: List[Flow]) -> Dict[str, Any]:
    """
    Score a group of flows to the same destination IP for
    consistent asymmetry across multiple sessions.

    This catches exfiltration that splits data across many small flows
    — each individual flow might not look suspicious, but the pattern does.

    Args:
        flows: List of Flow objects all going to the same dst_ip.

    Returns:
        dict with multi-session asymmetry score.
    """
    eligible = [
        f for f in flows
        if f.outbound_bytes + f.inbound_bytes >= MIN_DIRECTIONAL_BYTES
        # Exclude response-dominant flows — a CDN hammering us with
        # downloads would inflate the group score otherwise.
        and not (f.outbound_bytes < MIN_DIRECTIONAL_BYTES
                 and f.inbound_bytes >= MIN_DIRECTIONAL_BYTES)
    ]

    if len(eligible) < MIN_SESSIONS_FOR_MULTI:
        return {
            'multi_session_score': 0.0,
            'session_count': len(eligible),
            'elevated_sessions': 0,
            'mean_ratio': 0.0,
            'verdict': 'INSUFFICIENT_SESSIONS',
        }

    ratios = [_asymmetry_ratio(f.outbound_bytes, f.inbound_bytes)
              for f in eligible]
    mean_ratio = float(np.mean(ratios))
    elevated = sum(1 for r in ratios if r >= RATIO_SUSPICIOUS)
    elevation_fraction = elevated / len(eligible)

    multi_score = min(1.0, elevation_fraction * (mean_ratio / RATIO_HIGH))

    if multi_score >= 0.70:
        verdict = 'HIGH_CONFIDENCE_MULTI_SESSION_EXFIL'
    elif multi_score >= 0.40:
        verdict = 'LIKELY_MULTI_SESSION_EXFIL'
    elif multi_score >= 0.20:
        verdict = 'SUSPICIOUS_PATTERN'
    else:
        verdict = 'CLEAN'

    return {
        'multi_session_score': round(multi_score, 4),
        'session_count': len(eligible),
        'elevated_sessions': elevated,
        'mean_ratio': round(mean_ratio, 3),
        'verdict': verdict,
    }
