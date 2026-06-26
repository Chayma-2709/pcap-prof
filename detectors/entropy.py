"""
detectors/entropy.py - Payload entropy analyser.

Detects encrypted bulk transfers and data exfiltration by analysing
the Shannon entropy of payload bytes over time.

Signals:
  1. Sustained high entropy across the entire flow (encrypted C2 / tunnel)
  2. High entropy specifically in the OUTBOUND direction (exfiltration)
  3. Low entropy variance (uniform randomness = encryption, not compression)

No logic changes from original — this file was correct.
The sub-scores 'sustained_score' and 'exfil_score' were already in the
return dict; fusion.py now surfaces them on the Flow object.
"""

import numpy as np
from typing import List, Dict, Any


MIN_PAYLOAD_BYTES = 256
WINDOW_SIZE = 512
WINDOW_STEP = 256

HIGH_ENTROPY_THRESHOLD  = 7.0
EXFIL_ENTROPY_THRESHOLD = 6.5


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probs  = counts[counts > 0] / len(data)
    return float(-np.sum(probs * np.log2(probs)))


def entropy_profile(data: bytes,
                    window: int = WINDOW_SIZE,
                    step: int = WINDOW_STEP) -> List[float]:
    if len(data) < window:
        return [shannon_entropy(data)]
    return [
        shannon_entropy(data[i:i + window])
        for i in range(0, len(data) - window, step)
    ]


def score(all_payload: bytes,
          outbound_payload: bytes,
          inbound_payload: bytes) -> Dict[str, Any]:
    total_bytes = len(all_payload)

    if total_bytes < MIN_PAYLOAD_BYTES:
        return {
            'score':            0.0,
            'mean_entropy':     0.0,
            'entropy_variance': 0.0,
            'outbound_entropy': 0.0,
            'inbound_entropy':  0.0,
            'sustained_score':  0.0,
            'exfil_score':      0.0,
            'verdict': f'TOO_FEW_BYTES (need {MIN_PAYLOAD_BYTES}, got {total_bytes})',
        }

    profile     = entropy_profile(all_payload)
    profile_arr = np.array(profile)
    mean_ent    = float(profile_arr.mean())
    ent_var     = float(profile_arr.var())

    mean_score      = max(0.0, (mean_ent - 6.0) / 2.0)
    var_penalty     = min(1.0, ent_var / 0.5)
    sustained_score = min(1.0, mean_score * (1.0 - 0.3 * var_penalty))

    exfil_score = 0.0
    out_ent     = 0.0
    in_ent      = 0.0

    if len(outbound_payload) >= MIN_PAYLOAD_BYTES:
        out_profile = entropy_profile(outbound_payload)
        out_ent     = float(np.mean(out_profile))
        exfil_score = max(0.0, min(1.0,
            (out_ent - EXFIL_ENTROPY_THRESHOLD) / 1.3
        ))

    if len(inbound_payload) >= MIN_PAYLOAD_BYTES:
        in_profile = entropy_profile(inbound_payload)
        in_ent     = float(np.mean(in_profile))

    combined = (sustained_score * 0.65) + (exfil_score * 0.35)

    if combined >= 0.75:
        verdict = ('HIGH_CONFIDENCE_EXFILTRATION'
                   if exfil_score > sustained_score
                   else 'HIGH_CONFIDENCE_ENCRYPTED_CHANNEL')
    elif combined >= 0.50:
        verdict = 'LIKELY_ENCRYPTED_TRANSFER'
    elif combined >= 0.25:
        verdict = 'POSSIBLE_ENCRYPTED_CONTENT'
    else:
        verdict = 'CLEAN'

    return {
        'score':            round(combined, 4),
        'mean_entropy':     round(mean_ent, 4),
        'entropy_variance': round(ent_var, 4),
        'outbound_entropy': round(out_ent, 4),
        'inbound_entropy':  round(in_ent, 4),
        'sustained_score':  round(sustained_score, 4),
        'exfil_score':      round(exfil_score, 4),
        'verdict':          verdict,
    }
