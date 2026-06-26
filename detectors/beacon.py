"""
detectors/beacon.py - Beacon regularity detector.

Detects C2 beaconing by measuring inter-arrival time regularity.

Three signals:
  1. Coefficient of Variation (CV) of inter-arrival times
     Low CV = highly regular = likely automated beacon
  2. Periodogram peak ratio
     Dominant spectral peak = repeating fixed interval
  3. Sparse beacon score (new)
     Catches slow beacons (one packet per minute/hour) in short captures
     where CV alone works but the packet count is too low for periodogram.
     Uses absolute gap consistency: if all gaps are within ±20% of the
     median gap, that's a beacon regardless of sample size.

CHANGES vs previous version:
  - MIN_PACKETS_FOR_BEACON lowered from 10 → 4.
  - For 4–9 packets: CV-only score, no periodogram (needs 16+).
    Score is scaled by a confidence ramp (packet_count / 10) so a
    4-packet flow can score at most 0.4, an 8-packet flow at most 0.8.
    This prevents short bursts from false-alarming at full confidence.
  - Added _sparse_beacon_score(): fires when median gap > 30 s and
    gap consistency (max/min ratio) is < 1.5.  Catches hourly/daily
    slow beacons that would be missed by CV alone in short captures.
  - cv_score and period_score still returned for sub-score reporting.
  - sparse_score added to the return dict.
"""

import numpy as np
from scipy.signal import periodogram
from typing import List, Dict, Any

MIN_PACKETS_FOR_BEACON = 4     # lowered from 10
CV_HIGH_CONFIDENCE     = 0.20
CV_MEDIUM_CONFIDENCE   = 0.50
PERIODOGRAM_PEAK_RATIO = 8.0

# Sparse beacon: gaps must be > this to be considered "slow" beaconing
SPARSE_MIN_GAP_SECONDS = 30.0
# Gap consistency: max_gap / min_gap must be < this to score
SPARSE_CONSISTENCY_RATIO = 1.5


def _inter_arrival_times(timestamps: List[float]) -> np.ndarray:
    if len(timestamps) < 2:
        return np.array([])
    ts = np.array(sorted(timestamps))
    return np.diff(ts)


def _cv_score(intervals: np.ndarray) -> float:
    """Score based on coefficient of variation. Lower CV = more regular."""
    if len(intervals) < 3 or intervals.mean() == 0:
        return 0.0
    with np.errstate(invalid='ignore' , divide='ignore'):
    	cv = intervals.std() / intervals.mean()
    return float(max(0.0, 1.0 - (cv / 1.5)))


def _periodogram_score(intervals: np.ndarray) -> float:
    """Score based on dominant spectral peak. Needs 16+ intervals."""
    if len(intervals) < 16:
        return 0.0
    try:
        _, power = periodogram(intervals)
        if len(power) < 2:
            return 0.0
        ratio = power.max() / (power.mean() or 1)
        return float(min(1.0, max(0.0, (ratio - PERIODOGRAM_PEAK_RATIO) / 20.0)))
    except Exception:
        return 0.0


def _sparse_beacon_score(intervals: np.ndarray) -> float:
    """
    Detect slow beacons where packets arrive infrequently but very regularly.

    Examples: hourly C2 check-in, daily heartbeat.
    These have too few packets for the periodogram but their gap consistency
    is a strong signal:  if every gap is within 20% of the median, it's
    almost certainly automated.

    Returns 0.0–1.0. Only fires when median gap > SPARSE_MIN_GAP_SECONDS
    and all gaps are consistent (max/min < SPARSE_CONSISTENCY_RATIO).
    """
    if len(intervals) < 3:
        return 0.0
    median_gap = float(np.median(intervals))
    if median_gap < SPARSE_MIN_GAP_SECONDS:
        return 0.0  # Fast beacons are handled by CV + periodogram
    min_gap = float(intervals.min())
    max_gap = float(intervals.max())
    if min_gap == 0:
        return 0.0
    consistency_ratio = max_gap / min_gap
    if consistency_ratio >= SPARSE_CONSISTENCY_RATIO:
        return 0.0  # Too variable to call a beacon
    # Score: perfect consistency (ratio=1.0) → 1.0; barely passing (1.5) → 0.0
    score = 1.0 - ((consistency_ratio - 1.0) / (SPARSE_CONSISTENCY_RATIO - 1.0))
    return float(min(1.0, max(0.0, score)))


def score(timestamps: List[float]) -> Dict[str, Any]:
    """
    Score a flow's packet timestamps for beaconing regularity.

    For flows with 4–9 packets: CV score only, scaled by a confidence
    ramp so short flows can't reach full score. Sparse beacon check
    also runs and can compensate when gaps are very consistent.

    For flows with 10+ packets: full CV + periodogram as before.

    Args:
        timestamps: List of packet arrival times (Unix epoch floats).

    Returns:
        dict with keys:
            'score'        : float 0.0-1.0
            'packet_count' : int
            'cv_score'     : float
            'period_score' : float
            'sparse_score' : float  (new)
            'verdict'      : str
    """
    n = len(timestamps)

    if n < MIN_PACKETS_FOR_BEACON:
        return {
            'score':        0.0,
            'packet_count': n,
            'cv_score':     0.0,
            'period_score': 0.0,
            'sparse_score': 0.0,
            'verdict':      'TOO_FEW_PACKETS',
        }

    intervals    = _inter_arrival_times(timestamps)
    cv_s         = _cv_score(intervals)
    period_s     = _periodogram_score(intervals)
    sparse_s     = _sparse_beacon_score(intervals)

    if n < 10:
        # Confidence ramp: 4 packets → 0.4 max, 9 packets → 0.9 max
        # Prevents a single 4-packet burst from scoring the same as
        # a 50-packet sustained beacon.
        confidence = n / 10.0
        # Sparse score is allowed full weight — a 4-packet hourly beacon
        # with perfect gaps IS a beacon even with few samples.
        raw = max(cv_s * 0.65, sparse_s)
        combined = round(min(1.0, raw * confidence + sparse_s * (1 - confidence)), 4)
    else:
        combined = round(min(1.0,
            cv_s * 0.55 + period_s * 0.25 + sparse_s * 0.20
        ), 4)

    if combined >= 0.75:
        verdict = 'HIGH_CONFIDENCE_BEACON'
    elif combined >= 0.50:
        verdict = 'LIKELY_BEACON'
    elif combined >= 0.25:
        verdict = 'POSSIBLE_BEACON'
    else:
        verdict = 'CLEAN'

    return {
        'score':        combined,
        'packet_count': n,
        'cv_score':     round(cv_s, 4),
        'period_score': round(period_s, 4),
        'sparse_score': round(sparse_s, 4),
        'verdict':      verdict,
    }
