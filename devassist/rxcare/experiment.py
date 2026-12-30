"""Statistics for outreach experiments (e.g. reminder 3 days before run-out vs on the run-out day).

two_proportion: difference in refill rates with a 95% confidence interval and a two-sided p-value.
sample_size:    patients needed per arm to detect a given lift with the chosen power.
"""
from __future__ import annotations

import math


def _phi(z):
    return 0.5 * (1 + math.erf(z / math.sqrt(2)))


def _z(p):  # inverse normal by bisection, enough precision for planning
    lo, hi = -10.0, 10.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if _phi(mid) < p: lo = mid
        else: hi = mid
    return (lo + hi) / 2


def two_proportion(x1, n1, x2, n2, alpha=0.05):
    p1, p2 = x1 / n1, x2 / n2
    pool = (x1 + x2) / (n1 + n2)
    se0 = math.sqrt(pool * (1 - pool) * (1 / n1 + 1 / n2))
    z = (p2 - p1) / se0 if se0 else 0.0
    p = 2 * (1 - _phi(abs(z)))
    se = math.sqrt(p1 * (1 - p1) / n1 + p2 * (1 - p2) / n2)
    zc = _z(1 - alpha / 2)
    return {"rate_a": p1, "rate_b": p2, "diff": p2 - p1, "ci": (p2 - p1 - zc * se, p2 - p1 + zc * se), "p": p, "significant": p < alpha}


def sample_size(p_base, lift, alpha=0.05, power=0.8):
    p2 = p_base + lift
    za, zb = _z(1 - alpha / 2), _z(power)
    pbar = (p_base + p2) / 2
    n = (za * math.sqrt(2 * pbar * (1 - pbar)) + zb * math.sqrt(p_base * (1 - p_base) + p2 * (1 - p2))) ** 2 / lift ** 2
    return math.ceil(n)
