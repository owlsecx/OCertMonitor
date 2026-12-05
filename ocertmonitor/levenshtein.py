from __future__ import annotations

from . import core

from . import core

from . import core

from typing import Dict

def dl_distance(a: str, b: str, cap: int = 10) -> int:
    """Optimal string alignment distance (restricted edit distance)."""
    a = a or ""
    b = b or ""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return min(lb, cap + 1)
    if lb == 0:
        return min(la, cap + 1)
    if abs(la - lb) > cap:
        return cap + 1

    # d[i][j] = OSA distance for a[:i], b[:j]
    INF = la + lb + 1
    d   = [[INF] * (lb + 2) for _ in range(la + 2)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j

    last_row: Dict[str, int] = {}

    for i in range(1, la + 1):
        last_col = 0
        for j in range(1, lb + 1):
            i1 = last_row.get(b[j - 1], 0)
            j1 = last_col
            cost = 0 if a[i - 1] == b[j - 1] else 1
            if cost == 0:
                last_col = j
            d[i][j] = min(
                d[i - 1][j - 1] + cost,   # sub / match
                d[i][j - 1]     + 1,       # insert
                d[i - 1][j]     + 1,       # delete
                d[i1 - 1][j1 - 1] + (i - i1 - 1) + 1 + (j - j1 - 1),  # transpose
            )
        last_row[a[i - 1]] = i

    return min(d[la][lb], cap + 1)
