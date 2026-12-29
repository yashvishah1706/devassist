# Test plan: claims.adjudicate.adjudicate

| ID | Rule | How it is checked |
|---|---|---|
| R1 | `out["allowed"] == billed * allowed_pct // 100` | every boundary combination and 400 seeded random inputs |
| R2 | `out["plan_pays"] + out["member_pays"] == out["allowed"]` | every boundary combination and 400 seeded random inputs |
| R3 | `out["member_pays"] <= oop_left` | every boundary combination and 400 seeded random inputs |
| R4 | `out["deductible_used"] <= deductible_left` | every boundary combination and 400 seeded random inputs |
| R5 | `out["deductible_used"] <= out["allowed"]` | every boundary combination and 400 seeded random inputs |
| R6 | `out["plan_pays"] >= 0` | every boundary combination and 400 seeded random inputs |
| R7 | `out["member_pays"] >= 0` | every boundary combination and 400 seeded random inputs |
| R8 | `oop_left == 0 implies out["member_pays"] == 0` | every boundary combination and 400 seeded random inputs |
| R9 | `deductible_left == 0 and coinsurance_pct == 0 and copay == 0 implies out["member_pays"] == 0` | every boundary combination and 400 seeded random inputs |

Inputs and the boundary values used:

- `billed`: 0, 1, 250000, 499999, 500000
- `allowed_pct`: 0, 1, 50, 99, 100
- `deductible_left`: 0, 1, 150000, 299999, 300000
- `copay`: 0, 1, 5000, 9999, 10000
- `coinsurance_pct`: 0, 1, 25, 49, 50
- `oop_left`: 0, 1, 450000, 899999, 900000