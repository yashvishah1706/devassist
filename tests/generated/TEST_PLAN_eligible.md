# Test plan: claims.adjudicate.eligible

| ID | Rule | How it is checked |
|---|---|---|
| R1 | `member_status == "active" implies out == True` | every boundary combination and 400 seeded random inputs |
| R2 | `member_status == "terminated" and days_since_termination > 30 implies out == False` | every boundary combination and 400 seeded random inputs |
| R3 | `member_status == "cobra" implies out == (claim_type != "vision")` | every boundary combination and 400 seeded random inputs |

Inputs and the boundary values used:

- `member_status`: active, terminated, cobra
- `days_since_termination`: 0, 1, 200, 399, 400
- `claim_type`: medical, dental, vision