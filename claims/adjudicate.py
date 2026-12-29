"""Sample business code: price one medical claim line for a member.

All money is in cents. This is the kind of code the assistant reviews and
writes tests for.
"""


def adjudicate(billed: int, allowed_pct: int, deductible_left: int, copay: int,
               coinsurance_pct: int, oop_left: int) -> dict:
    """Split an allowed amount between the plan and the member.

    Inputs:
        billed: 0..500000
        allowed_pct: 0..100
        deductible_left: 0..300000
        copay: 0..10000
        coinsurance_pct: 0..50
        oop_left: 0..900000

    Rules:
        - out["allowed"] == billed * allowed_pct // 100
        - out["plan_pays"] + out["member_pays"] == out["allowed"]
        - out["member_pays"] <= oop_left
        - out["deductible_used"] <= deductible_left
        - out["deductible_used"] <= out["allowed"]
        - out["plan_pays"] >= 0
        - out["member_pays"] >= 0
        - oop_left == 0 implies out["member_pays"] == 0
        - deductible_left == 0 and coinsurance_pct == 0 and copay == 0 implies out["member_pays"] == 0
    """
    allowed = billed * allowed_pct // 100
    deductible_used = min(deductible_left, allowed)
    remaining = allowed - deductible_used
    copay_part = min(copay, remaining)
    remaining -= copay_part
    coins = remaining * coinsurance_pct // 100
    member = deductible_used + copay_part + coins
    member = min(member, oop_left)  # the out-of-pocket maximum caps what the member pays
    return {"allowed": allowed, "plan_pays": allowed - member, "member_pays": member, "deductible_used": deductible_used}


def eligible(member_status: str, days_since_termination: int, claim_type: str) -> bool:
    """Decide whether a claim is covered at all.

    Inputs:
        member_status: active|terminated|cobra
        days_since_termination: 0..400
        claim_type: medical|dental|vision

    Rules:
        - member_status == "active" implies out == True
        - member_status == "terminated" and days_since_termination > 30 implies out == False
        - member_status == "cobra" implies out == (claim_type != "vision")
    """
    if member_status == "active":
        return True
    if member_status == "cobra":
        return claim_type != "vision"
    return days_since_termination <= 30  # 30-day run-out period after termination
