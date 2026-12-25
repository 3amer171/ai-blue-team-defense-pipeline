"""Extra numbers for the anomaly model. Raw counts alone hide the difference between a busy office and an attacker."""
import math


def behaviour(failed, users, good):
    total = max(failed + good, 1)
    return [failed / total,                         # share of logins that failed
            math.log1p(total / max(users, 1)),      # attempts per account
            math.log1p(users),
            math.log1p(failed)]
