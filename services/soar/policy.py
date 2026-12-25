"""M07-02, M07-03 and the blast-radius check: decide whether an action may run. No LLM input is used here."""
from services.common.config import BLAST_LIMIT, PROTECTED

LOW_IMPACT = {"block_ip"}


def choose_actions(inc):
    """What we would like to do about this incident."""
    t, acts = set(inc["techniques"]), []
    if inc["src_ips"]:
        acts.append(("block_ip", ",".join(inc["src_ips"])))
    if t & {"T1558.003", "T1021"} or ("T1110.003" in t and "T1078" in t):
        acts += [("disable_user", u) for u in inc["users"]]
    if t & {"T1053.003", "T1548.003", "T1571", "T1078.003", "T1003.008", "T1059.004", "T1546.003", "T1547.001"}:
        acts += [("isolate_host", h) for h in inc["hosts"]]
    return acts


def decide(action, target, tier, strength, blast_users, own_machines=()):
    """Returns (mode, reasons). mode is 'refused', 'human' or 'auto'."""
    protected = {k.lower(): v for k, v in PROTECTED.items()}
    hit = [f"{t} is the {protected[t.lower()]}" for t in target.split(",") if t.lower() in protected]
    if hit:
        return "refused", [f"Protected system: {h}. Containing it would cause an outage." for h in hit]
    why = []
    if tier <= 2:
        why.append(f"The affected asset is critical (tier {tier}).")
    if strength != "strong":
        why.append("Only one detector found this, so the evidence is uncertain.")
    if action not in LOW_IMPACT:
        why.append(f"{action.replace('_', ' ').capitalize()} is a high-impact action.")
    if own_machines:
        why.append(f"This address is our own machine {', '.join(own_machines)}. Blocking it takes that machine offline.")
    if len(blast_users) > BLAST_LIMIT:
        why.append(f"Blast radius: {len(blast_users)} legitimate users would lose access (limit {BLAST_LIMIT}).")
    if why:
        return "human", why
    return "auto", [f"Strong evidence, tier {tier} asset, low-impact action, {len(blast_users)} legitimate users affected."]
