"""M01-04: read Red Team findings as plain JSON or SARIF 2.1.0. Unverified findings are refused."""
REQUIRED = ["finding_id", "exercise_run_id", "target_asset", "cwe_id", "stride_category", "mitre_technique_id", "cvss_vector", "exploit_status", "verified_poc"]


def read_findings(body):
    if "runs" in body:
        if body.get("version") != "2.1.0":
            raise ValueError("SARIF version must be 2.1.0")
        rows = []
        try:
            for run in body["runs"]:
                for r in run["results"]:
                    rows.append({**r.get("properties", {}), "title": r["message"]["text"]})
        except (KeyError, TypeError, AttributeError) as err:
            raise ValueError(f"broken SARIF structure: {err}")
    else:
        rows = body["findings"] if isinstance(body.get("findings"), list) else [body]
    if not rows:
        raise ValueError("no findings in the request")
    for f in rows:
        if not isinstance(f, dict):
            raise ValueError("each finding must be an object")
        missing = [k for k in REQUIRED if not f.get(k)]
        if missing:
            raise ValueError(f"missing fields: {', '.join(missing)}")
        if str(f["exploit_status"]).lower() not in ("verified", "exploited", "confirmed"):
            raise ValueError(f"finding {f['finding_id']} is not verified")
    return rows
