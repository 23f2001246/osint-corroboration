from flask import Flask, request, jsonify
from datetime import datetime, timezone

app = Flask(__name__)

VALID_TYPES = {"dns", "ct_log", "registry", "archive", "scan"}


def parse_ts(s):
    if not isinstance(s, str):
        return None
    try:
        s2 = s.strip()
        if s2.endswith('Z'):
            s2 = s2[:-1] + '+00:00'
        dt = datetime.fromisoformat(s2)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def invalid_response():
    return jsonify({"verdict": "invalid", "confidence": "low", "corroboratingSources": []})


def unverified_response():
    return jsonify({"verdict": "unverified", "confidence": "low", "corroboratingSources": []})


@app.route('/corroborate', methods=['POST'])
def corroborate():
    data = request.get_json(force=True, silent=True)

    if not isinstance(data, dict):
        return invalid_response()

    claim = data.get("claim")
    asOf = data.get("asOf")
    stalenessDays = data.get("stalenessDays")
    sources = data.get("sources")

    if not isinstance(claim, dict):
        return invalid_response()
    claim_value = claim.get("value")
    if not isinstance(claim_value, str):
        return invalid_response()

    asOf_dt = parse_ts(asOf)
    if asOf_dt is None:
        return invalid_response()

    if isinstance(stalenessDays, bool) or not isinstance(stalenessDays, (int, float)):
        return invalid_response()

    if not isinstance(sources, list):
        return invalid_response()

    # Filter valid sources
    valid_sources = []
    for src in sources:
        if not isinstance(src, dict):
            continue
        sid = src.get("id")
        origin = src.get("origin")
        value = src.get("value")
        observedAt = src.get("observedAt")
        stype = src.get("type")
        if not isinstance(sid, str):
            continue
        if not isinstance(origin, str):
            continue
        if not isinstance(value, str):
            continue
        if not isinstance(observedAt, str):
            continue
        if stype not in VALID_TYPES:
            continue
        obs_dt = parse_ts(observedAt)
        if obs_dt is None:
            continue
        authoritative = src.get("authoritative")
        valid_sources.append({
            "id": sid, "origin": origin, "value": value,
            "observedAt": obs_dt, "type": stype,
            "authoritative": authoritative is True
        })

    # Determine freshness
    for src in valid_sources:
        delta_days = (asOf_dt - src["observedAt"]).total_seconds() / 86400.0
        src["fresh"] = (delta_days <= stalenessDays)

    # Rule 2: contradicted
    contradicting = [
        s for s in valid_sources
        if s["fresh"] and s["authoritative"] and s["value"] != claim_value
    ]
    if contradicting:
        ids = sorted(s["id"] for s in contradicting)
        return jsonify({"verdict": "contradicted", "confidence": "low", "corroboratingSources": ids})

    # Rule 3: supported
    matching_fresh = [s for s in valid_sources if s["fresh"] and s["value"] == claim_value]
    by_origin = {}
    for s in matching_fresh:
        o = s["origin"]
        if o not in by_origin or s["id"] < by_origin[o]["id"]:
            by_origin[o] = s

    representatives = list(by_origin.values())
    if len(representatives) >= 2:
        types = set(r["type"] for r in representatives)
        confidence = "high" if len(types) >= 2 else "medium"
        ids = sorted(r["id"] for r in representatives)
        return jsonify({"verdict": "supported", "confidence": confidence, "corroboratingSources": ids})

    # Rule 4: unverified
    return unverified_response()


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)
