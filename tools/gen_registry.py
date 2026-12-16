#!/usr/bin/env python3
"""Generate registry/operations.json from the pinned spec/swagger.json.

Usage: python3 -I tools/gen_registry.py [--check]
--check fails when registry/operations.json is not byte-identical to the generated output.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec" / "swagger.json"
OUT = ROOT / "registry" / "operations.json"
SOURCE = "https://developers.strava.com/swagger/swagger.json"
PINNED_SHA256 = "2c7382c26afa165a1b575a86bec02ca89669e5b3b76fc287cf59159122ab37b6"

# The spec has no per-operation `security`; scopes appear only in free-text descriptions, and a
# few are absent. `scopes` = minimum scope(s) any one of which is required (alternatives);
# `inferred` marks entries not stated in the spec text (taken from the reference docs).
SCOPES = {
    "getStats": (["activity:read"], True),
    "getLoggedInAthlete": (["read"], True),
    "updateLoggedInAthlete": (["profile:write"], False),
    "getLoggedInAthleteZones": (["profile:read_all"], False),
    "getSegmentById": (["read"], True),
    "getLoggedInAthleteStarredSegments": (["read"], True),
    "starSegment": (["profile:write"], False),
    "getEffortsBySegmentId": (["activity:read"], True),
    "exploreSegments": (["read"], True),
    "getSegmentEffortById": (["activity:read"], True),
    "createActivity": (["activity:write"], False),
    "getActivityById": (["activity:read"], False),
    "updateActivityById": (["activity:write"], False),
    "getLoggedInAthleteActivities": (["activity:read"], False),
    "getLapsByActivityId": (["activity:read"], False),
    "getZonesByActivityId": (["activity:read"], False),
    "getCommentsByActivityId": (["activity:read"], False),
    "getKudoersByActivityId": (["activity:read"], False),
    "getClubById": (["read"], True),
    "getLoggedInAthleteClubs": (["read"], True),
    "getGearById": (["profile:read_all"], True),
    "getRouteById": (["read"], True),
    "getRoutesByAthleteId": (["read"], True),
    "getRouteAsGPX": (["read"], True),
    "getRouteAsTCX": (["read"], True),
    "createUpload": (["activity:write"], False),
    "getUploadById": (["activity:write"], False),
    "getActivityStreams": (["activity:read"], False),
    "getSegmentEffortStreams": (["read_all"], False),
    "getSegmentStreams": (["read"], True),
    "getRouteStreams": (["read"], True),
}


def resolve(spec, p):
    if "$ref" in p:
        ref = p["$ref"]
        assert ref.startswith("#/parameters/"), ref
        return spec["parameters"][ref.split("/")[-1]]
    return p


def build(raw: bytes):
    spec = json.loads(raw)
    ops = []
    for path, item in spec["paths"].items():
        for method, op in item.items():
            assert method in ("get", "put", "post", "delete", "patch"), method
            quirks = []
            params = [resolve(spec, p) for p in op.get("parameters", [])]
            declared = {(p["name"], p["in"]) for p in params if "name" in p}
            # Quirk: spec declares updateLoggedInAthlete `weight` as `in: path`.
            for p in params:
                if p.get("in") == "path" and "{" + p["name"] + "}" not in path:
                    quirks.append(f"param `{p['name']}` declared in:path but not in URL template; treated as formData")
                    p["in"] = "formData"
            # Quirk: path template params missing from `parameters` (getRoutesByAthleteId).
            for name in re.findall(r"\{(\w+)\}", path):
                if (name, "path") not in {(p["name"], p["in"]) for p in params if "name" in p}:
                    quirks.append(f"path param `{name}` missing from spec parameters; added as integer")
                    params.insert(0, {"name": name, "in": "path", "required": True, "type": "integer"})
            by = lambda loc: [p for p in params if p["in"] == loc]
            conv = lambda p: {
                "name": p["name"],
                "type": p.get("type", "string"),
                "required": bool(p.get("required", False)),
                "description": p.get("description", ""),
            }
            body = by("body")
            form = [dict(conv(p), file=(p.get("type") == "file")) for p in by("formData")]
            consumes = op.get("consumes", [None])[0]
            if body:
                kind = "json"
                quirks.append("body schema is an external $ref (activity.json); sent as raw JSON from --json")
            elif consumes == "multipart/form-data" or any(f["file"] for f in form):
                kind = "multipart"
            elif form:
                kind = "form"
            else:
                kind = "none"
            scopes, inferred = SCOPES[op["operationId"]]
            if inferred:
                quirks.append("required scope not stated in spec text; taken from reference docs")
            ops.append({
                "id": op["operationId"],
                "method": method.upper(),
                "path": path,
                "tag": (op.get("tags") or [""])[0],
                "summary": op.get("summary", ""),
                "description": op.get("description", ""),
                "path_params": [conv(p) for p in by("path")],
                "query_params": [conv(p) for p in by("query")],
                "form_params": form,
                "body": {"required": bool(body[0].get("required", False))} if body else None,
                "body_kind": kind,
                "scopes": scopes,
                "quirks": quirks,
                "binary_response": any(
                    "schema" not in r for c, r in op["responses"].items() if c.startswith("2")
                ),
            })
    ops.sort(key=lambda o: (o["path"], o["method"]))
    assert len({o["id"] for o in ops}) == len(ops), "duplicate operation ids"
    return {
        "spec_source": SOURCE,
        "spec_sha256": hashlib.sha256(raw).hexdigest(),
        "base_path": spec["basePath"],
        "operations": ops,
    }


def main():
    raw = SPEC.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != PINNED_SHA256:
        sys.exit(f"spec/swagger.json sha256 {digest} != pinned {PINNED_SHA256}")
    text = json.dumps(build(raw), indent=2, sort_keys=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            sys.exit("registry/operations.json is stale; run tools/gen_registry.py")
        print("registry in sync")
    else:
        OUT.write_text(text)
        print(f"wrote {OUT} ({len(json.loads(text)['operations'])} operations)")


main()
