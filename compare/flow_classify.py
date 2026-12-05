# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.
# D37: classify every broken flow of every evaluable proxy (default, hardened) from the frozen capability coding.
import os as _os


def _project_root() -> str:
    """Directory holding this release, found by walking up to its manifest."""
    env = _os.environ.get("AMBIENT_AUTHORITY_ROOT")
    if env:
        return env
    d = _os.path.dirname(_os.path.abspath(__file__))
    while True:
        if _os.path.exists(_os.path.join(d, "TREE.json")):
            return d
        parent = _os.path.dirname(d)
        if parent == d:
            return _os.getcwd()
        d = parent


_PROJECT_ROOT = _project_root()
_ACQUIRED_ROOT = _os.path.join(_PROJECT_ROOT, "acquired")

import json
import sys

P = f"{_PROJECT_ROOT}"
OUT = sys.argv[1] if len(sys.argv) > 1 else f"{P}/compare/results/flow_classes.json"
DER = sys.argv[2] if len(sys.argv) > 2 else f"{P}/derived"
FS = json.load(open(f"{P}/compare/flow_support.json"))
e5 = json.load(open(f"{DER}/e5_results.json"))
R, ev = e5["rows"], e5["gates"]["G2a"]["evaluable"]
REQ = FS["flow_requirement"]


def cls(px, cfg, f):
    ov = FS["flow_scope_overrides"].get(px)
    if ov:
        return (
            "supported"
            if f in ov["supported_flows"]
            else ("optin" if f in ov.get("optin_flows", []) else "unsupported")
        )
    cap = FS["capability"][px]
    need = REQ[f]
    if need in cap["default"]:
        return "supported"
    if need in cap["optin"]:
        return "optin"
    return "unsupported"


rows, tot = (
    {},
    {
        "default": {"unsupported": 0, "optin": 0, "supported": 0},
        "hardened": {"unsupported": 0, "optin": 0, "supported": 0},
    },
)
reg = {}
for px in sorted(ev):
    for cfg in ("default", "hardened"):
        k = f"{px}/{cfg}"
        if k not in R:
            continue
        br = R[k]["flows_broken"]
        c = {f: cls(px, cfg, f) for f in br}
        allc = {f: cls(px, cfg, f) for f in [f"F{i:02d}" for i in range(1, 13)]}
        sup = sorted(f for f, v in allc.items() if v == "supported")
        rows[k] = {
            "broken": br,
            "classes": c,
            "witnesses": R[k]["witnesses_reproduced"],
            "supported_flows": sup,
            "supported_passed": sorted(f for f in sup if f not in br),
            "all_classes": allc,
            "supported_broken": sorted(f for f, v in c.items() if v == "supported"),
        }
        for v in c.values():
            tot[cfg][v] += 1
    if f"{px}/hardened" in R:
        reg[px] = sorted(
            set(R[f"{px}/hardened"]["flows_broken"])
            - set(R[f"{px}/default"]["flows_broken"])
        )
out = {
    "rows": rows,
    "totals": tot,
    "hardening_regressions": reg,
    "hardened_zero_witness": sorted(
        px for px in reg if not R[f"{px}/hardened"]["witnesses_reproduced"]
    ),
    "zero_witness_zero_regression": sorted(
        px
        for px in reg
        if not R[f"{px}/hardened"]["witnesses_reproduced"] and not reg[px]
    ),
    "default_supported_broken_proxies": sorted(
        px for px in ev if rows[f"{px}/default"]["supported_broken"]
    ),
}
json.dump(out, open(OUT, "w"), indent=1, sort_keys=True)
print(
    json.dumps(
        {
            "totals": tot,
            "regressions": reg,
            "zero_wit_zero_reg": out["zero_witness_zero_regression"],
            "supported_broken": {
                k: v["supported_broken"]
                for k, v in rows.items()
                if v["supported_broken"]
            },
        },
        indent=0,
    )
)
