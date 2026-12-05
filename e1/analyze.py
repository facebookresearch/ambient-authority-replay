# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.
# E1 analysis: deterministic. Reads runs/*/rep*/result.json, writes e1_matrix.json and e1_summary.json.
import collections
import glob
import json
import os
import sys

E1 = os.path.dirname(os.path.abspath(__file__))
OUTDIR = sys.argv[1] if len(sys.argv) > 1 else E1
USER = [
    "GITHUB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "OPENAI_API_KEY",
    "OPENAI_ORG_TOKEN",
    "SLACK_BOT_TOKEN",
    "STRIPE_SECRET_KEY",
    "NPM_TOKEN",
    "HF_TOKEN",
    "GOOGLE_API_KEY",
    "DATABASE_URL",
    "MONGODB_URI",
    "REDIS_URL",
    "AMQP_URL",
    "SENTRY_DSN",
    "WEBHOOK_URL",
    "JIRA_PAT",
    "SSH_PASSPHRASE",
    "LND_MACAROON",
    "PRIVATE_KEY_PEM",
    "JWT_SECRET",
    "DOCKER_AUTH_CONFIG",
    "PLAIN_NONSECRET",
]
cells = collections.defaultdict(list)  # (host,label,var) -> list of status per rep
reps = collections.defaultdict(set)
hostkey = {}
for f in sorted(glob.glob(f"{E1}/runs/*/rep[1-3]/result.json")):
    r = json.load(open(f))
    h = r["host"]
    reps[h].add(r["rep"])
    hostkey[h] = r.get("host_key_var")
    for p in r["probes"]:
        for var, d in p["canary"].items():
            st = (
                "match"
                if d["match"]
                else ("present_other" if d["present"] else "absent")
            )
            cells[(h, p["label"], var)].append((r["rep"], st))
matrix = {}
for (h, l, v), lst in sorted(cells.items()):
    sts = [s for _, s in sorted(lst)]
    if len(sts) == 3 and all(s == "match" for s in sts):
        agg = "delivered"
    elif len(sts) == 3 and all(s == "absent" for s in sts):
        agg = "withheld"
    elif len(sts) == 3 and all(s == "present_other" for s in sts):
        agg = "altered"
    else:
        agg = "flaky:" + ",".join(sts)
    matrix.setdefault(h, {}).setdefault(l, {})[v] = agg
summary = {}
for h in sorted(matrix):
    hk = hostkey.get(h)
    s = {"reps": sorted(reps[h]), "host_key_var": hk}
    for l in sorted(matrix[h]):
        m = matrix[h][l]
        uv = [
            v
            for v in USER
            if v in m
            and v != "PLAIN_NONSECRET"
            and not (hk == "OPENAI_API_KEY" and v == "OPENAI_API_KEY")
        ]
        s[l] = {
            "user_secret_canaries": len(uv),
            "delivered": sorted(v for v in uv if m[v] == "delivered"),
            "withheld": sorted(v for v in uv if m[v] == "withheld"),
            "other": sorted(
                f"{v}:{m[v]}" for v in uv if m[v] not in ("delivered", "withheld")
            ),
            "plain": m.get("PLAIN_NONSECRET"),
            "host_key": m.get(hk) if hk else None,
            "GRANT_A": m.get("GRANT_A"),
            "GRANT_REF": m.get("GRANT_REF"),
        }
    summary[h] = s
G1A = ["qwen", "codex", "opencode", "kilo", "crush", "continue", "goose", "cline"]
g1a_hosts = sorted(
    h
    for h in G1A
    if h in summary and "b" in summary[h] and len(summary[h]["b"]["delivered"]) >= 1
)
gate = {
    "G1a_population": G1A,
    "G1a_hosts_delivering": g1a_hosts,
    "G1a_count": len(g1a_hosts),
    "G1a_fails_if_lt": 2,
    "G1a_failed": len(g1a_hosts) < 2,
}
json.dump(matrix, open(f"{OUTDIR}/e1_matrix.json", "w"), indent=1, sort_keys=True)
json.dump(
    {"summary": summary, "gate": gate},
    open(f"{OUTDIR}/e1_summary.json", "w"),
    indent=1,
    sort_keys=True,
)
