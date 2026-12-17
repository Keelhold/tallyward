# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Export recipes: turn the output of your own read-only CLI calls into
`tallyward-export` files for `tallyward-scan`.

    python -m tallyward.openscan.recipes commands github     # print the read-only commands to run
    python -m tallyward.openscan.recipes github --org ORG --installations installations.json \\
        --mcp-dir mcp/ --out github-export.json

You run the commands (`gh`, `az`, `aws`) with your own credentials. This module
never calls the network, never asks for credentials and never runs a command;
it only reads the JSON files those commands wrote.

FIELD NAMES ARE UNVERIFIED: the input shapes follow the public API docs as read
on 2026-12-10. They have not been tested on a real tenant. Each export records
this in its `recipe.field_names` field. Check the output before you rely on it.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys

from .aibom import check_depth
from .exports import EXPORT_FORMAT, EXPORT_VERSION, MAX_EXPORT_BYTES

UNVERIFIED = "unverified until tested on a real tenant"

# Read-only commands per platform. {ORG}, {OWNER}, {REPO}, {SP_ID}, {AGENT_ID}, {ROLE} are placeholders.
COMMANDS = {
    "github": [
        "gh api --paginate orgs/{ORG}/installations > installations.json",
        "gh api repos/{OWNER}/{REPO}/contents/.mcp.json -H 'Accept: application/vnd.github.raw+json' "
        "> mcp/{OWNER}__{REPO}.mcp.json",
    ],
    "entra": [
        "az rest --method get --url 'https://graph.microsoft.com/v1.0/servicePrincipals"
        "?$select=id,appId,displayName,tags' > service-principals.json",
        "az rest --method get --url 'https://graph.microsoft.com/v1.0/servicePrincipals/{SP_ID}/owners"
        "?$select=id,userPrincipalName,accountEnabled' > owners/{SP_ID}.json",
        "az rest --method get --url 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' > grants.json",
        "az rest --method get --url 'https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities' "
        "> signins.json",
    ],
    "bedrock": [
        "aws bedrock-agent list-agents > list-agents.json",
        "aws bedrock-agent get-agent --agent-id {AGENT_ID} > agents/{AGENT_ID}.json",
        "aws bedrock-agent list-agent-action-groups --agent-id {AGENT_ID} --agent-version DRAFT "
        "> action-groups/{AGENT_ID}.json",
        "aws bedrock-agent list-tags-for-resource --resource-arn <agentArn from get-agent> > tags/{AGENT_ID}.json",
        "aws iam get-role --role-name {ROLE} > roles/{ROLE}.json",
        "aws bedrock list-foundation-models > models.json",
    ],
}
SCOPES = {
    "github": "an org owner or a token with read:org (installations) and contents:read on the repositories",
    "entra": "Application.Read.All and AuditLog.Read.All (sign-in activity) as delegated or app permissions",
    "bedrock": "bedrock:ListAgents, bedrock:GetAgent, bedrock:ListAgentActionGroups, bedrock:ListTagsForResource, "
               "bedrock:ListFoundationModels, iam:GetRole",
}


# ------------------------------------------------------------------ reading CLI output
def read_json_docs(path: str) -> list:
    """Read one JSON document, or several concatenated (what `gh api --paginate` writes)."""
    if os.path.getsize(path) > MAX_EXPORT_BYTES:
        raise ValueError(f"{path}: larger than {MAX_EXPORT_BYTES} bytes")
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        try:
            doc, i = dec.raw_decode(text, i)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not JSON output ({exc.msg} at char {exc.pos})") from exc
        except RecursionError:
            raise ValueError(f"{path}: JSON nested too deeply") from None
        out.append(check_depth(doc, path))
    if not out:
        raise ValueError(f"{path}: empty file")
    return out


def _items(path: str, key: str) -> list:
    """Collect `key` lists from every document in a file (Graph `value`, paginated pages, ...)."""
    out = []
    for doc in read_json_docs(path):
        if isinstance(doc, list):
            out += doc
        elif isinstance(doc, dict) and isinstance(doc.get(key), list):
            out += doc[key]
        else:
            raise ValueError(f"{path}: expected a list or an object with a {key!r} list")
    return out


def _dir_docs(d: str | None) -> dict[str, list]:
    """{file stem: docs} for every .json file in a folder (missing folder = {})."""
    if not d or not os.path.isdir(d):
        return {}
    return {n[: -len(".json")]: read_json_docs(os.path.join(d, n)) for n in sorted(os.listdir(d))
            if n.endswith(".json")}


def _envelope(platform: str, tenant: str, domains: list[str], exported_at: str | None, recipe: str) -> dict:
    return {"format": EXPORT_FORMAT, "format_version": EXPORT_VERSION, "platform": platform, "tenant": tenant,
            "org_domains": list(domains),
            "exported_at": exported_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "recipe": {"name": recipe, "field_names": UNVERIFIED}}


# ------------------------------------------------------------------ GitHub
_PINNED = re.compile(r"@\d+(\.\d+)*([-.+][0-9A-Za-z.-]+)?$|==\d")


def _mcp_servers(doc: dict) -> list[dict]:
    servers = doc.get("mcpServers") or doc.get("servers") or {}
    out = []
    for name, cfg in sorted(servers.items()) if isinstance(servers, dict) else []:
        cfg = cfg if isinstance(cfg, dict) else {}
        args = [str(a) for a in cfg.get("args") or []]
        url = cfg.get("url")
        pinned = not url and any(_PINNED.search(a) for a in args)
        out.append({"name": name, "url": url, "pinned": pinned, "command": cfg.get("command")})
    return out


def github(org: str, installations: str | None, mcp_dir: str | None, *, domains: list[str] = (),
           exported_at: str | None = None) -> dict:
    """installations: `gh api orgs/ORG/installations` output; mcp_dir: OWNER__REPO.mcp.json files."""
    repos = []
    if installations:
        agents = []
        for ins in _items(installations, "installations"):
            agents.append({"name": ins.get("app_slug") or str(ins["id"]), "owner": None,
                           "token": {"id": f"installation-{ins['id']}", "type": "github_app",
                                     "permissions": dict(ins.get("permissions") or {}),
                                     "created": ins.get("created_at"), "last_used": None},
                           "file": "org installation"})
        repos.append({"full_name": org, "agents": agents, "mcp_servers": [], "models": []})
    for stem, docs in _dir_docs(mcp_dir).items():
        name = stem[: -len(".mcp")] if stem.endswith(".mcp") else stem
        full = name.replace("__", "/", 1)
        servers = [s for d in docs if isinstance(d, dict) for s in _mcp_servers(d)]
        repos.append({"full_name": full, "agents": [], "mcp_servers": servers, "models": []})
    doc = _envelope("github", org, domains, exported_at, "github-gh-cli")
    doc["repos"] = repos
    return doc


# ------------------------------------------------------------------ Entra
def entra(tenant: str, service_principals: str, *, owners_dir: str | None = None, grants: str | None = None,
          signins: str | None = None, match: str | None = None, domains: list[str] = (),
          exported_at: str | None = None) -> dict:
    sps = _items(service_principals, "value")
    if match:
        rx = re.compile(match)
        sps = [s for s in sps if rx.search(str(s.get("displayName", "")))]
    owners = {k: [o for d in docs for o in (d.get("value", []) if isinstance(d, dict) else d)]
              for k, docs in _dir_docs(owners_dir).items()}
    by_client: dict[str, list] = {}
    for g in _items(grants, "value") if grants else []:
        by_client.setdefault(g.get("clientId"), []).append(
            {"id": g.get("id"), "scope": g.get("scope", ""), "createdDateTime": g.get("createdDateTime")})
    last: dict[str, str] = {}
    for s in _items(signins, "value") if signins else []:
        t = (s.get("lastSignInActivity") or {}).get("lastSignInDateTime")
        if s.get("appId") and t:
            last[s["appId"]] = t
    agents = []
    for sp in sps:
        a = {"id": sp["id"], "displayName": sp.get("displayName", sp["id"]),
             "owners": [{"userPrincipalName": o.get("userPrincipalName"), "accountEnabled": o.get("accountEnabled")}
                        for o in owners.get(sp["id"], [])],
             "oauth2PermissionGrants": by_client.get(sp["id"], [])}
        if sp.get("appId") in last:
            a["signInActivity"] = {"lastSignInDateTime": last[sp["appId"]]}
        agents.append(a)
    doc = _envelope("entra", tenant, domains, exported_at, "entra-az-rest")
    doc.update({"agents": agents, "tools": [], "models": []})
    return doc


# ------------------------------------------------------------------ Bedrock
def bedrock(account: str, agents_dir: str, *, action_groups_dir: str | None = None, tags_dir: str | None = None,
            roles_dir: str | None = None, models: str | None = None, domains: list[str] = (),
            exported_at: str | None = None) -> dict:
    groups = _dir_docs(action_groups_dir)
    tags = _dir_docs(tags_dir)
    roles = {k: (docs[0].get("Role") or {}) for k, docs in _dir_docs(roles_dir).items() if isinstance(docs[0], dict)}
    catalog = {m["modelId"]: m for m in _items(models, "modelSummaries")} if models else {}
    out_agents, used_models = [], set()
    for stem, docs in _dir_docs(agents_dir).items():
        ag = (docs[0] or {}).get("agent") if isinstance(docs[0], dict) else None
        if not isinstance(ag, dict) or "agentId" not in ag:
            raise ValueError(f"{agents_dir}/{stem}.json: expected `aws bedrock-agent get-agent` output")
        role_arn = ag.get("agentResourceRoleArn", "")
        role = roles.get(role_arn.rsplit("/", 1)[-1], {}) if role_arn else {}
        a = {"agentId": ag["agentId"], "agentName": ag.get("agentName", ag["agentId"]),
             "foundationModel": ag.get("foundationModel"), "agentResourceRoleArn": role_arn,
             "updatedAt": ag.get("updatedAt"),
             "roleLastUsed": (role.get("RoleLastUsed") or {}).get("LastUsedDate"),
             "tags": next((d.get("tags") for d in tags.get(stem, []) if isinstance(d, dict)), {}) or {},
             "actionGroups": [{"actionGroupName": g["actionGroupName"], "state": g.get("actionGroupState")}
                              for d in groups.get(stem, []) if isinstance(d, dict)
                              for g in d.get("actionGroupSummaries", [])]}
        if a["foundationModel"]:
            used_models.add(a["foundationModel"])
        out_agents.append(a)
    doc = _envelope("bedrock", account, domains, exported_at, "bedrock-aws-cli")
    doc["agents"] = out_agents
    doc["models"] = [{"modelId": m, "modelName": catalog.get(m, {}).get("modelName", m),
                      "providerName": catalog.get(m, {}).get("providerName")} for m in sorted(used_models)]
    return doc


# ------------------------------------------------------------------ CLI
def _write(doc: dict, out: str) -> None:
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m tallyward.openscan.recipes",
                                 description="Build tallyward-export files from your own read-only CLI output.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("commands", help="print the read-only commands for a platform")
    c.add_argument("platform", choices=sorted(COMMANDS))
    for name in ("github", "entra", "bedrock"):
        p = sub.add_parser(name)
        p.add_argument("--out", required=True)
        p.add_argument("--domain", action="append", default=[], help="your organization's domains (repeatable)")
        p.add_argument("--exported-at", help="UTC time the commands ran (default: now)")
        if name == "github":
            p.add_argument("--org", required=True)
            p.add_argument("--installations")
            p.add_argument("--mcp-dir")
        elif name == "entra":
            p.add_argument("--tenant", required=True)
            p.add_argument("--service-principals", required=True)
            p.add_argument("--owners-dir")
            p.add_argument("--grants")
            p.add_argument("--signins")
            p.add_argument("--match", help="regex on displayName to keep only agent service principals")
        else:
            p.add_argument("--account", required=True)
            p.add_argument("--agents-dir", required=True)
            p.add_argument("--action-groups-dir")
            p.add_argument("--tags-dir")
            p.add_argument("--roles-dir")
            p.add_argument("--models")
    a = ap.parse_args(argv)
    if a.cmd == "commands":
        print(f"# {a.platform}: read-only; needs {SCOPES[a.platform]}")
        print("\n".join(COMMANDS[a.platform]))
        print(f"# field names are {UNVERIFIED}")
        return 0
    try:
        if a.cmd == "github":
            doc = github(a.org, a.installations, a.mcp_dir, domains=a.domain, exported_at=a.exported_at)
        elif a.cmd == "entra":
            doc = entra(a.tenant, a.service_principals, owners_dir=a.owners_dir, grants=a.grants,
                        signins=a.signins, match=a.match, domains=a.domain, exported_at=a.exported_at)
        else:
            doc = bedrock(a.account, a.agents_dir, action_groups_dir=a.action_groups_dir, tags_dir=a.tags_dir,
                          roles_dir=a.roles_dir, models=a.models, domains=a.domain, exported_at=a.exported_at)
        _write(doc, a.out)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {a.out} ({a.cmd}; field names {UNVERIFIED})")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
