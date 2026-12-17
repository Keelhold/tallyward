# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""`tallyward deck`: the Proof deck. A slide deck for a customer's security
review, built from a signed `tallyward scan` folder, where every figure on a
slide carries a seal: the scan file it was read from (relative path), the path
of the value inside that file (`where`), that file's SHA-256 and the SHA-256
of the KEL bundle that covers it.

The deck file itself is not signed. A seal names the source file and its hash
so a reviewer can recount the figure and run the verifier on the bundle; it is
proof only once they do.

Seals come from three files only: `aibom.json` and `graph.json` (their SHA-256
must equal the evidence reference signed into every record of the bundle) and
the bundle itself (control results are read from its signed records). Each file
is read once: the bytes that are hashed are the bytes that are parsed and shown.
`controls.json` is not covered by the bundle, so it is only cross-checked
against the signed records and never sealed. A value that is missing from its
source shows as "absent" and carries no seal.

Tamper behavior: the deck refuses to build (DeckError, nothing written) when
the scan is unsigned, the bundle file is not `bundles/kel-<32 hex>.kel.json`
inside the scan folder or does not match its own bundle id, the bundle does not
verify against the trust keys, an evidence file is missing or altered,
`aibom.json` or `graph.json` no longer hash to what every signed record covers,
`controls.json` disagrees with the signed records, or any input is malformed.
It never shows a sealed figure it could not check.

Statements from `--claims` (the company's own word) and a `--title` are shown
with a hollow ring ("claim, not proved", "title chosen by the presenter");
they never get a seal and never change a figure. Audience presets change
headings and wording only.

Offline and self-contained: inline CSS only, no scripts, no external
resources. Every value is HTML-escaped, and Markdown-escaped in the twin.
Indicative, not an audit opinion.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shlex
import tempfile

from .. import __version__
from ..kel import core as kel
from . import readiness

SEALED_FILES = ("aibom.json", "graph.json")
SEVERITIES = ("critical", "high", "medium", "low")
TOP_RISKS = 5
TOP_FIXES = 5
MAX_CLAIMS = 20
MAX_TITLE = 120
SIGNED_FAILING_LIMIT = 50  # tallyward/openscan/checks.py signs failing[:50] and the true count in failing_count
BUNDLE_ID = re.compile(r"kel-[0-9a-f]{32}")  # the KEL bundle id format (tallyward/kel/core.py _BUNDLE_ID)
BUNDLE_NAME = re.compile(r"kel-[0-9a-f]{32}\.kel\.json")
TRUST_PLACEHOLDER = "<keys-you-got-from-the-company-separately>"
ABSENT = "absent"
DISCLAIMER = ("This deck is indicative. It is not an audit opinion and no auditor has accepted it. The deck file "
              "itself is not signed. A seal names the scan file a figure was read from and that file's SHA-256, "
              "so a reviewer can recount the figure in that file and run the verifier on the signed KEL bundle "
              "that covers it; it is proof only once they do. A seal does not show that the exports were complete "
              "or that the platform configuration is right. Statements marked \"claim, not proved\" are the "
              "company's own word.")
RING_WORDS = "claim, not proved"
TITLE_RING_WORDS = "title chosen by the presenter"
SELF_TRUST_WARNING = ("Checked only against keys shipped in the scan folder, not independent proof. Get the "
                      "company's public keys separately and run the verifier with them.")
_OVERCLAIM = re.compile(r"(?i)certif|complian|\bsoc\b|\biso\b|audit|guarantee")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# Rule thresholds and Tallyward guidance are wording, not company figures; the deck spells them out in words.
_FIX_WORDS = {"TW-PRIV-01": "Revoke OAuth grants unused for ninety days or more; grant again only what is still "
                            "needed."}


class DeckError(ValueError):
    pass


# ------------------------------------------------------------------ wording (audience presets)
# Headings and lead sentences only. No preset may change a fact or a figure (tests check the seal set).
_GENERAL = {
    "kind": "security review",
    "cover": "Prepared for a customer security review. Every figure carries a seal that names the file in the "
             "signed scan it was read from and that file's SHA-256, so you can recount it and verify the bundle "
             "yourself; anything without a seal is wording, or a claim marked as such.",
    "inventory": ("What AI we run", "Counted from the AI bill of materials the scan wrote (aibom.json)."),
    "owners": ("Who answers for each agent", "Agents without an active human owner, and ghost-agent candidates "
               "from the agent graph (graph.json): no active owner, a grant or sign-in unused for ninety days or "
               "more, and a broad grant."),
    "findings": ("What the scan found", "Toxic-combination findings from the agent graph (graph.json), by "
                 "severity."),
    "controls": ("How the controls came out", "Results as signed in the evidence bundle. The deck checked "
                 "controls.json against these signed records before building."),
    "risks": ("Where the risk concentrates", "The highest-severity findings. Blast radius is the scan's additive "
              "score for what an agent can touch and how little anyone watches it."),
    "fixes": ("Top fixes", "Failing controls ranked by severity, then blast radius, then the number of assets "
              "affected. The fix text is Tallyward guidance, not a finding."),
    "claims": ("What we declare ourselves", "Statements the company makes on its own word. They carry no seal and "
               "change no figure in this deck."),
    "check": ("What you can check in ten minutes", "No account and no network: the free Apache-2.0 verifier, the "
              "scan folder and the company's public keys, obtained separately."),
    "sources": ("Sources and seal index", "Every seal in this deck, the file it was read from, and the full "
                "SHA-256 of each source."),
    "verify": ("Verify it yourself, offline", "Run this from the scan folder with keys you got from the company "
               "separately. A failure means the figures in this deck are not backed by the signed evidence."),
}
AUDIENCES = {
    "general": _GENERAL,
    "bank": _GENERAL | {
        "kind": "third-party and model risk review",
        "cover": "Prepared for a bank's third-party and model risk review. Every figure carries a seal that names "
                 "the file in the signed scan it was read from and that file's SHA-256, so you can recount it and "
                 "verify the bundle yourself; anything without a seal is wording, or a claim marked as such.",
        "inventory": ("AI model and agent inventory", "Counted from the AI bill of materials the scan wrote "
                      "(aibom.json), for the model inventory."),
        "owners": ("Accountable owners", "Agents without an active accountable owner, and ghost-agent candidates "
                   "from the agent graph (graph.json): no active owner, a grant or sign-in unused for ninety days "
                   "or more, and a broad grant."),
        "findings": ("Issues identified", "Toxic-combination findings from the agent graph (graph.json), by "
                     "severity."),
        "controls": ("Control check results", "Results as signed in the evidence bundle. The deck checked "
                     "controls.json against these signed records before building."),
        "fixes": ("Remediation plan", "Failing controls ranked by severity, then blast radius, then the number "
                  "of assets affected. The remediation text is Tallyward guidance, not a finding."),
        "claims": ("Statements by management", "Statements management makes on its own word. They carry no seal "
                   "and change no figure in this deck."),
        "check": ("Reviewer check in ten minutes", _GENERAL["check"][1]),
    },
    "insurer": _GENERAL | {
        "kind": "underwriting and risk review",
        "cover": "Prepared for an insurer's underwriting and risk review. Every figure carries a seal that names "
                 "the file in the signed scan it was read from and that file's SHA-256, so you can recount it and "
                 "verify the bundle yourself; anything without a seal is wording, or a claim marked as such.",
        "inventory": ("AI exposure: what is deployed", "Counted from the AI bill of materials the scan wrote "
                      "(aibom.json)."),
        "findings": ("Exposures found by the scan", "Toxic-combination findings from the agent graph "
                     "(graph.json), by severity."),
        "risks": ("Where exposure concentrates", _GENERAL["risks"][1]),
        "fixes": ("Recommended risk reduction", "Failing controls ranked by severity, then blast radius, then the "
                  "number of assets affected. The text is Tallyward guidance, not a finding."),
        "claims": ("Applicant statements", "Statements the applicant makes on its own word. They carry no seal and "
                   "change no figure in this deck."),
    },
    "health": _GENERAL | {
        "kind": "security and privacy review",
        "cover": "Prepared for a security and privacy review. The scan reads exported platform configuration only. "
                 "Every figure carries a seal that names the file in the signed scan it was read from and that "
                 "file's SHA-256, so you can recount it and verify the bundle yourself; anything without a seal "
                 "is wording, or a claim marked as such.",
        "inventory": ("AI systems in use", "Counted from the AI bill of materials the scan wrote (aibom.json)."),
        "owners": ("Who is accountable for each agent", _GENERAL["owners"][1]),
        "fixes": ("Recommended fixes", _GENERAL["fixes"][1]),
        "claims": ("Organization statements", "Statements the organization makes on its own word. They carry no "
                   "seal and change no figure in this deck."),
    },
}


# ------------------------------------------------------------------ text checks
def _clean(v, what: str = "a value") -> str:
    """One line of text: CR, LF and tab become spaces; any other control or bidi character is refused."""
    s = "" if v is None else str(v)
    s = s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    m = _CTRL.search(s)
    if m:
        raise DeckError(f"{what} contains the control character U+{ord(m.group(0)):04X}: refusing to build")
    return s


def check_title(title: str | None) -> str | None:
    """A presenter's own title: shown with a ring, never sealed, so it may state no figure and no certification."""
    if title is None:
        return None
    if not isinstance(title, str) or not title.strip():
        raise DeckError("--title must be a non-empty string")
    t = _clean(title, "--title").strip()
    if len(t) > MAX_TITLE:
        raise DeckError(f"--title must be at most {MAX_TITLE} characters")
    if re.search(r"\d", t):
        raise DeckError("--title may not contain digits: a title is not sealed, so it may state no figure")
    m = _OVERCLAIM.search(t)
    if m:
        raise DeckError(f"--title may not claim what the deck does not give ({m.group(0)!r}): the deck "
                        "is indicative, not an audit opinion or a certification")
    return t


def load_claims(path: str | None) -> list[dict]:
    if not path:
        return []
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read())
    except FileNotFoundError:
        raise DeckError(f"{path} not found") from None
    except ValueError as exc:
        raise DeckError(f"{path} is not valid JSON: {exc}") from None
    return check_claims(doc)


def check_claims(doc) -> list[dict]:
    if not isinstance(doc, list):
        raise DeckError('claims must be a JSON list of {"text", "by", "date"}')
    if len(doc) > MAX_CLAIMS:
        raise DeckError(f"at most {MAX_CLAIMS} claims fit in a deck")
    out = []
    for i, c in enumerate(doc):
        if not isinstance(c, dict) or set(c) - {"text", "by", "date"}:
            raise DeckError(f'claim {i}: expected an object with "text", "by" and "date" only')
        for k, lim in (("text", 400), ("by", 120), ("date", 40)):
            if not isinstance(c.get(k), str) or not c[k].strip() or len(c[k]) > lim:
                raise DeckError(f'claim {i}: "{k}" must be a non-empty string of at most {lim} characters')
        out.append({k: _clean(c[k], f'claim {i} "{k}"').strip() for k in ("text", "by", "date")})
    return out


# ------------------------------------------------------------------ loading and checking
def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DeckError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _reject_constant(c):
    raise DeckError(f"non-standard JSON constant {c}")


def _read_bytes(path: str, missing: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except FileNotFoundError:
        raise DeckError(missing) from None


def _parse(raw: bytes, name: str):
    """Parse the bytes that were hashed (never a second read). Duplicate keys and NaN are refused."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes, parse_constant=_reject_constant)
    except DeckError as exc:
        raise DeckError(f"{name}: {exc}") from None
    except (ValueError, RecursionError) as exc:
        raise DeckError(f"{name} is not valid JSON: {exc}") from None


def _inside(path: str, folder: str) -> bool:
    p, f = os.path.realpath(path), os.path.realpath(folder)
    try:
        return os.path.commonpath([p, f]) == f and p != f
    except ValueError:  # different drives on Windows
        return False


def _locate_bundle(scan_dir: str) -> tuple[str, str, dict | None] | None:
    """(relative path, absolute path, last evidence-chain link) of the bundle to verify, or None if unsigned.

    The bundle must be `bundles/kel-<32 hex digits>.kel.json` and its real path must stay inside `bundles/`."""
    bdir = os.path.join(scan_dir, "bundles")
    chain_path = os.path.join(scan_dir, "evidence-chain.json")
    link = None
    if os.path.isfile(chain_path):
        chain = _parse(_read_bytes(chain_path, f"{chain_path} not found"), "evidence-chain.json")
        links = chain.get("links", chain) if isinstance(chain, dict) else chain
        if not isinstance(links, list):
            raise DeckError("evidence-chain.json is not a list of links")
        if not links:
            return None
        link = links[-1]
        bid = link.get("bundle_id") if isinstance(link, dict) else None
        if not isinstance(bid, str) or not BUNDLE_ID.fullmatch(bid):
            raise DeckError(f"evidence-chain.json names the bundle id {str(bid)[:80]!r}, which is not a KEL bundle "
                            "id (kel- and 32 lowercase hex digits): refusing to build")
        name = f"{bid}.kel.json"
    else:
        names = sorted(n for n in os.listdir(bdir) if n.endswith(".kel.json")) if os.path.isdir(bdir) else []
        if not names:
            return None
        if len(names) > 1:
            raise DeckError(f"{len(names)} bundles in bundles/ and no evidence-chain.json saying which is the latest: "
                            "refusing to guess")
        name = names[0]
    if not BUNDLE_NAME.fullmatch(name):
        raise DeckError(f"the bundle file name {name[:80]!r} is not kel-<32 hex digits>.kel.json: refusing to build "
                        "(the name is printed in the verify command)")
    path = os.path.join(bdir, name)
    if not os.path.isfile(path):
        raise DeckError(f"evidence-chain.json names bundle {name[:-9]}, which is not in bundles/")
    if not _inside(path, bdir):
        raise DeckError(f"bundles/{name} resolves outside the scan folder's bundles/ directory: refusing to build")
    return f"bundles/{name}", path, link


def _trust_path(scan_dir: str, trust_path: str | None) -> tuple[str, bool]:
    """(trust file, whether it is inside the scan folder, i.e. shipped with the evidence it checks)."""
    if trust_path:
        return trust_path, _inside(trust_path, scan_dir)
    p = os.path.join(scan_dir, kel.PUBLIC_FILE)
    if os.path.isfile(p):
        return p, True
    raise DeckError("no trust keys: pass --trust <kel-public-keys.json> (keys you got from the company out of band)")


def _signed_refs(statement: dict) -> dict[str, str]:
    """name -> SHA-256 for the sealed files. Every record must reference both, all with the same SHA-256."""
    refs: dict[str, str] = {}
    for i, r in enumerate(statement["records"]):
        names = set()
        for e in r.get("evidence") or []:
            prev = refs.setdefault(e["name"], e["sha256"])
            if prev != e["sha256"]:
                raise DeckError(f"the bundle names two different SHA-256 values for {e['name']}")
            names.add(e["name"])
        for n in SEALED_FILES:
            if n not in names:
                raise DeckError(f"signed record {i} ({str(r.get('record_id'))[:60]}) does not reference {n}: the "
                                f"bundle does not cover {n} in every record, so its figures cannot be sealed")
    return refs


def _signed_failing(cid: str, rec: dict) -> tuple[list, int, str]:
    """(signed failing list, true count, where the count is read) for one signed control record."""
    data = rec.get("data") or {}
    if not isinstance(data, dict):
        raise DeckError(f"the signed record for {cid} has data that is not an object")
    failing = data.get("failing") or []
    if not isinstance(failing, list):
        raise DeckError(f"the signed record for {cid} lists failing assets that are not a list")
    fc = data.get("failing_count")
    base = f"statement.records[control_id={json.dumps(cid, ensure_ascii=False)}].data"
    if fc is None:
        if len(failing) >= SIGNED_FAILING_LIMIT:
            raise DeckError(f"the signed record for {cid} lists {len(failing)} failing assets and no failing_count, "
                            "so the true number is unknown: refusing to seal a count")
        return failing, len(failing), f"{base}.failing[] (count)"
    if type(fc) is not int or fc < len(failing) or (fc > len(failing) and len(failing) != SIGNED_FAILING_LIMIT):
        raise DeckError(f"the signed record for {cid} has a failing_count ({fc!r}) that does not fit its failing "
                        f"list ({len(failing)} listed)")
    return failing, fc, f"{base}.failing_count"


def _check_controls(statement: dict, ctl_doc) -> dict[str, dict]:
    """The signed control records, keyed by control id, after checking controls.json says the same."""
    signed: dict[str, dict] = {}
    for r in statement["records"]:
        if r.get("control_id"):
            if r["control_id"] in signed:
                raise DeckError(f"the bundle signs control {r['control_id']} twice")
            signed[r["control_id"]] = r
    if not isinstance(ctl_doc, dict) or not isinstance(ctl_doc.get("results"), list):
        raise DeckError('controls.json must be an object with a "results" list')
    local: dict[str, dict] = {}
    for c in ctl_doc["results"]:
        if not isinstance(c, dict) or not isinstance(c.get("control"), str):
            raise DeckError('controls.json: every result must be an object with a "control" id')
        if c["control"] in local:
            raise DeckError(f"controls.json lists {c['control']} twice")
        local[c["control"]] = c
    if set(signed) != set(local):
        raise DeckError("controls.json and the signed bundle list different controls "
                        f"(only in controls.json: {sorted(set(local) - set(signed))}; "
                        f"only signed: {sorted(set(signed) - set(local))})")
    for cid, r in signed.items():
        c = local[cid]
        failing, count, _ = _signed_failing(cid, r)
        lf = c.get("failing") or []
        if not isinstance(lf, list):
            raise DeckError(f"controls.json: failing for {cid} is not a list")
        if (c.get("result"), c.get("severity"), c.get("summary"), lf[:SIGNED_FAILING_LIMIT], len(lf)) != \
                (r.get("result"), r.get("severity"), r.get("summary"), failing, count):
            raise DeckError(f"controls.json disagrees with the signed bundle for {cid}: refusing to build a deck "
                            "from results that are not the signed ones")
    return signed


def _check_bom(bom) -> list[dict]:
    if not isinstance(bom, dict) or not isinstance(bom.get("assets", []), list):
        raise DeckError('aibom.json must be an object with an "assets" list')
    assets, ids = bom.get("assets", []), set()
    for a in assets:
        if not isinstance(a, dict) or not isinstance(a.get("id"), str) or not isinstance(a.get("kind"), str):
            raise DeckError('aibom.json: every asset must be an object with string "id" and "kind"')
        if a["id"] in ids:
            raise DeckError(f"aibom.json lists asset {a['id'][:80]!r} twice")
        ids.add(a["id"])
        if a.get("platform") is not None and not isinstance(a["platform"], str):
            raise DeckError(f"aibom.json: platform of {a['id'][:80]!r} is not a string")
    return assets


def _check_graph(graph) -> tuple[list[dict], list[str], list[dict]]:
    if not isinstance(graph, dict):
        raise DeckError("graph.json must be an object")
    findings = graph.get("findings", [])
    ghosts = graph.get("ghost_agent_candidates", [])
    nodes = graph.get("nodes", [])
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        raise DeckError('graph.json: "findings" must be a list of objects')
    if not isinstance(ghosts, list) or not all(isinstance(g, str) for g in ghosts):
        raise DeckError('graph.json: "ghost_agent_candidates" must be a list of asset ids')
    if not isinstance(nodes, list) or not all(isinstance(n, dict) for n in nodes):
        raise DeckError('graph.json: "nodes" must be a list of objects')
    for f in findings:
        if f.get("blast_radius") is not None and type(f["blast_radius"]) is not int:
            raise DeckError("graph.json: a finding has a blast_radius that is not a whole number")
    return findings, ghosts, nodes


def _q(v) -> str:
    """A value inside a `where` filter, JSON-quoted so ids with dots, commas or brackets stay unambiguous."""
    return json.dumps(v, ensure_ascii=False)


def build(scan_dir: str, *, trust_path: str | None = None, at: str | None = None, audience: str = "general",
          claims: list[dict] | None = None, title: str | None = None) -> dict:
    """Check the scan and collect every slide, seal and claim into one plain dict. Raises DeckError."""
    try:
        return _build(scan_dir, trust_path=trust_path, at=at, audience=audience, claims=claims, title=title)
    except DeckError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError) as exc:
        raise DeckError(f"malformed input in the scan folder ({type(exc).__name__}: {str(exc)[:200]}): refusing "
                        "to build") from None


def _build(scan_dir: str, *, trust_path, at, audience, claims, title) -> dict:
    if audience not in AUDIENCES:
        raise DeckError(f"unknown audience {audience!r} (choose from {', '.join(AUDIENCES)})")
    claims = check_claims([] if claims is None else claims)
    title = check_title(title)
    if not os.path.isfile(os.path.join(scan_dir, "aibom.json")):
        raise DeckError(f"{os.path.join(scan_dir, 'aibom.json')} not found: run `tallyward scan` first and pass "
                        "its --out folder")
    found = _locate_bundle(scan_dir)
    if not found:
        raise DeckError("this scan is not signed, so nothing in a deck could be sealed: rerun `tallyward scan` "
                        "with --keys")
    bfile, bpath, link = found
    raw = _read_bytes(bpath, f"{bpath} not found")
    bsha = hashlib.sha256(raw).hexdigest()
    if not kel.crypto_available():
        raise DeckError("cannot verify the KEL bundle: install cryptography>=44 (pip install 'tallyward[kel]')")
    tpath, self_trust = _trust_path(scan_dir, trust_path)
    try:
        trust = kel.TrustStore.load(tpath)
        now = kel.parse_ts(at) if at else None
    except (OSError, ValueError) as exc:
        raise DeckError(f"cannot load trust keys or --at: {exc}") from None
    res = kel.verify_bundle(raw, trust, now=now, evidence_dir=os.path.join(scan_dir, "evidence"),
                            require_evidence=True)
    if not res.ok:
        raise DeckError("the KEL bundle does not verify, so no figure can be sealed: "
                        + "; ".join(res.problems[:8]))
    st = res.statement
    if bfile != f"bundles/{st['bundle_id']}.kel.json":
        raise DeckError(f"{bfile} holds bundle {st['bundle_id']}: the file name must be the bundle's own id")
    if isinstance(link, dict) and link.get("digest") is not None and link["digest"] != res.digest:
        raise DeckError("evidence-chain.json records another statement digest for this bundle")
    signatures = _parse(raw, bfile)["signatures"]
    refs = _signed_refs(st)
    raws = {}
    for n in SEALED_FILES:
        raws[n] = _read_bytes(os.path.join(scan_dir, n), f"{os.path.join(scan_dir, n)} not found: run `tallyward "
                              "scan` first and pass its --out folder")
        got = hashlib.sha256(raws[n]).hexdigest()
        if got != refs[n]:
            raise DeckError(f"{n} no longer matches the signed bundle (file SHA-256 {got[:12]}..., signed "
                            f"{refs[n][:12]}...): the scan folder was changed after signing")
    bom, graph = _parse(raws["aibom.json"], "aibom.json"), _parse(raws["graph.json"], "graph.json")
    ctl_raw = _read_bytes(os.path.join(scan_dir, "controls.json"), "controls.json not found in the scan folder")
    signed = _check_controls(st, _parse(ctl_raw, "controls.json"))
    assets = _check_bom(bom)
    findings, ghost_ids, nodes = _check_graph(graph)

    src_sha = {"aibom.json": refs["aibom.json"], "graph.json": refs["graph.json"], bfile: bsha}
    seals: list[dict] = []

    def seal(label: str, value, source: str, where: str) -> dict:
        if value is None or value == "":
            return {"id": None, "label": label, "value": ABSENT, "absent": True, "source": source, "where": where}
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise DeckError(f"{source}: {where} is not a string or a whole number")
        s = {"id": f"F{len(seals) + 1:02d}", "label": label, "value": _clean(value, f"{source} {where}"),
             "source": source, "where": where, "sha256": src_sha[source], "bundle_sha256": bsha}
        seals.append(s)
        return s

    A, G, B = "aibom.json", "graph.json", bfile
    kinds: dict[str, int] = {}
    for a in assets:
        kinds[a["kind"]] = kinds.get(a["kind"], 0) + 1
    agents = [a for a in assets if a["kind"] == "agent"]
    platforms = sorted({a["platform"] for a in assets if a.get("platform")})
    by_id = {a["id"]: a for a in assets}

    cover = {"org": seal("Organization", bom.get("org"), A, "org"),
             "as_of": seal("Data as of", bom.get("as_of"), A, "as_of"),
             "bundle_id": seal("Bundle id", st["bundle_id"], B, "statement.bundle_id"),
             "issued": seal("Bundle issued", st["issued_at"], B, "statement.issued_at")}
    inventory = {
        "assets": seal("AI assets in the inventory", len(assets), A, "assets[] (count)"),
        "agents": seal("Agents", len(agents), A, 'assets[kind="agent"] (count)'),
        "models": seal("Models", kinds.get("model", 0), A, 'assets[kind="model"] (count)'),
        "platforms": seal("Platforms", len(platforms), A, "distinct assets[].platform (count)"),
        "other": [(seal(f"Other assets: {k}", k, A, f"assets[kind={_q(k)}].kind"),
                   seal(f"Other assets: {k} (count)", v, A, f"assets[kind={_q(k)}] (count)"))
                  for k, v in sorted(kinds.items()) if k not in ("agent", "model")],
        "platform_names": [seal("Platform", p, A, f"assets[platform={_q(p)}].platform") for p in platforms],
    }

    def node_seal(label, gid, field):
        node = next((n for n in nodes if n.get("id") == gid), None)
        return seal(label, None if node is None else node.get(field), G, f"nodes[id={_q(gid)}].{field}")

    ghosts = sorted(set(ghost_ids), key=lambda g: (str(next((n.get("platform") for n in nodes if n.get("id") == g),
                                                            "") or ""), g))
    owners = {
        "no_owner": seal("Agents without an active owner",
                         sum(1 for a in agents if a.get("owner_status") != "active"), A,
                         'assets[kind="agent",owner_status!="active"] (count)'),
        "agents": inventory["agents"],
        "ghosts": seal("Ghost-agent candidates", len(ghosts), G, "distinct ghost_agent_candidates[] (count)"),
        "ghost_rows": [(node_seal("Ghost-agent candidate", g, "name"),
                        seal("Ghost-agent candidate id", g, G, f"ghost_agent_candidates[={_q(g)}]"),
                        node_seal("Ghost-agent candidate platform", g, "platform"),
                        seal("Ghost-agent candidate owner status", (by_id.get(g) or {}).get("owner_status"), A,
                             f"assets[id={_q(g)}].owner_status")) for g in ghosts],
    }
    by_sev = {k: sum(1 for f in findings if f.get("severity") == k) for k in SEVERITIES}
    n_other = len(findings) - sum(by_sev.values())
    findings_slide = {
        "total": seal("Toxic-combination findings", len(findings), G, "findings[] (count)"),
        "by_severity": [(k, seal(f"Findings: {k}", by_sev[k], G, f"findings[severity={_q(k)}] (count)"))
                        for k in SEVERITIES],
    }
    if n_other:
        cond = ",".join(f"severity!={_q(k)}" for k in SEVERITIES)
        findings_slide["by_severity"].append(
            ("other or no severity", seal("Findings: other or no severity", n_other, G, f"findings[{cond}] (count)")))
    recs = sorted(signed.values(), key=lambda r: (r["result"] != "fail", readiness.SEV_RANK.get(r["severity"], 9),
                                                  r["control_id"]))
    nfail = sum(1 for r in recs if r["result"] == "fail")

    def rec_where(cid, field):
        return f"statement.records[control_id={_q(cid)}].{field}"

    controls = {
        "failed": seal("Controls failing", nfail, B, 'statement.records[control_id!=null,result="fail"] (count)'),
        "total": seal("Controls checked", len(recs), B, "statement.records[control_id!=null] (count)"),
        "rows": [(seal("Control", r["control_id"], B, rec_where(r["control_id"], "control_id")),
                  seal("Control result", r.get("result"), B, rec_where(r["control_id"], "result")),
                  seal("Control severity", r.get("severity"), B, rec_where(r["control_id"], "severity")),
                  seal("Control summary", r.get("summary"), B, rec_where(r["control_id"], "summary")))
                 for r in recs],
    }
    ranked = sorted(findings, key=lambda f: (readiness.SEV_RANK.get(f.get("severity"), 9),
                                             -(f.get("blast_radius") or 0), str(f.get("agent") or ""),
                                             str(f.get("rule") or "")))

    def finding_row(f):
        w = f"findings[agent={_q(f.get('agent'))},rule={_q(f.get('rule'))}]"
        agent = (seal("Finding agent", f["name"], G, f"{w}.name") if f.get("name")
                 else seal("Finding agent id", f.get("agent"), G, f"{w}.agent"))
        return (seal("Finding", f.get("title"), G, f"{w}.title"),
                seal("Finding severity", f.get("severity"), G, f"{w}.severity"), agent,
                seal("Blast radius", f.get("blast_radius"), G, f"{w}.blast_radius"))

    risks = {"rows": [finding_row(f) for f in ranked[:TOP_RISKS]], "total": findings_slide["total"]}
    blast: dict = {}
    for f in findings:
        blast[f.get("agent")] = max(blast.get(f.get("agent"), 0), f.get("blast_radius") or 0)
    failed = []
    for r in recs:
        if r["result"] != "fail":
            continue
        lst, count, where = _signed_failing(r["control_id"], r)
        failed.append((readiness.SEV_RANK.get(r["severity"], 9), -max([blast.get(x, 0) for x in lst] or [0]),
                       -count, r["control_id"], count, where))
    fixes = {"rows": []}
    for *_, c, count, where in sorted(failed)[:TOP_FIXES]:
        fixes["rows"].append({
            "control": seal("Fix: control", c, B, rec_where(c, "control_id")),
            "title": seal("Fix: control title", signed[c].get("title"), B, rec_where(c, "title")),
            "severity": seal("Fix: severity", signed[c].get("severity"), B, rec_where(c, "severity")),
            "affected": seal("Fix: assets affected", count, B, where),
            "action": _FIX_WORDS.get(c) or readiness.FIX.get(c, "Review the failing assets and remediate.")})
    vcmd = verify_command(bfile, at)
    check = {"bundle_file": seal("Bundle file", bfile, B, "(file path)"),
             "bundle_sha": seal("Bundle file SHA-256", bsha, B, "(file SHA-256)"),
             "aibom_sha": seal("aibom.json SHA-256 (signed evidence reference)", refs["aibom.json"], B,
                               'statement.records[].evidence[name="aibom.json"].sha256'),
             "graph_sha": seal("graph.json SHA-256 (signed evidence reference)", refs["graph.json"], B,
                               'statement.records[].evidence[name="graph.json"].sha256'),
             "example": inventory["agents"]}
    verify = {"bundle_sha": check["bundle_sha"],
              "digest": seal("Statement digest", res.digest, B, "(statement digest)"),
              "expires": seal("Bundle expires", st["expires_at"], B, "statement.expires_at"),
              "records": seal("Signed records", len(st["records"]), B, "statement.records[] (count)"),
              "producer": seal("Producer the keys were checked for", st["producer"]["product"], B,
                               "statement.producer.product"),
              "signers": [(seal("Signature algorithm", s["alg"], B, f"signatures[kid={_q(s['kid'])}].alg"),
                           seal("Signer key id", s["kid"], B, f"signatures[kid={_q(s['kid'])}].kid"))
                          for s in signatures],
              "command": vcmd}
    every = "SHA-256 equals the evidence reference signed into every record (each record checked)"
    sources = [{"file": "aibom.json", "sha256": src_sha["aibom.json"], "covered": every},
               {"file": "graph.json", "sha256": src_sha["graph.json"], "covered": every},
               {"file": bfile, "sha256": bsha, "covered": "the signed KEL bundle itself (signatures verified)"}]
    org = cover["org"]
    deck = {"format": "tallyward-proof-deck", "format_version": 1, "generator": f"tallyward {__version__}",
            "title": title or (f"Proof deck: {org['value']}" if not org.get("absent") else "Proof deck"),
            "title_by_presenter": title is not None, "audience": audience, "claims": claims, "seals": seals,
            "sources": sources, "disclaimer": DISCLAIMER,
            "bundle": {"file": bfile, "sha256": bsha, "digest": res.digest, "bundle_id": st["bundle_id"],
                       "trust": os.path.basename(tpath), "trust_in_scan_folder": self_trust, "at": at,
                       "verified": True},
            "data": {"cover": cover, "inventory": inventory, "owners": owners, "findings": findings_slide,
                     "controls": controls, "risks": risks, "fixes": fixes, "check": check, "verify": verify}}
    deck["slides"] = _plan(deck)
    return deck


def verify_command(bundle_file: str, at: str | None = None) -> str:
    """The command a reviewer runs from the scan folder. Paths are shell-quoted; the trust file is a placeholder,
    because keys shipped in the scan folder prove nothing about who signed it."""
    cmd = (f"python -m tallyward.kel.core {shlex.quote(bundle_file)} --trust {TRUST_PLACEHOLDER} "
           f"--evidence {shlex.quote('evidence/')} --require-evidence")
    return cmd + (f" --at {shlex.quote(at)}" if at else "")


SLIDE_ORDER = ("cover", "inventory", "owners", "findings", "controls", "risks", "fixes", "claims", "check",
               "sources", "verify")


def _plan(deck: dict) -> list[dict]:
    words = AUDIENCES[deck["audience"]]
    out = []
    for i, sid in enumerate(SLIDE_ORDER, 1):
        if sid == "cover":
            heading, lead = deck["title"], words["cover"]
        else:
            heading, lead = words[sid]
        out.append({"n": i, "id": sid, "heading": heading, "lead": lead})
    return out


def sealed_values(deck: dict) -> list[tuple]:
    """The facts a deck shows, without wording: identical for every audience (tests check this)."""
    return [(s["id"], s["label"], s["value"], s["source"], s["sha256"], s["bundle_sha256"]) for s in deck["seals"]]


def trust_note(deck: dict) -> str:
    """One line on what the build checked the bundle against (CLI output)."""
    b = deck["bundle"]
    if b["trust_in_scan_folder"]:
        return (f"bundle {b['sha256']} verified only against keys shipped in the scan folder ({b['trust']}): "
                "not independent proof")
    return f"bundle {b['sha256']} verified against {b['trust']}"


# ------------------------------------------------------------------ HTML
CSS = """
:root{--paper:#f5f1e6;--ink:#161513;--rule:#c9c1ac;--faint:#6d685c;--fail:#a8231b;--pass:#1f6a3c;--warn:#8a5a00;
--claim:#3d5a80}
*{box-sizing:border-box}
html{scroll-snap-type:y proximity;background:#e7e1d1}
body{margin:0;overflow-wrap:break-word;color:var(--ink);font:17px/1.45 Charter,"Iowan Old Style","Palatino Linotype",Georgia,serif}
.slide{min-height:100vh;scroll-snap-align:start;background:var(--paper);display:flex;flex-direction:column;
padding:5vh 6vw 2.5vh;border-bottom:1px solid var(--rule)}
.docket{font:600 11px/1 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase;
color:var(--faint);border-bottom:2px solid var(--ink);padding-bottom:7px;display:flex;justify-content:space-between}
h1,h2{font-weight:600;letter-spacing:-.01em;margin:3vh 0 1vh}h1{font-size:44px;line-height:1.1}h2{font-size:34px}
.lead{max-width:62em;color:#3a372f;margin:0 0 3vh}
.body{flex:1}
.figs{display:flex;flex-wrap:wrap;gap:0;border-top:1px solid var(--ink);border-bottom:1px solid var(--ink);margin:2vh 0}
.fig{flex:1 1 160px;padding:14px 16px 12px;border-right:1px solid var(--rule)}.fig:last-child{border-right:0}
.fig .big{display:block;font-size:52px;line-height:1;font-weight:600;font-variant-numeric:lining-nums tabular-nums}
.fig .cap{display:block;font-size:13px;color:var(--faint);margin-top:6px;text-transform:lowercase}
.scroll{overflow-x:auto}.scroll:focus-visible{outline:2px solid var(--claim);outline-offset:2px}.scroll table{min-width:680px}
table{border-collapse:collapse;width:100%;font-size:15px;margin:1vh 0}
th{font:600 11px/1.2 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.1em;text-transform:uppercase;
text-align:left;border-bottom:2px solid var(--ink);padding:6px 8px;color:var(--faint)}
td{border-bottom:1px solid var(--rule);padding:6px 8px;vertical-align:top}
.mk{font:10px/1 ui-monospace,Menlo,Consolas,monospace;color:var(--ink);white-space:nowrap;margin-left:4px;
vertical-align:super}
.mk code{font-size:9px;color:var(--faint);margin-left:2px}
.v-fail{color:var(--fail);font-weight:700}.v-pass{color:var(--pass);font-weight:700}
.v-critical,.v-high{color:var(--fail);font-weight:700}.v-medium,.v-low{color:var(--warn);font-weight:700}
.claim{border:1px dashed var(--claim);padding:10px 14px;margin:0 0 10px;max-width:60em}
.ring{color:var(--claim);font-size:20px;line-height:1;margin-right:6px}
.nproof{font:600 11px/1 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.08em;text-transform:uppercase;
color:var(--claim);margin-left:8px}.by{color:var(--faint);font-size:14px}
.guide{color:#3a372f;font-style:italic}
.absent{color:var(--faint);font-style:italic}
.warn{border:2px solid var(--fail);color:var(--fail);font-weight:600;padding:8px 12px;margin:1.5vh 0;max-width:62em}
.tring{font-size:15px;font-weight:400;margin-left:10px;white-space:nowrap}
.legend{font-size:14px;color:#3a372f;border-left:3px solid var(--ink);padding:4px 12px;margin:2vh 0}
.note{font-size:13px;color:var(--faint);max-width:62em;margin-top:2vh}
ol.steps{padding-left:1.4em;max-width:62em}ol.steps li{margin:0 0 10px}
pre.cmd,code.h{font-family:ui-monospace,Menlo,Consolas,monospace}
pre.cmd{background:#fffdf6;border:1px solid var(--ink);padding:12px 14px;white-space:pre-wrap;word-break:break-all;
font-size:14px}
code.h{font-size:13px;word-break:break-all}
.index{columns:3 260px;column-gap:24px;font-size:11px;line-height:1.35;margin-top:1vh}
.index div{break-inside:avoid;border-bottom:1px dotted var(--rule);padding:2px 0}
.index b{font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:600}
.index code{font-size:10px;color:var(--faint)}
.ft{display:flex;justify-content:space-between;gap:16px;border-top:1px solid var(--ink);padding-top:6px;
margin-top:3vh;font:10px/1.3 ui-monospace,Menlo,Consolas,monospace;color:var(--faint)}
.ft code{word-break:break-all}
.pn{display:flex;justify-content:flex-end;gap:6px;margin-top:2vh;font:11px/1 ui-monospace,Menlo,Consolas,monospace}
.pn a{color:var(--ink);text-decoration:none;border:1px solid var(--ink);padding:3px 7px}
@page{size:landscape;margin:0}
@media print{html{background:none;scroll-snap-type:none}.scroll{overflow:visible}
.slide{min-height:100vh;height:auto;break-after:page;page-break-after:always;border:0;
-webkit-print-color-adjust:exact;print-color-adjust:exact}
.slide:last-child{break-after:auto;page-break-after:auto}.pn{display:none}
.slide{padding:9mm 12mm 6mm}h1{font-size:32px}h2{font-size:24px;margin-top:2vh}.lead{margin-bottom:1.5vh}
.fig .big{font-size:38px}table{font-size:12px}td{padding:3px 6px}.index{columns:4;font-size:8px;line-height:1.25}
.index code{font-size:7px}ol.steps li{margin-bottom:6px}}
"""


def _e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _sv(s: dict, cls: str = "") -> str:
    if s.get("absent"):
        return f'<span class="absent">{ABSENT}</span>'
    c = f"sv {cls}".strip()
    return f'<span class="{c}" data-seal="{_e(s["id"])}">{_e(s["value"])}</span>'


def _mk(s: dict) -> str:
    if s.get("absent"):
        return ""
    return (f'<span class="mk" title="sealed {_e(s["id"])}: {_e(s["source"])} sha256 {_e(s["sha256"])}; bundle '
            f'{_e(s["bundle_sha256"])}">●<code>{_e(s["sha256"][:8])}</code></span>')


def _sm(s: dict, cls: str = "") -> str:
    """A sealed value with its seal mark ("absent", unsealed, when the source has no value)."""
    return _sv(s, cls) + _mk(s)


def _verdict(s: dict) -> str:
    return f"v-{s['value']}" if not s.get("absent") and s["value"] in ("pass", "fail") + SEVERITIES else ""


def _fig(s: dict, cap: str) -> str:
    return f'<div class="fig"><span class="big">{_sm(s)}</span><span class="cap">{_e(cap)}</span></div>'


def _row_cells(cells: list[str]) -> str:
    return "<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>"


def _table(head: list[str], rows: list[str]) -> str:
    label = _e("Table: " + ", ".join(head))      # on a phone the table scrolls in its own box, also by keyboard
    return (f'<div class="scroll" role="region" tabindex="0" aria-label="{label}">'
            "<table><thead><tr>" + "".join(f"<th>{_e(h)}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join(rows) + "</tbody></table></div>")


def _claim_html(c: dict) -> str:
    return (f'<p class="claim"><span class="ring" aria-label="{RING_WORDS}">○</span><q>{_e(c["text"])}</q> '
            f'<span class="by">declared by {_e(c["by"])}, {_e(c["date"])}</span>'
            f'<span class="nproof">{RING_WORDS}</span></p>')


def _warn_html(deck: dict) -> str:
    return f'<p class="warn">{_e(SELF_TRUST_WARNING)}</p>' if deck["bundle"]["trust_in_scan_folder"] else ""


def _title_html(deck: dict) -> str:
    if deck["title_by_presenter"]:
        return (f'<span class="ttl">{_e(deck["title"])}</span><span class="tring"><span class="ring" '
                f'aria-label="{TITLE_RING_WORDS}">○</span><span class="nproof">{TITLE_RING_WORDS}</span></span>')
    org = deck["data"]["cover"]["org"]
    return "Proof deck" if org.get("absent") else f"Proof deck: {_sm(org)}"


def _slide_body(deck: dict, sid: str) -> str:
    d = deck["data"]
    if sid == "cover":
        c = d["cover"]
        return (f'<p>{_e("Organization")}: <b>{_sm(c["org"])}</b> &middot; data as of {_sm(c["as_of"])} &middot; '
                f'bundle {_sm(c["bundle_id"])}, issued {_sm(c["issued"])}</p>'
                + _warn_html(deck)
                + '<p class="legend"><b>●</b> sealed: names the scan file the value was read from and its SHA-256 '
                '(short SHA-256 beside the mark, full list on the seal index), a file the signed bundle covers. '
                'This deck file is not signed: a seal is proof only once you recount the value in that file and '
                f'run the verifier. <span class="ring">○</span> {RING_WORDS}: the company\'s own word, never '
                f'sealed. <span class="absent">{ABSENT}</span>: the source file has no value, so nothing is '
                'sealed.</p>'
                f'<p class="note">{_e(DISCLAIMER)}</p>')
    if sid == "inventory":
        v = d["inventory"]
        figs = [_fig(v["assets"], "AI assets"), _fig(v["agents"], "agents"), _fig(v["models"], "models"),
                _fig(v["platforms"], "platforms")]
        other = ", ".join(f"{_sv(k)} {_sm(n)}" for k, n in v["other"])
        plats = ", ".join(_sm(p) for p in v["platform_names"])
        return ('<div class="figs">' + "".join(figs) + "</div>"
                + (f"<p>Other inventoried assets: {other}.</p>" if other else "")
                + (f"<p>Platforms: {plats}.</p>" if plats else ""))
    if sid == "owners":
        o = d["owners"]
        figs = [_fig(o["no_owner"], "agents without an active owner"), _fig(o["agents"], "agents in total"),
                _fig(o["ghosts"], "ghost-agent candidates")]
        rows = [_row_cells([_sm(n), f'<code class="h">{_sm(i)}</code>', _sm(p), _sm(st)])
                for n, i, p, st in o["ghost_rows"]]
        return ('<div class="figs">' + "".join(figs) + "</div>"
                + (_table(["Ghost-agent candidate", "Agent id", "Platform", "Owner status"], rows) if rows
                   else "<p>No ghost-agent candidates in this scan.</p>"))
    if sid == "findings":
        f = d["findings"]
        figs = [_fig(f["total"], "findings in total")] + [_fig(s, k) for k, s in f["by_severity"]]
        return '<div class="figs">' + "".join(figs) + "</div>"
    if sid == "controls":
        c = d["controls"]
        rows = [_row_cells([_sv(i), _sv(r, _verdict(r)), _sv(s, _verdict(s)), _sv(m) + _mk(i)])
                for i, r, s, m in c["rows"]]
        return (f'<p><b>{_sm(c["failed"])}</b> of <b>{_sm(c["total"])}</b> controls fail.</p>'
                + _table(["Control", "Result", "Severity", "Summary"], rows))
    if sid == "risks":
        r = d["risks"]
        rows = [_row_cells([_sm(t), _sm(s, _verdict(s)), _sm(a), _sm(b)]) for t, s, a, b in r["rows"]]
        return ((_table(["Finding", "Severity", "Agent", "Blast radius"], rows) if rows
                 else "<p>No toxic-combination findings in this scan.</p>")
                + f'<p class="note">Highest-severity findings shown first, out of {_sm(r["total"])} in the graph.</p>')
    if sid == "fixes":
        rows = d["fixes"]["rows"]
        if not rows:
            return "<p>No failing controls in the signed results.</p>"
        items = [f'<li><b>{_sv(x["control"])}</b> {_sv(x["title"])} &middot; '
                 f'{_sv(x["severity"], _verdict(x["severity"]))} &middot; {_sv(x["affected"])} asset(s) affected'
                 f'{_mk(x["control"])}<br><span class="guide">{_e(x["action"])}</span></li>' for x in rows]
        return '<ol class="steps">' + "".join(items) + "</ol>"
    if sid == "claims":
        if not deck["claims"]:
            return ("<p>The company declared no statements for this deck. Pass a claims file to add some; they are "
                    f"shown with a hollow ring and the words “{RING_WORDS}”.</p>")
        return "".join(_claim_html(c) for c in deck["claims"])
    if sid == "check":
        c = d["check"]
        return ('<ol class="steps">'
                "<li>Get the company's public keys file (kel-public-keys.json) through a channel other than this "
                "deck and the scan folder, for example from their security contact, so the keys are not taken on "
                "the deck's word. Its key ids must be the signer key ids on the last slide.</li>"
                f'<li>Hash the bundle file <code class="h">{_sv(c["bundle_file"])}</code>: it must be '
                f'<code class="h">{_sm(c["bundle_sha"])}</code>.</li>'
                "<li>Run the free verifier from the scan folder, with the path of the keys you obtained in place "
                f'of the placeholder:<pre class="cmd">{_e(d["verify"]["command"])}</pre>'
                "It checks both signatures, the expiry and every evidence file named in the bundle.</li>"
                f'<li>Hash aibom.json and graph.json in the scan folder: they must be <code class="h">'
                f'{_sm(c["aibom_sha"])}</code> and <code class="h">{_sm(c["graph_sha"])}</code>, the values '
                "signed into every record of the bundle.</li>"
                "<li>Pick any figure, find its seal on the seal index (it names the path of the value inside "
                "the file) and recount it in the named file, for "
                f'example the agents ({_sm(c["example"])}): the assets of kind agent in aibom.json.</li></ol>')
    if sid == "sources":
        src = '<div class="srcs">' + _table(["Source file", "Full SHA-256", "Covered by"],
                     [_row_cells([f'<code class="h">{_e(s["file"])}</code>',
                                  f'<code class="h">{_e(s["sha256"])}</code>', _e(s["covered"])])
                      for s in deck["sources"]]) + "</div>"
        idx = "".join(f'<div><b>{_e(s["id"])}</b> {_e(s["label"])}: {_e(s["value"])} '
                      f'<code>{_e(s["source"])} {_e(s["sha256"][:12])} at {_e(s["where"])}</code></div>'
                      for s in deck["seals"])
        return src + f'<div class="index">{idx}</div>'
    if sid == "verify":
        v, b = d["verify"], deck["bundle"]
        signers = ", ".join(f'{_sm(alg)} <code class="h">{_sm(kid)}</code>' for alg, kid in v["signers"])
        return (f'<p>Bundle file SHA-256:<br><code class="h">{_sm(v["bundle_sha"])}</code></p>'
                f'<p>Statement digest:<br><code class="h">{_sm(v["digest"])}</code></p>'
                f'<p>Signed records: {_sm(v["records"])} &middot; bundle expires {_sm(v["expires"])}</p>'
                f'<p>Checked against producer {_sm(v["producer"])} and signer keys {signers}. Compare these key ids '
                "with the keys you obtained from the company independently.</p>"
                f'<pre class="cmd">{_e(v["command"])}</pre>'
                f'<p>Checked when this deck was built, against <code class="h">{_e(b["trust"])}</code>'
                f'{" as of " + _e(b["at"]) if b["at"] else ""}: signatures, expiry, every '
                "evidence file, and the SHA-256 of aibom.json and graph.json in every signed record.</p>"
                + _warn_html(deck)
                + "<p>The verifier is one Apache-2.0 file (tallyward/kel/core.py) and needs Python and the "
                "cryptography package.</p>"
                f'<p class="note">{_e(DISCLAIMER)}</p>')
    raise KeyError(sid)


def to_html(deck: dict) -> str:
    slides = deck["slides"]
    total = len(slides)
    b = deck["bundle"]
    words = AUDIENCES[deck["audience"]]
    P = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
         '<meta name="referrer" content="no-referrer">',
         f"<title>{_e(deck['title'])}</title><style>{CSS}</style></head><body><main>"]
    for sl in slides:
        n, sid = sl["n"], sl["id"]
        nav = []
        if n > 1:
            nav.append(f'<a href="#s-{_e(slides[n - 2]["id"])}">previous</a>')
        if n < total:
            nav.append(f'<a href="#s-{_e(slides[n]["id"])}">next</a>')
        tag = "h1" if sid == "cover" else "h2"
        heading = _title_html(deck) if sid == "cover" else _e(sl["heading"])
        P += [f'<section class="slide" id="s-{_e(sid)}">',
              f'<div class="docket"><span>Proof deck &middot; {_e(words["kind"])}</span>'
              f'<span>{_e(sid)}</span></div>',
              f"<{tag}>{heading}</{tag}>", f'<p class="lead">{_e(sl["lead"])}</p>',
              f'<div class="body">{_slide_body(deck, sid)}</div>',
              f'<nav class="pn">{"".join(nav)}</nav>',
              f'<footer class="ft"><span>bundle sha256 <code>{_e(b["sha256"])}</code></span>'
              f"<span>slide {n} of {total} &middot; generated by Tallyward</span></footer></section>"]
    P += ["</main></body></html>", ""]
    return "\n".join(P)


# ------------------------------------------------------------------ Markdown
_MD_SPECIAL = frozenset("\\`*_[]()!#>~|")


def _m(v) -> str:
    """Markdown-escape one inline value: backslash-escape the inline syntax characters, entity-escape < and &,
    break bare autolinks, and refuse control characters."""
    s = _clean(v, "a Markdown value")
    out = []
    for ch in s:
        if ch in _MD_SPECIAL:
            out.append("\\" + ch)
        elif ch == "<":
            out.append("&lt;")
        elif ch == "&":
            out.append("&amp;")
        else:
            out.append(ch)
    return "".join(out).replace("://", "\\://").replace("www.", "www\\.")


def _longest_backticks(s: str) -> int:
    return max((len(m) for m in re.findall(r"`+", s)), default=0)


def _code(v) -> str:
    """An inline code span whose fence is longer than any backtick run in the content (pipes escaped for
    tables)."""
    s = _clean(v, "a Markdown code value")
    fence = "`" * (_longest_backticks(s) + 1)
    pad = " " if s.startswith("`") or s.endswith("`") or not s.strip() else ""
    return f"{fence}{pad}{s.replace('|', chr(92) + '|')}{pad}{fence}"


def _fence(s: str, indent: str = "") -> list[str]:
    s = _clean(s, "a Markdown code block")
    fence = "`" * max(3, _longest_backticks(s) + 1)
    return [f"{indent}{fence}", f"{indent}{s}", f"{indent}{fence}"]


def _ms(s: dict) -> str:
    if s.get("absent"):
        return f"_{ABSENT}_"
    return f"{_m(s['value'])} ●{_code(s['sha256'][:8])}"


def _md_title(deck: dict) -> str:
    if deck["title_by_presenter"]:
        return f"{_m(deck['title'])} ○ ({TITLE_RING_WORDS})"
    org = deck["data"]["cover"]["org"]
    return "Proof deck" if org.get("absent") else f"Proof deck: {_ms(org)}"


def to_markdown(deck: dict) -> str:
    d, b = deck["data"], deck["bundle"]
    total = len(deck["slides"])
    warn = [f"> **{_m(SELF_TRUST_WARNING)}**", ""] if b["trust_in_scan_folder"] else []
    L: list[str] = []
    for sl in deck["slides"]:
        sid = sl["id"]
        heading = _md_title(deck) if sid == "cover" else _m(sl["heading"])
        L += [f"{'#' if sid == 'cover' else '##'} {heading}", "", _m(sl["lead"]), ""]
        if sid == "cover":
            c = d["cover"]
            L += [f"Organization: {_ms(c['org'])}. Data as of {_ms(c['as_of'])}. Bundle {_ms(c['bundle_id'])}, "
                  f"issued {_ms(c['issued'])}.", ""] + warn
            L += [f"● sealed (short SHA-256 of the source file beside the mark; the seal index names the path of "
                  f"the value in that file). This file is not signed: a seal is proof only once you recount the "
                  f"value and run the verifier. ○ {RING_WORDS}. _{ABSENT}_: no value in the source, nothing sealed.",
                  "", f"> {_m(DISCLAIMER)}", ""]
        elif sid == "inventory":
            v = d["inventory"]
            L += [f"- AI assets: {_ms(v['assets'])}", f"- Agents: {_ms(v['agents'])}",
                  f"- Models: {_ms(v['models'])}", f"- Platforms: {_ms(v['platforms'])} ("
                  + ", ".join(_ms(p) for p in v["platform_names"]) + ")"]
            L += [f"- Other: {_m(k['value'])} {_ms(n)}" for k, n in v["other"]] + [""]
        elif sid == "owners":
            o = d["owners"]
            L += [f"- Agents without an active owner: {_ms(o['no_owner'])} of {_ms(o['agents'])}",
                  f"- Ghost-agent candidates: {_ms(o['ghosts'])}", ""]
            if o["ghost_rows"]:
                L += ["| Ghost-agent candidate | Agent id | Platform | Owner status |", "|---|---|---|---|"]
                L += [f"| {_ms(n)} | {_ms(i)} | {_ms(p)} | {_ms(st)} |" for n, i, p, st in o["ghost_rows"]] + [""]
        elif sid == "findings":
            f = d["findings"]
            L += [f"- Findings in total: {_ms(f['total'])}"] + [f"- {_m(k)}: {_ms(s)}" for k, s in f["by_severity"]]
            L += [""]
        elif sid == "controls":
            c = d["controls"]
            L += [f"{_ms(c['failed'])} of {_ms(c['total'])} controls fail.", "",
                  "| Control | Result | Severity | Summary |", "|---|---|---|---|"]
            L += [f"| {_ms(i)} | {_ms(r)} | {_ms(s)} | {_ms(m)} |" for i, r, s, m in c["rows"]] + [""]
        elif sid == "risks":
            r = d["risks"]
            L += ["| Finding | Severity | Agent | Blast radius |", "|---|---|---|---|"]
            L += [f"| {_ms(t)} | {_ms(s)} | {_ms(a)} | {_ms(x)} |" for t, s, a, x in r["rows"]]
            L += ["", f"Out of {_ms(r['total'])} findings in the graph.", ""]
        elif sid == "fixes":
            L += [f"1. **{_ms(x['control'])}** {_ms(x['title'])} ({_ms(x['severity'])}, {_ms(x['affected'])} "
                  f"asset(s) affected). Guidance: {_m(x['action'])}" for x in d["fixes"]["rows"]]
            L += [""] if d["fixes"]["rows"] else ["No failing controls in the signed results.", ""]
        elif sid == "claims":
            L += [f"- ○ \"{_m(c['text'])}\" (declared by {_m(c['by'])}, {_m(c['date'])}) - **{RING_WORDS}**"
                  for c in deck["claims"]] or ["The company declared no statements for this deck."]
            L += [""]
        elif sid == "check":
            c = d["check"]
            L += ["1. Get kel-public-keys.json from the company through another channel than this deck and the "
                  "scan folder; its key ids must be the signer key ids on the last slide.",
                  f"2. Hash the bundle file {_ms(c['bundle_file'])}: it must be {_ms(c['bundle_sha'])}.",
                  "3. Run the free verifier from the scan folder, with the path of those keys in place of the "
                  "placeholder:", ""] + _fence(d["verify"]["command"], "   ") + ["",
                  f"4. Hash aibom.json and graph.json: {_ms(c['aibom_sha'])} and {_ms(c['graph_sha'])}.",
                  "5. Pick a figure, find its seal below and recount it at the path named in the named file.", ""]
        elif sid == "sources":
            L += ["| Source file | Full SHA-256 | Covered by |", "|---|---|---|"]
            L += [f"| {_code(s['file'])} | {_code(s['sha256'])} | {_m(s['covered'])} |" for s in deck["sources"]]
            L += ["", "| Seal | Fact | Value | Source | Where | Source SHA-256 |", "|---|---|---|---|---|---|"]
            L += [f"| {_m(s['id'])} | {_m(s['label'])} | {_m(s['value'])} | {_code(s['source'])} | {_m(s['where'])} | "
                  f"{_code(s['sha256'])} |" for s in deck["seals"]] + [""]
        elif sid == "verify":
            v = d["verify"]
            L += [f"- Bundle file SHA-256: {_ms(v['bundle_sha'])} (full: {_code(b['sha256'])})",
                  f"- Statement digest: {_code(b['digest'])}", f"- Signed records: {_ms(v['records'])}",
                  f"- Expires: {_ms(v['expires'])}", f"- Producer checked: {_ms(v['producer'])}"]
            L += [f"- Signer key: {_ms(alg)} {_ms(kid)}" for alg, kid in v["signers"]]
            L += ["", "Compare these key ids with the keys you obtained from the company independently.", ""]
            L += _fence(v["command"]) + ["", f"Checked when this deck was built against {_code(b['trust'])}"
                                         + (f" as of {_m(b['at'])}" if b["at"] else "") + ".", ""] + warn
            L += [f"> {_m(DISCLAIMER)}", ""]
        L += [f"<sub>bundle sha256 {_code(b['sha256'])} - slide {sl['n']} of {total}</sub>", "", "---", ""]
    L += [f"Generated by Tallyward ({_m(readiness.REPO)}).", ""]
    return "\n".join(L)


def write(scan_dir: str, out_html: str | None = None, out_md: str | None = None, **kw) -> dict:
    """Build, render both outputs in memory, then write each to a temporary file beside its target and move both
    into place only once both are rendered and written. Any failure before that writes nothing."""
    deck = build(scan_dir, **kw)
    outs = [(p, render(deck)) for p, render in ((out_html, to_html), (out_md, to_markdown)) if p]
    um = os.umask(0)
    os.umask(um)
    temps: list[tuple[str, str]] = []
    try:
        for path, text in outs:
            folder = os.path.dirname(os.path.abspath(path))
            os.makedirs(folder, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".proof-deck-", suffix=".tmp", dir=folder)
            temps.append((tmp, path))
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            os.chmod(tmp, 0o666 & ~um)
        while temps:
            tmp, path = temps[0]
            os.replace(tmp, path)
            temps.pop(0)
    finally:
        for tmp, _ in temps:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return deck
