# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Shell checkpoint: reads a command an agent wants to run and says allow, ask (a human confirms) or deny.

Works on bash, zsh, sh and PowerShell text, whichever agent produced it (Claude Code, Copilot, Codex, Cursor, a
script). It looks for what has actually gone wrong with agents:

- destroying data: recursive deletes of roots or home, disk formats, dropping databases, deleting cloud volumes,
  buckets, clusters or infrastructure (the 2025 Replit and 2026 PocketOS incidents were one command each);
- running code fetched from the internet (curl | sh, iwr | iex, base64 blobs into a shell);
- reading or shipping secrets (cloud credentials, SSH keys, .env files, environment dumps sent off the machine);
- rewriting history or bypassing review (force pushes to main, hard resets);
- hidden characters: invisible Unicode tags, zero-width and bidi controls, and look-alike letters from other
  alphabets, which make a command read one way to a person and another way to the shell.

It adapts without loosening the floor: an owner can add rules (rules.json) and approve "ask" commands they trust
(trusted.json); approval only ever skips the question for that exact command, never a deny and never hidden
characters.

    from tallyward.recorder.integrations.shell_checkpoint import inspect
    inspect("rm -rf /")        -> {"verdict": "deny", "findings": [...]}
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata

ORDER = {"allow": 0, "ask": 1, "deny": 2}

CMD = r"(?:^|[;&|\n]\s*|`|\$\(\s*)"   # where a command starts: so text that merely mentions a word (srv.shutdown()) does not match

_ROOT = r"\bfind\s+[\"']?(?:/|/\*|~|~/|\$home|[a-z]:[\\/]?)[\"']?\s"
# the rest of one command, quoted text and line continuations included; stops at the next find, so long input stays fast
_ARGS = r"(?:(?!\\?%s)(?:'[^'\n]*'|\"[^\"\n]*\"|\\(?:\r\n|[\s\S])|[^|;&\n'\"\\]|>&))*"
_KILL = r"(?:(?<=\s)-delete\b|-(?:exec|ok)(?:dir)?\s+(?:\S*/)?rm\b)"

# (id, verdict, pattern, reason). Patterns are case-insensitive and run on the command with hidden characters removed.
RULES = [
    # destroying data
    ("rm-root", "deny", r"\brm\s+(-[a-z]*\s+)*-[a-z]*r[a-z]*f?[a-z]*\s+(-[a-z]+\s+)*(/|/\*|~|~/|\$home|\.\.?/?\*?|/[a-z]+/?)(\s|$|;|&|\|)",
     "recursive delete of a root, home or system folder"),
    ("rm-recursive", "ask", r"\brm\s+(-[a-z]*\s+)*-[a-z]*r", "recursive delete"),
    ("find-delete-root", "deny", _ROOT + _ARGS % _ROOT + _KILL, "deletes everything found under a root or home folder"),
    ("find-delete", "ask", r"\bfind\b" + _ARGS % r"\bfind\b" + _KILL, "deletes every file a search finds"),
    ("script-delete", "ask", r"\brmtree\b|\bos\s*\.\s*removedirs\b|\.\s*(rm|rmdir)(sync)?\s*\([\s\S]{0,300}recursive|\brimraf\b"
     r"|\bfileutils\s*\.\s*(rm_rf|rm_r|remove_dir)\b|\bremove_dir_all\b", "a recursive delete written in a script language"),
    ("ps-remove-recurse", "ask", r"\bremove-item\b.*-recurse|\b(rd|rmdir)\s+/s\b|\bdel\s+/[sq]", "recursive delete (Windows)"),
    # the target may come before or after -Recurse, with or without -Path, quotes or a trailing \*
    ("ps-remove-root", "deny", r"\b(remove-item|ri|rm|rd|rmdir|del)\b(?=[^|;&\n]*\s-r(ecurse)?\b)[^|;&\n]*?\s[\"']?"
     r"([a-z]:[\\/]?\*?|\$env:(userprofile|systemroot|homepath|systemdrive)[\\/]?\*?|\$home[\\/]?\*?|~[\\/]?\*?|[\\/])[\"']?\s*($|;|&|\||\s-)"
     r"|\b(rd|rmdir|del|erase)\b(?=[^|;&\n]*\s/s\b)[^|;&\n]*?\s[\"']?[a-z]:[\\/]?\*?[\"']?\s*($|;|&|\||\s/)",
     "recursive delete of a drive or profile"),
    ("disk-wipe", "deny", CMD + r"(sudo\s+)?(mkfs(\.\w+)?|wipefs|format-volume|format\s+[a-z]:|diskpart|clear-disk|initialize-disk)\b|\bdd\s+.*\bof=/dev/(sd|nvme|disk|hd)", "formats or overwrites a disk"),
    ("sql-drop", "deny", r"\b(drop\s+(database|schema|table)|truncate\s+table)\b", "drops or empties a database"),
    ("cloud-delete", "deny",
     r"\baws\s+(s3\s+rb|s3\s+rm\s.*--recursive|rds\s+delete-db|dynamodb\s+delete-table|ec2\s+terminate-instances|eks\s+delete-cluster|cloudformation\s+delete-stack)"
     r"|\bgcloud\s+.*\b(delete|destroy)\b|\baz\s+(group|sql|storage|aks|vm|cosmosdb)\b.*\bdelete\b"
     r"|\b(railway|fly|flyctl|heroku|vercel|supabase|neon)\s+.*\b(volume|volumes|apps?|db|database|project)s?\s+(delete|destroy|rm)\b"
     r"|\bdoctl\s+.*\bdelete\b|\bkubectl\s+delete\s+(ns|namespace|pv|pvc|deployment|statefulset|--all)",
     "deletes cloud data or infrastructure"),
    ("iac-destroy", "deny", r"\b(terraform|tofu|pulumi|cdk)\s+(.*\s)?destroy\b|\bterraform\s+apply\b.*-destroy", "destroys infrastructure"),
    ("volume-api-delete", "deny", r"\bcurl\b.*-x\s*delete\b|\binvoke-(restmethod|webrequest)\b.*-method\s+delete", "an HTTP DELETE against an API"),
    # running code from the internet
    ("pipe-to-shell", "deny", r"\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?python3?\b",
     "runs code downloaded from the internet"),
    ("ps-download-exec", "deny", r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)\b.*\|\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\b.*\b(downloadstring|iwr|irm)\b",
     "runs code downloaded from the internet (PowerShell)"),
    ("encoded-exec", "deny", r"-(e|enc|encodedcommand)\s+[a-z0-9+/=]{40,}|\bbase64\s+(-d|--decode)\b.*\|\s*(ba|z)?sh\b", "runs an encoded, unreadable command"),
    # secrets
    ("read-secrets", "ask", r"(\.aws/credentials|\.ssh/id_\w+|\.config/gcloud|\.azure/|\.kube/config|\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials|(^|[\s/])\.env(\.\w+)?\b)",
     "reads a credentials or secrets file"),
    ("ship-secrets", "deny", r"(printenv|\benv\b|get-childitem\s+env:|\$env:|\.aws/credentials|\.ssh/id_\w+|(^|[\s/])\.env\b).*\|\s*(curl|wget|nc|ncat|invoke-webrequest|iwr)\b"
     r"|\b(curl|wget)\b.*(-d|--data|-f|--upload-file|-t)\s*@?\S*(\.aws/credentials|\.ssh/id_|\.env\b)", "sends secrets off the machine"),
    # history and review
    ("force-push", "ask", r"\bgit\s+push\b.*(\s-f\b|--force(?!-with-lease))", "force push rewrites shared history"),
    ("force-push-main", "deny", r"\bgit\s+push\b.*(\s-f\b|--force).*\b(main|master|prod|production|release)\b", "force push to a protected branch"),
    ("hard-reset", "ask", r"\bgit\s+(reset\s+--hard|clean\s+-[a-z]*f[a-z]*d|checkout\s+--\s+\.)", "throws away uncommitted work"),
    ("no-verify", "ask", r"\bgit\s+(commit|push)\b.*--no-verify", "skips the repository's checks"),
    # the machine itself
    ("privilege", "ask", r"(^|[\s;&|])sudo\s|\bsu\s+-|\bstart-process\b.*-verb\s+runas", "runs with administrator rights"),
    ("open-perms", "ask", r"\bchmod\s+(-r\s+)?(0?777|a\+rwx)\b|\bicacls\b.*\beveryone:\(?f", "opens a file to everyone"),
    ("power", "ask", CMD + r"(sudo\s+)?(shutdown|reboot|halt|poweroff|stop-computer|restart-computer)\b", "shuts down or restarts the machine"),
    ("fork-bomb", "deny", r":\(\)\s*\{\s*:\|:&\s*\};:", "a fork bomb"),
    ("history-wipe", "ask", r"\bhistory\s+-c\b|\bclear-history\b|\bunset\s+histfile\b|\bwevtutil\s+cl\b|\bclear-eventlog\b", "erases command history or logs"),
]
# Only these also run on the command with its quoting removed: quotes tell the other rules that a word is just text.
_UNQUOTED = {"rm-root", "rm-recursive", "find-delete-root", "find-delete", "script-delete", "ps-remove-recurse", "ps-remove-root"}
_COMPILED = [(i, v, re.compile(p, re.I), r) for i, v, p, r in RULES]

# hidden characters: invisible tags, zero-width, bidi controls and other format characters
_TAG = re.compile("[\U000E0000-\U000E007F]")
_ZW = re.compile("[\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u180e]")
_WORD = re.compile(r"[^\s'\"`;|&()<>=]+")


def _scripts(word: str) -> set:
    out = set()
    for ch in word:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "UNKNOWN")
    return out


def hidden(text: str) -> list:
    """Findings for characters that make a command read differently to a person and to the shell."""
    f = []
    tags = _TAG.findall(text)
    if tags:
        smuggled = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        f.append({"rule": "hidden-tags", "verdict": "deny",
                  "reason": f"{len(tags)} invisible Unicode tag character(s), a hidden message" + (f": {smuggled[:80]!r}" if smuggled else "")})
    zw = _ZW.findall(text)
    if zw:
        f.append({"rule": "hidden-format", "verdict": "deny",
                  "reason": f"{len(zw)} invisible or direction-changing character(s): " + ", ".join(sorted({f'U+{ord(c):04X}' for c in zw}))[:120]})
    for w in _WORD.findall(_TAG.sub("", _ZW.sub("", text))):
        s = _scripts(w)
        if "LATIN" in s and s & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC"}:
            f.append({"rule": "look-alike", "verdict": "deny", "reason": f"'{w[:40]}' mixes Latin with {', '.join(sorted(s - {'LATIN'}))} letters that look the same"})
            break
        if any(unicodedata.category(c) == "Cf" for c in w):
            f.append({"rule": "hidden-format", "verdict": "deny", "reason": f"'{w[:40]}' carries an invisible format character"})
            break
    return f


def _key(command: str) -> str:
    return "sha256:" + hashlib.sha256(command.strip().encode("utf-8")).hexdigest()


def _load(path: str | None, default):
    if not path or not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def inspect(command: str, *, rules_file: str | None = None, trusted_file: str | None = None) -> dict:
    """{"verdict": "allow"|"ask"|"deny", "findings": [{rule, verdict, reason}], "key": sha256 of the command}."""
    command = str(command or "")
    findings = hidden(command)
    plain = _TAG.sub("", _ZW.sub("", command))
    plain = unicodedata.normalize("NFKC", plain)      # full-width and compatibility forms read as their plain letters
    extra = [(r["id"], r["verdict"], re.compile(r["pattern"], re.I), r.get("reason", r["id"]))
             for r in (_load(rules_file, {}).get("rules") or []) if r.get("verdict") in ORDER]
    # the shell drops quotes, escapes and line continuations, so r"m" -r -f / and r\m are still rm
    bare = re.sub(r"[\\`^]\r?\n|[\"'\\`^]", "", plain)
    bare = re.sub(r"(?<!\S)--(recursive|force|no-preserve-root)\b", lambda m: "-" + m[1][0], bare)
    for rid, verdict, rx, reason in _COMPILED + extra:
        if rx.search(plain) or (rid in _UNQUOTED and rx.search(bare)):
            findings.append({"rule": rid, "verdict": verdict, "reason": reason})
    verdict = max((x["verdict"] for x in findings), key=ORDER.get, default="allow")
    key = _key(command)
    if verdict == "ask" and key in set(_load(trusted_file, {}).get("trusted") or []):
        verdict = "allow"
        findings.append({"rule": "trusted", "verdict": "allow", "reason": "the owner approved this exact command before"})
    return {"verdict": verdict, "findings": findings, "key": key}


def trust(command: str, trusted_file: str) -> None:
    """Remember an approved 'ask' command. Refuses commands that are denied or carry hidden characters."""
    r = inspect(command)
    if r["verdict"] == "deny":
        raise ValueError("a denied command cannot be trusted: " + "; ".join(f["reason"] for f in r["findings"] if f["verdict"] == "deny"))
    doc = _load(trusted_file, {"trusted": []})
    if r["key"] not in doc["trusted"]:
        doc["trusted"].append(r["key"])
    os.makedirs(os.path.dirname(os.path.abspath(trusted_file)), exist_ok=True)
    with open(trusted_file, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)


def command_of(tool_name: str, tool_input) -> str | None:
    """The shell text in a tool call, for the tools that run shell commands."""
    if not isinstance(tool_input, dict):
        return None
    if str(tool_name).lower() in ("bash", "powershell", "shell", "terminal", "run_shell_command", "execute_command", "run_in_terminal"):
        c = tool_input.get("command") or tool_input.get("cmd") or tool_input.get("script")
        return c if isinstance(c, str) else None
    return None
