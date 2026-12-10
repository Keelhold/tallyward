# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Property and randomized tests (stdlib `random`, fixed seeds, bounded
iterations) for the open parsers: KEL JSON parsing, statement validation,
bundle verification, canonical JSON, the transparency-log verifiers, the
receipt importer and the export normalizer. Properties: they never raise
anything but their documented errors, any change to a signed bundle is
refused, and canonical JSON round-trips."""
import copy
import json
import random
import shutil
import tempfile
import unittest

from tallyward.kel import core as kel
from tallyward.kel import receipts, tlog
from tallyward.openscan import exports

HAVE = kel.crypto_available()
ITER = 300


def rand_value(rng, depth=0):
    kinds = ["int", "str", "bool", "null"] + (["list", "dict"] if depth < 4 else [])
    k = rng.choice(kinds)
    if k == "int":
        return rng.randint(-2**53, 2**53)
    if k == "str":
        return "".join(rng.choice("abcXYZ09 _-:/é \"\\") for _ in range(rng.randint(0, 12)))
    if k == "bool":
        return rng.random() < 0.5
    if k == "null":
        return None
    if k == "list":
        return [rand_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {f"k{rng.randint(0, 20)}": rand_value(rng, depth + 1)
            for _ in range(rng.randint(0, 4))}


def mutate_bytes(rng, raw: bytes) -> bytes:
    b = bytearray(raw)
    for _ in range(rng.randint(1, 4)):
        op = rng.random()
        i = rng.randrange(len(b)) if b else 0
        if op < 0.5 and b:
            b[i] = rng.randrange(256)
        elif op < 0.75:
            b.insert(i, rng.randrange(256))
        elif b:
            del b[i]
    return bytes(b)


def mutate_doc(rng, doc):
    """Change one leaf, drop one key or add one key somewhere in a JSON document."""
    doc = copy.deepcopy(doc)
    paths, stack = [], [((), doc)]
    while stack:
        p, node = stack.pop()
        paths.append((p, node))
        if isinstance(node, dict):
            stack += [(p + (k,), v) for k, v in node.items()]
        elif isinstance(node, list):
            stack += [(p + (i,), v) for i, v in enumerate(node)]
    path, node = rng.choice(paths[1:])
    parent = doc
    for k in path[:-1]:
        parent = parent[k]
    op = rng.random()
    if op < 0.5:
        parent[path[-1]] = rand_value(rng, 3)
    elif op < 0.75 and isinstance(parent, dict):
        del parent[path[-1]]
    elif isinstance(node, dict):
        node[f"x_{rng.randint(0, 99)}"] = rand_value(rng, 3)
    else:
        parent[path[-1]] = [node]
    return doc


class CanonicalJsonTest(unittest.TestCase):
    def test_round_trip_and_idempotence(self):
        rng = random.Random(1201)
        for _ in range(ITER):
            v = {"root": rand_value(rng)}
            c = kel.canonical_json(v)
            self.assertEqual(kel.strict_loads(c), v)
            self.assertEqual(kel.canonical_json(kel.strict_loads(c)), c)

    def test_strict_loads_only_raises_value_errors(self):
        rng = random.Random(1202)
        seeds = [b'{"a": [1, 2, {"b": null}]}', b'{"a": 1, "a": 2}', b"NaN", b"[1.5]", b'"\\ud800"', b"[" * 50]
        for _ in range(ITER * 3):
            raw = mutate_bytes(rng, rng.choice(seeds))
            try:
                kel.strict_loads(raw)
            except (ValueError, RecursionError):
                pass

    def test_deep_nesting_is_refused_not_crashing(self):
        deep = b"[" * 100000 + b"]" * 100000
        with self.assertRaises((ValueError, RecursionError)):
            kel.canonical_json(kel.strict_loads(deep))


class StatementValidationTest(unittest.TestCase):
    def base(self):
        rec = kel.make_record("TW-OWN-01", "owners", "fail", rule_version="r1", record_id="r1",
                              frameworks={"eu_ai_act": ["Art. 14"]}, severity="high", data={"kind": "x"})
        rcpt = kel.make_receipt(actor={"type": "agent", "id": "a"}, resource={"kind": "mcp_tool", "id": "t"},
                                action="tools/call", decision="deny", outcome="blocked", correlation_id="c1",
                                rule_version="p1", record_id="r2", args={"q": 1})
        return kel.new_statement(product="acme", version="1", org="Acme", records=[rec, rcpt])

    def test_random_mutations_never_raise(self):
        rng = random.Random(1203)
        st = self.base()
        self.assertEqual(kel.validate_statement(st), [])
        flagged = 0
        for _ in range(ITER * 2):
            m = mutate_doc(rng, st)
            problems = kel.validate_statement(m)   # must not raise
            self.assertIsInstance(problems, list)
            flagged += bool(problems)
        self.assertGreater(flagged, ITER)

    def test_unknown_and_missing_fields_always_flagged(self):
        rng = random.Random(1204)
        st = self.base()
        for _ in range(ITER):
            m = copy.deepcopy(st)
            target = rng.choice([m, m["producer"], m["subject"], m["records"][0], m["records"][1],
                                 m["records"][0]["actor"], m["records"][1]["resource"]])
            if rng.random() < 0.5:
                target[f"zz_{rng.randint(0, 9)}"] = 1
            else:
                required = [k for k in target if k not in ("scope", "instance", "severity", "data", "name",
                                                           "args_sha256", "correlation_id", "platform")]
                del target[rng.choice(required)]
            self.assertNotEqual(kel.validate_statement(m), [])


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class SignedBundleFuzzTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.keys, True)
        kel.keygen(cls.keys, "acme")
        signers = kel.load_signers(cls.keys)
        cls.trust = kel.TrustStore.load(f"{cls.keys}/{kel.PUBLIC_FILE}")
        rec = kel.make_record("TW-OWN-01", "owners", "fail", rule_version="r1", record_id="r1")
        cls.raw = kel.dumps(kel.sign_bundle(kel.new_statement(product="acme", version="1", org="Acme",
                                                              records=[rec]), signers))
        cls.doc = kel.strict_loads(cls.raw)
        cls.signers = signers

    def test_byte_mutations_are_refused_or_harmless(self):
        rng = random.Random(1205)
        for _ in range(ITER):
            raw = mutate_bytes(rng, self.raw)
            r = kel.verify_bundle(raw, self.trust)    # never raises
            if r.ok:  # only whitespace-like changes may pass, and then the content is identical
                self.assertEqual(kel.strict_loads(raw), self.doc)

    def test_structural_mutations_are_refused(self):
        rng = random.Random(1206)
        for _ in range(ITER // 2):
            m = mutate_doc(rng, self.doc)
            if m == self.doc:
                continue
            self.assertFalse(kel.verify_bundle(json.dumps(m).encode(), self.trust).ok)

    def test_random_documents_never_raise(self):
        rng = random.Random(1207)
        for _ in range(ITER):
            v = rand_value(rng)
            for doc in (v, {"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": v, "signatures": v}):
                self.assertFalse(kel.verify_bundle(json.dumps(doc).encode(), self.trust).ok)

    def test_tlog_verifiers_never_raise(self):
        rng = random.Random(1208)
        sth = tlog.sign_tree_head("fuzz-log", 1, tlog.leaf_hash(b"x"), self.signers, "acme")
        proof = {"format": tlog.INCLUSION_FORMAT, "tlog_version": "0", "leaf_index": 0,
                 "entry": tlog.make_entry("a" * 64, added_at="2026-12-10T00:00:00Z"), "audit_path": [], "sth": sth}
        cons = {"format": tlog.CONSISTENCY_FORMAT, "tlog_version": "0", "old_sth": sth, "new_sth": sth, "path": []}
        self.assertEqual(tlog.verify_consistency_proof(cons, self.trust, "acme"), [])
        for _ in range(ITER // 2):
            for base, fn in ((proof, tlog.verify_inclusion_proof), (cons, tlog.verify_consistency_proof)):
                m = mutate_doc(rng, base)
                res = fn(m, self.trust, "acme")
                self.assertIsInstance(res, list)
                key = "sth" if base is proof else "new_sth"
                if key in m and m[key] != sth:   # any change to a signed head is refused
                    self.assertNotEqual(res, [], m[key])

    def test_merkle_verifiers_on_random_input(self):
        rng = random.Random(1209)
        for _ in range(ITER):
            size = rng.randint(0, 40)
            path = [rng.randbytes(32) for _ in range(rng.randint(0, 8))]
            self.assertFalse(tlog.verify_inclusion(rng.randbytes(32), rng.randint(-2, 45), size, path,
                                                   rng.randbytes(32)))
            self.assertFalse(tlog.verify_consistency(rng.randint(1, 20), rng.randint(21, 40), rng.randbytes(32),
                                                     rng.randbytes(32), path))


class ImporterFuzzTest(unittest.TestCase):
    def test_receipt_importer_never_crashes(self):
        rng = random.Random(1210)
        base = [{"decision_id": "d", "path": "p", "result": True, "timestamp": "2026-12-01T00:00:00Z",
                 "input": {"agent": "a", "tool": "t", "action": "x"}},
                {"timestamp": "2026-12-01T00:00:00Z", "request": {"principal": 'Agent::"a"', "action": 'Action::"b"',
                                                                  "resource": 'Tool::"c"'},
                 "response": {"decision": "Allow"}}]
        for _ in range(ITER):
            entries = [mutate_doc(rng, rng.choice(base)) for _ in range(3)] + [rand_value(rng) or {}]
            entries = [e for e in entries if isinstance(e, dict)]
            recs, skipped = receipts.import_entries(entries)
            if recs:
                st = kel.new_statement(product="fuzz", version="1", org="o", records=recs)
                self.assertEqual(kel.validate_statement(st), [])
        for _ in range(ITER):
            try:
                receipts.parse_entries(mutate_bytes(rng, b'{"a": 1}\n{"b": [2]}\n'))
            except (receipts.ReceiptImportError, UnicodeDecodeError):
                pass

    def test_export_normalizer_only_raises_value_errors(self):
        rng = random.Random(1211)
        doc = {"format": "tallyward-export", "format_version": "0.1", "platform": "entra", "tenant": "t",
               "exported_at": "2026-12-01T00:00:00Z",
               "agents": [{"id": "a", "displayName": "A", "owners": [{"userPrincipalName": "x@y", "accountEnabled": True}],
                           "oauth2PermissionGrants": [{"id": "g", "scope": "User.Read",
                                                       "createdDateTime": "2026-01-01T00:00:00Z"}]}],
               "tools": [{"id": "t", "displayName": "T"}]}
        for _ in range(ITER):
            m = mutate_doc(rng, doc)
            try:
                exports.normalize(m)
            except (ValueError, KeyError, TypeError) as exc:
                # a malformed export must be refused with a message, never crash with something else
                self.assertTrue(str(exc) or isinstance(exc, KeyError))


if __name__ == "__main__":
    unittest.main()
