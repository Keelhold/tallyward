# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Invictra
"""Text the customer reads is in American spelling. This reads every string the package can print
(any string literal with a space in it, docstrings left out) and fails on a British form.
Identifiers such as "licence-audit-log" have no space and are contracts, so they are not read.
The KEL test vectors are fixed data and are left alone."""
import ast
import pathlib
import re
import unittest

PACKAGE = pathlib.Path(__file__).resolve().parent.parent / "tallyward"
BRITISH = re.compile(
    r"\b(organis\w+|licence[sd]?|colour\w*|behaviour\w*|authoris\w+|recognis\w+|centre[sd]?|whilst|cancell(?:ed|ing)|"
    r"judgement|artefacts?|catalogue[sd]?|programme[sd]?|normalis\w+|initialis\w+|sanitis\w+|summaris\w+|minimis\w+|"
    r"optimis\w+|prioritis\w+|favour\w*|defences?|fulfil|enrol|labelled|modelling|travelled|analyse[sd]?)\b", re.I)


def printed_strings(tree):
    owners = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, owners) and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs and " " in node.value:
            yield node


def british(source):
    return [(node.lineno, m.group(0)) for node in printed_strings(ast.parse(source)) for m in BRITISH.finditer(node.value)]


class UsSpelling(unittest.TestCase):
    def test_the_check_sees_what_it_should(self):
        self.assertEqual(british('print("outside the organisation")'), [(1, "organisation")])
        self.assertEqual(british('"""Our organisation."""\nx = "licence-audit-log"\nprint("the organization")'), [])

    def test_no_british_spelling_in_printed_text(self):
        found = []
        for path in sorted(PACKAGE.rglob("*.py")):
            if "vectors" in path.parts:
                continue
            found += [f"{path.relative_to(PACKAGE.parent).as_posix()}:{line}: {word}" for line, word in british(path.read_text(encoding="utf8"))]
        self.assertEqual(found, [], "British spelling in text the customer reads:\n" + "\n".join(found))


if __name__ == "__main__":
    unittest.main()
