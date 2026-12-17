<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Answer cards

`tallyward answers` answers the AI-governance part of a security questionnaire from a `tallyward scan` folder,
one card per question. Each answer says where it came from. The answers are **indicative, not an audit
opinion**. No auditor has accepted them, and they cover only the systems in the exported platform configuration
that was scanned, at the scan date.

A "proved" answer is signed by the answering company's own Tallyward key. It shows what that company's scan
found and that the files were not changed afterwards. It is not an independent check of the company.

The company that runs the scan:

```sh
tallyward scan exports/ --out scan --keys keys/      # keys/ holds the private signing keys: never share it
tallyward answers scan --trust keys/kel-public-keys.json [--questions buyer.csv] [--declared declared.json] \
    [--csv answers.csv] [--md answers.md] [--html answers.html]
```

Someone who receives the answers checks them with the producer's public keys obtained independently (for
example from the company's trust page or a channel other than the one the scan folder came in), never with a
key file shipped inside the scan folder:

```sh
tallyward answers scan --trust /path/to/independently-obtained/kel-public-keys.json --html answers.html
```

With no output option the command writes `<scan-dir>/answers.html`. It exits 1 when the scan folder has a KEL
bundle and `--trust` was given but nothing could be proved (no bundle verifies, the bundle is another
producer's, or a source file or `controls.json` disagrees with it), and 2 on bad input. If the `--trust` file is
inside the scan folder, the outputs and the command say "checked only against keys shipped in the scan folder".

## Statuses

| Status | Mark | When |
|---|---|---|
| proved | filled seal | The answer comes from a signed KEL record for a Tallyward control (`tallyward/tenx/controls.py`). The bundle must be signed by Tallyward's producer (`tallyward`) and verify against the `--trust` keys, and every scan file the bundle names (`aibom.json`, `graph.json`) must have the SHA-256 it signed. If `controls.json` is present it must agree with the signed results; answers are read from the signed records, not from `controls.json`. The card shows the source file, its SHA-256 (first 12 characters on the card, in full in the CSV), the bundle's SHA-256, its producer, signer key ids, `issued_at` and `expires_at`, and the control result that decided it. If the control fails, the answer is proved but it states the gap. |
| declared | hollow ring | A person's answer from `--declared`, shown as "declared by <who> on <date>, not proved", with the key that supplied it. |
| unknown | dotted ring | No evidence and no declaration: the question needs an owner. |

A buyer's question that was mapped to a bank question by keywords is never shown as plain "proved". Its status
is "proved for matched question, confirm mapping", and the card shows the bank question that was actually
answered (see below).

If anything in the list for "proved" fails, nothing is proved. Every card then falls back to declared or
unknown and says why. Examples: no bundle, no `--trust`, no bundle verifies, a bundle signed by another
producer (even one the trust file trusts), or a source file or `controls.json` that disagrees with it. A proved
answer takes precedence over a declared one, and the card notes that a declaration exists.

The producer name is written by whoever holds the signing key, so this check only separates producers whose
keys you already trust. Put in `--trust` only keys you obtained from the company itself.

### Which bundle is used

Every `*.kel.json` file in `<scan-dir>/bundles/` is checked. A bundle is used only if it verifies, is signed by
Tallyward's producer, its file resolves inside `bundles/` (a symbolic link pointing elsewhere is refused) and its
file name is `<signed bundle_id>.kel.json`. Of those, the one with the newest signed `issued_at` is used.
`evidence-chain.json` and file name order are not used to choose. Without `--trust` nothing is checked; the
bundle shown is then for information only.

### What the wording says

Generated wording never says "yes" or "compliant". Each signed record is described in words no broader than the
control: "<control> at the scan date: <what the control checks>", or "Gap: <control> at the scan date: ...",
followed by the record's own signed summary and, when the record has one, its `data.scope_note` (for example,
TW-LOG-01 says it is not a logging-capability check). Some bank questions add a sentence on what the controls do
not show (`scope`). Questions about a process (finding orphaned agents, revoking unused grants, reviewing access)
are marked `process`: a single scan cannot show a process, so their outcome is "snapshot at the scan date; no
process shown", never "no gap found". Other passing answers say "no gap found at the scan date". Declared
answers are shown as the person wrote them, with the "not proved" label.

## The question bank

`tallyward/tenx/answer_bank.json` holds 26 questions in Tallyward's own wording. Each one lists:

- `controls`: Tallyward control ids whose signed results can answer it. Questions with none, such as incident
  plans or log retention, always come out unknown unless declared.
- `findings`: finding types from other Tallyward commands, such as the prompt-injection probes, that would be
  evidence. A scan folder does not contain them, so they never prove an answer here. The card names them.
- `frameworks`: requirement ids that already exist in the mapping packs (`tallyward/mappings/pack-*.yaml`),
  written as `<pack id>:<requirement id>`. A tag shows the topic. It is not a coverage claim. Coverage is in
  the packs and the readiness report. No SIG, CAIQ or other questionnaire item ids are used.
- `facts`: extra figures read from the hash-checked `aibom.json` (asset counts, model providers, MCP servers).
- `scope` (optional): a sentence added to a proved answer about what its controls do not show.
- `process` (optional): `true` for questions about a process.

The HTML report's framework links jump to one section per pack, using plain anchors and no script.

## Matching a buyer's questionnaire

`--questions` takes a CSV with the columns `id` and `question`, matched ignoring case and surrounding spaces.
Other columns are kept with their own names and order. The delimiter is a comma or a semicolon, detected from the
header line (comma when it cannot tell). The file may be at most 5 MB and 2000 question rows, must be UTF-8 and
must not repeat a column name.

Each row is mapped to one bank question, in this order:

1. **Confirmed**: an optional `bank_id` column names the bank question (for example `AIG-02`). An unknown id is
   an error.
2. **Exact**: the row's question has the same words as a bank question.
3. **Keyword**: otherwise, keyword rules pick a bank question. Such a match is a guess: a proved answer is shown
   as "proved for matched question, confirm mapping", next to the bank question it answers.

The keyword rules:

1. The question is lower-cased (after NFKC normalization) and split into words on anything that is not a
   letter or digit, so "third-party" becomes "third party".
2. A question containing a word on the bank's `stop` list (such as login, sign in, MFA, SSO, encryption,
   ownership, employees, support agents, subprocessors, mTLS) matches nothing: those topics are outside what the
   bank answers.
3. Each bank question has keyword groups. A group matches when every term in it is found. Terms match whole
   words only, never prefixes ("log" does not match "login"). A term lists the accepted word forms separated by
   `|` ("log|logs|logged|logging"). A term with spaces is a phrase whose words must be next to each other. An
   `@alias` such as `@ai` matches when any of its listed terms does. `@ai` does not contain the bare word
   "agent", so "support agents" or "agents" alone are not AI. Every group needs at least two words.
4. A match scores the number of words matched, with an alias counting as one. The highest score wins. A tie
   goes to the question listed first in the bank. Rows that match nothing come out unknown.

The `matched_question` column shows the bank id, the bank question's text and how it was matched (the keywords
that matched, "same question text" or "confirmed by the bank_id column"), so every mapping can be checked by
hand.

Declared answers may be keyed by the buyer's row id, or by the bank id. A bank-id declaration is applied to a
buyer's row only when the row is that bank question by an exact or confirmed mapping, never through a keyword
match. A declaration keyed by the row id is not applied when that id is also a bank id and the row is not
confirmed as that bank question. The card says which key supplied a declaration, and why one was not applied.

## Outputs

- **CSV**: the buyer's columns in their order, then `answer, status, evidence, source_sha256, bundle_sha256,
  signed_by, matched_question`. A column the buyer already has, such as an empty `answer` column in any case, is
  filled in place. For proved rows `signed_by` gives the producer, signer key ids, the bundle's `issued_at` and
  `expires_at`, the note "verify with keys obtained independently, not the copy in the scan folder" and the
  verify command. The file is UTF-8 with a byte-order mark. Any cell that starts with `=`, `+`, `-`, `@`, a tab
  or a carriage return gets a leading `'`, so a spreadsheet does not run it as a formula.
- **HTML**: one file with inline CSS only, no scripts and no external resources. It sets the CSP
  `default-src 'none'; style-src 'unsafe-inline'` and HTML-escapes every value. It shows three columns
  (proved, declared, unknown) with counts, the signer note, and a footer with the bundle hash. The footer is
  fixed to the bottom of the window, so browsers that repeat fixed elements when printing put it on every page.
- **Markdown**: the same content, grouped by status. Values are escaped (`[ ] ( ) ! * _ ~ |`, backticks,
  backslash, `<` and `&`; line breaks become spaces), so a value cannot add a link, an image or HTML.

Output paths that are symbolic links are refused. The verify command in the outputs quotes the bundle path for
the shell and uses the placeholder `INDEPENDENTLY-OBTAINED-kel-public-keys.json` for the trust keys:

```sh
python -m tallyward.kel.core bundles/<bundle_id>.kel.json --trust INDEPENDENTLY-OBTAINED-kel-public-keys.json --evidence evidence/
```

Tests: `tests/test_answers.py`.
