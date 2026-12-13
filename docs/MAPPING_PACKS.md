<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Mapping packs

A mapping pack lists an outside framework's requirements and, for each one, the Tallyward checks that verify it
and how much they verify. Packs claim only what a check actually tests. A requirement no check verifies is listed
as `not-covered`, not left out, so a reviewer can see the gaps.

| Pack | File | Source read | Status of ids |
|---|---|---|---|
| AIUC-1 | [`pack-aiuc-1.yaml`](../tallyward/mappings/pack-aiuc-1.yaml) | standard.aiuc-1.com domain pages A to E, read 2026-12-10 (site last updated 2026-10-15) | ids and titles confirmed; full requirement text not reviewed; domain F (Society) not included |
| EU AI Act logging and human oversight (Art. 12, 14, 19, 26(5)-(6)) | [`pack-eu-ai-act-logging.yaml`](../tallyward/mappings/pack-eu-ai-act-logging.yaml) | Regulation (EU) 2024/1689 as published in the OJ; paragraphs read 2026-12-10; Regulation (EU) 2026/1744 checked 2026-12-10 | paragraph numbers confirmed; titles are paraphrases; 2026/1744 does not amend these articles, it moves their application dates |
| AICPA TQA section 9561 (notes) | [`pack-aicpa-tqa-9561.yaml`](../tallyward/mappings/pack-aicpa-tqa-9561.yaml) | AICPA listing (title, date 2026-09-11, scope) and a secondary summary; the PDF was not read | every entry `verified: false`, "unverified against published text"; topic keys, not question numbers |

## Coverage levels

- `full`: a check verifies the requirement as written, for the systems Tallyward sees. No pack entry uses it yet.
- `partial`: a check verifies a necessary part; the rest needs other evidence.
- `evidence-only`: Tallyward output (inventory, probe results, signed KEL bundles) helps a reviewer, but no
  pass/fail check verifies the requirement.
- `not-covered`: no Tallyward check verifies it.

`checks` names Tallyward control ids (`TW-*`) or finding types (keys of
[`controls.yaml`](../tallyward/mappings/controls.yaml)). Every link from a requirement to a check is the maintainers'
judgment (`basis: judgment`); no framework owner has reviewed these packs.

## What the EU AI Act pack does and does not claim

- Art. 12(1) (logging capability) and Art. 26(6) (deployers keep logs): `partial`. The Amazon Bedrock checks verify
  that invocation logging and CloudTrail data events are switched on. They do not check other platforms, what the
  logs contain, or how long they are kept.
- Art. 19(1) and 26(6) retention (at least six months): not checked anywhere. Logging switched on is a
  precondition, not retention.
- `TW-LOG-01` is never mapped to these articles. It only sees that activity appears in an export, which is not a
  logging capability (see `LOG_NOTE` in [`openscan/checks.py`](../tallyward/openscan/checks.py)).
- Art. 14 (human oversight): `evidence-only` for 14(1) (an active named owner per agent, `TW-OWN-01`) and 14(4)
  (`SKILL_SILENT_TOOL_CALL` flags instructions to act without telling the user); override, stop and the other
  14(4) points are not checked. 14(2), 14(3) and 14(5) are `not-covered`.
- The articles apply only to high-risk AI systems. A pack does not decide whether a system is in scope.
- Application dates: Regulation (EU) 2026/1744 (Digital Omnibus on AI) replaced Art. 113(c). Chapter III,
  Sections 1 to 3, which hold Art. 12, 14, 19 and 26, apply from 2 December 2027 for stand-alone high-risk
  systems (Art. 6(2), Annex III) and from 2 August 2028 for product-embedded ones (Art. 6(1), Annex I).

## Using a pack

```python
from tallyward.tenx import packs

aiuc = packs.load_pack("aiuc-1")
packs.summary(aiuc)               # counts per coverage level and how many ids are unverified
packs.coverage_for("TW-OWN-01")   # which pack requirements a check contributes to
packs.validate_pack(aiuc)         # [] when every check exists and every entry has coverage and a reason
```

`tests/test_mapping_packs.py` checks that every pack loads, every named check exists, every entry has a coverage
level and a reason, unverified ids carry the note, and the EU pack never maps `TW-LOG-01` to the logging articles.

## Before relying on a pack in an audit

1. AIUC-1: read the full text and control activities of each `partial` and `evidence-only` requirement.
2. AICPA TQA 9561: read the PDF, replace the topic keys with the question numbers and set `verified: true` only
   for entries that match.
3. EU AI Act: check for amendments to Art. 12, 14, 19 and 26 after Regulation (EU) 2026/1744 (checked
   2026-12-10: it does not amend them).

## Regulatory dates referenced

Checked at the primary source on 2026-12-10. Tallyward maps no checks to the Colorado or model-risk texts; they
are listed so that dates quoted in reports and docs stay current.

| Instrument | What changed | Date | Primary source |
|---|---|---|---|
| EU AI Act, Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744 of 8 July 2026 (Digital Omnibus on AI; OJ L 24.7.2026, in force 27.7.2026) | Art. 113(c) replaced: high-risk obligations (Chapter III, Sections 1-3) | 2 December 2027 (Annex III, stand-alone); 2 August 2028 (Annex I, product-embedded) | http://data.europa.eu/eli/reg/2026/1744/oj (text read at http://publications.europa.eu/resource/celex/32026R1744) |
| Colorado SB 26-189, "Automated Decision-Making Technology" (signed 14 May 2026, Session Laws ch. 131) | Repeals and reenacts C.R.S. title 6, article 1, part 17, which SB 24-205 had created | Takes effect 1 January 2027 (a few listed subsections on passage); applies to consequential decisions made on or after 1 January 2027 | https://leg.colorado.gov/bills/sb26-189 |
| Federal Reserve SR 26-2, "Revised Guidance on Model Risk Management" (17 April 2026, issued with the FDIC and OCC) | Supersedes SR 11-7 and SR 21-8 | Issued 17 April 2026; no separate effective date stated on the letter (unverified) | https://www.federalreserve.gov/supervisionreg/srletters/sr2602.htm |
| OCC Bulletin 2026-13, "Model Risk Management: Revised Guidance" (17 April 2026) | Rescinds OCC Bulletins 2011-12, 1997-24 and 2021-19 and the Comptroller's Handbook booklet "Model Risk Management" | Issued 17 April 2026; no separate effective date stated (unverified) | https://www.occ.gov/news-issuances/bulletins/2026/bulletin-2026-13.html |

