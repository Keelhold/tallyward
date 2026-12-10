# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Products Tallyward knows how to show. Knowing a product is NOT depending on
it: every product is separate, sold separately and works alone. Tallyward only
reads their KEL bundles. Any other producer with a trusted key is shown too,
under its own name.
"""
from __future__ import annotations

KNOWN = {
    "tallyward": {
        "title": "Tallyward", "hub": True,
        "adds": "AI-BOM, toxic-combinations graph (ghost agents), agent ownership and OAuth hygiene evidence.",
        "typical": ["EU AI Act Art. 11, 14, 15, 26", "ISO/IEC 42001 A.4.2, A.6.2.6", "NIST AI RMF GOVERN 1.6",
                    "OWASP ASI02-ASI07, ASI10"],
        "export": "built in: `tallyward scan --keys <dir>`"},
    "keydue": {
        "title": "Keydue",
        "adds": "Cryptographic inventory and post-quantum readiness of the systems your AI runs on "
                "(CBOM, dated quantum-vulnerable findings).",
        "typical": ["EU AI Act Art. 15 (cybersecurity)", "ISO/IEC 42001 A.6.2.6", "NIST AI RMF MEASURE 2.7"],
        "export": "`keydue kel-export --results results.json --keys <dir>`"},
    "agent-ledger": {
        "title": "agent-ledger",
        "adds": "Tamper-evident timelines of what each agent did, joined across tool calls, cloud and identity logs, "
                "with OWASP ASI detections. Answers 'can you investigate an AI incident?'.",
        "typical": ["EU AI Act Art. 12, 19 (logs)", "ISO/IEC 42001 A.6.2.8", "NIST AI RMF MEASURE 2.4, MANAGE 4.1",
                    "OWASP ASI01-ASI10 detections"],
        "export": "`agent-ledger kel-export <run dir> --keys <dir>`"},
    "ai-vendor-kit": {
        "title": "ai-vendor-kit",
        "adds": "Due-diligence answers and gap lists for third-party AI vendors, from their own disclosures.",
        "typical": ["EU AI Act Art. 26 (deployers)", "ISO/IEC 42001 A.10.3", "NIST AI RMF GOVERN 6.1, MANAGE 3.1",
                    "OWASP ASI04"],
        "export": "`ai-vendor-kit kel-export <answer pack dir> --keys <dir>`"},
}

VIEW_KIND = {
    "aibom_summary": "aibom", "toxic_combination": "toxic", "control_check": "controls",
    "crypto_finding": "crypto", "crypto_summary": "crypto", "agent_timeline": "timelines",
    "agent_detection": "detections", "ledger_integrity": "timelines", "vendor_answer": "vendor_answers",
    "vendor_gaps": "vendor_answers",
}
