# StandardProof — Two-Registry RFC Status Attestation

A GenLayer Intelligent Contract that attests an IETF RFC's
registry standing from both canonical sources — the RFC Editor
info page and an independent IETF mirror (ietf.org) — with deterministic
number-containment proof and a re-verification lifecycle that
detects reclassification.

## Live deployment (StudioNet)

- Contract: `0x065c1eFA3A335f60ee4ADf34d64235070D332AE2`
- Explorer: https://explorer-studio.genlayer.com/address/0x065c1eFA3A335f60ee4ADf34d64235070D332AE2
- Deploy tx: `0x61ed26067c1a4134f53cce3ed4d4229a136a36db3b2d83bc2899c5f85e96b3c5`

## Why

Implementers cite RFCs as authority, but an RFC number alone says
nothing about its standing: the same series holds Internet
Standards, Proposed Standards, Informational notes, experiments
and Historic documents that must not be implemented. Registry
states also change — documents are obsoleted or reclassified.
StandardProof binds an RFC number to both canonical registries
and stores the consensus category on-chain, so a citation can be
checked against a record, not memory.

## Mechanism

1. **Register.** `register_standard(rfc_number, title, editor_url,
   tracker_url)` validates in code that the number is digits only
   and that the two URLs are on **different hosts**, so
   corroboration cannot come from one registry twice.
2. **Verify.** `verify_standard(id)` renders both pages
   (`gl.nondet.web.render`, text mode). Two independent facts:
   - **Deterministic containment:** the RFC number must literally
     appear in each rendered page — computed in contract code on
     every validator's own render.
   - **Consensus reading:** validators extract enum-only facts
     (`gl.nondet.exec_prompt`): the document category each source
     states (standards_track / informational / experimental /
     best_current_practice / historic) and whether it obsoletes
     earlier RFCs. Canonicalized and matched exactly
     (`gl.eq_principle.strict_eq`); no free text enters consensus.
3. **Deterministic verdict.** Both categories equal and known +
   number contained in both pages → `CONFIRMED` with that
   category; categories disagree → `CONFLICTED`;
   unreadable/missing → `UNVERIFIED`.
4. **Re-verify.** Anyone may `reverify_standard(id)` on a
   confirmed record: if both sources now agree on a different
   category, it flips to `STATUS_CHANGED` instead of letting an
   old attestation keep vouching for a dead standard.

## Live seed

Standard `0`: RFC 9110 "HTTP Semantics", checked against
https://www.rfc-editor.org/info/rfc9110 and
https://www.ietf.org/rfc/rfc9110.txt — read it back with
`get_standard("0")`.

## Calling it

Write: `register_standard`, `verify_standard`, `reverify_standard`.
View: `get_standard(id)`, `get_standard_count()`,
`list_standards(offset, limit)`, `get_check_count()`,
`get_standard_checks(id)`. Ids are strings.

## Notes

StudioNet only; no mainnet funds move.
