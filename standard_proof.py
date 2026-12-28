# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from genlayer import *


@allow_storage
@dataclass
class StandardRecord:
    registrant: str
    rfc_number: str          # digits only, validated in code
    title: str
    editor_url: str          # RFC Editor info page
    tracker_url: str         # second registry/mirror, e.g. ietf.org (different host)
    status: str              # REGISTERED / CONFIRMED / CONFLICTED /
                             # UNVERIFIED / STATUS_CHANGED
    category: str            # standards_track / informational /
                             # experimental / best_current_practice /
                             # historic / unknown
    editor_category: str
    tracker_category: str
    obsoletes_prior: str     # yes / no / unknown
    number_in_editor: str    # YES / NO (deterministic containment)
    number_in_tracker: str   # YES / NO (deterministic containment)
    registered_at: u256
    verified_at: u256
    last_checked_at: u256
    check_count: u256


@allow_storage
@dataclass
class StandardCheck:
    standard_id: str
    checker: str
    kind: str                # VERIFY / REVERIFY
    editor_category: str
    tracker_category: str
    obsoletes_prior: str
    number_in_editor: str
    number_in_tracker: str
    result: str
    checked_at: u256


class StandardProof(gl.Contract):
    """
    StandardProof — IETF RFC status attestation from the two
    canonical registries, with status-change detection.

    WHY. Implementers cite RFCs as authority, but an RFC number
    alone says nothing about its standing: the same series holds
    Internet Standards, Proposed Standards, Informational notes,
    experiments and Historic documents that must not be
    implemented. "RFC 9110 is the HTTP semantics standard" is a
    claim about a registry state, and registry states change —
    documents are obsoleted, reclassified Historic, or moved to
    Best Current Practice. StandardProof binds an RFC number to
    both canonical sources — the RFC Editor info page and an
    independent IETF mirror of the document (ietf.org) — and stores the consensus category so
    a citation can be checked against a record, not memory.

    MECHANISM. (1) REGISTER (rfc_number, title, editor_url,
    tracker_url): the number must be digits only (validated in
    code) and the two URLs must be on different hosts, enforced
    deterministically, so corroboration cannot come from one
    registry twice. (2) VERIFY, one consensus round: validators
    render both pages. Deterministic fact: the RFC number
    literally appears in each render, computed in code on every
    validator's own render. Consensus fact: enum-only LLM
    extraction of the document category each source states
    (standards_track / informational / experimental /
    best_current_practice / historic) and whether the document
    obsoletes earlier RFCs — canonicalized and matched exactly
    under strict_eq, no free text in consensus. (3) DETERMINISTIC
    VERDICT: both categories equal and known and the number is
    contained in both pages -> CONFIRMED with that category.
    Categories disagree -> CONFLICTED. Either unreadable or the
    number missing -> UNVERIFIED. (4) RE-VERIFY: anyone may
    re-run the round on a CONFIRMED record; if both sources now
    agree on a different category (e.g. reclassified Historic),
    the record flips to STATUS_CHANGED instead of letting an old
    attestation keep vouching for a dead standard. Every round
    is appended to a public per-standard check log.

    DIFFERS FROM EARLIER CONTRACTS: FactAnchor snapshots facts,
    CrossCheck corroborates claims, QuoteAttest proves a quote,
    EventVerify resolves outcomes, PriceGuard computes price
    deviation, GrantGate scores milestones, SiteClaim binds a
    wallet to a host, ReleaseProof attests a software version,
    RecallGuard tracks an active recall, LicenseProof attests a
    license family. StandardProof's subject is the standing of a
    standards document in its two canonical registries: its
    identifier is a bare RFC number validated in code, its proof
    is number containment in both registries plus an agreed
    category enum, and its lifecycle exists to catch a standard
    being reclassified after implementers cited it.
    """

    standards: TreeMap[str, StandardRecord]
    standard_ids: DynArray[str]
    standard_count: u256
    checks: TreeMap[str, StandardCheck]
    check_count_total: u256
    check_index_lists: TreeMap[str, str]

    def __init__(self):
        self.standard_count = u256(0)
        self.check_count_total = u256(0)

    def _now(self) -> int:
        try:
            raw = gl.message_raw.get("datetime")
            if raw:
                dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp())
        except Exception:
            pass
        return int(time.time())

    def _validate_url(self, url: str) -> str:
        cleaned = url.strip()
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            raise Exception("URL must start with http:// or https://")
        if len(cleaned) > 512:
            raise Exception("URL must be at most 512 characters")
        return cleaned

    def _host_of(self, url: str) -> str:
        rest = url.split("://", 1)[1] if "://" in url else url
        host = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host = host.split("@")[-1].split(":")[0].strip().lower()
        if host.startswith("www."):
            host = host[4:]
        return host

    def _normalize(self, text: str) -> str:
        out = []
        for ch in str(text).lower():
            if ch.isalnum():
                out.append(ch)
        return "".join(out)

    def _canon_category(self, value) -> str:
        v = str(value).strip().lower()
        if v not in (
            "standards_track", "informational", "experimental",
            "best_current_practice", "historic", "unknown",
        ):
            return "unknown"
        return v

    def _canon_yesno(self, value) -> str:
        v = str(value).strip().lower()
        return v if v in ("yes", "no") else "unknown"

    def _run_check(self, rec: StandardRecord) -> dict:
        rfc_number = rec.rfc_number
        title = rec.title
        editor_url = rec.editor_url
        tracker_url = rec.tracker_url

        def run_check() -> str:
            editor_page = str(
                gl.nondet.web.render(editor_url, mode="text")
            )[:6000]
            tracker_page = str(
                gl.nondet.web.render(tracker_url, mode="text")
            )[:6000]
            number_in_editor = rfc_number in self._normalize(editor_page)
            number_in_tracker = rfc_number in self._normalize(tracker_page)
            task = f"""
You are reading the registry status of an IETF RFC document from
two sources. Use ONLY the page content below; never guess from
prior knowledge about this RFC.

RFC number: {rfc_number}
Title: {title}

RFC Editor page content:
{editor_page}

Second registry/mirror page content:
{tracker_page}

For each page, identify the document category it states for this
RFC: "standards_track" (Internet Standards Track, including
Proposed Standard / Internet Standard / STD), "informational",
"experimental", "best_current_practice" (BCP), or "historic".
Also decide whether the document obsoletes one or more earlier
RFCs ("yes" only if a page lists obsoleted RFC numbers).
Use "unknown" when a page has too little relevant content.

Respond in JSON:
{{
    "editor_category": str,  // "standards_track", "informational",
                             // "experimental",
                             // "best_current_practice", "historic",
                             // "unknown"
    "tracker_category": str, // same enum as editor_category
    "obsoletes_prior": str   // "yes", "no", "unknown"
}}
It is mandatory that you respond only using the JSON format above,
nothing else. Your output must be only JSON without any formatting
prefix or suffix, perfectly parsable by a JSON parser.
            """
            result = gl.nondet.exec_prompt(task).replace("```json", "").replace("```", "")
            parsed = json.loads(result)
            return json.dumps(
                {
                    "editor_category": self._canon_category(parsed.get("editor_category", "unknown")),
                    "tracker_category": self._canon_category(parsed.get("tracker_category", "unknown")),
                    "obsoletes_prior": self._canon_yesno(parsed.get("obsoletes_prior", "unknown")),
                    "number_in_editor": "YES" if number_in_editor else "NO",
                    "number_in_tracker": "YES" if number_in_tracker else "NO",
                },
                sort_keys=True,
            )

        checked = json.loads(gl.eq_principle.strict_eq(run_check))
        return {
            "editor_category": self._canon_category(checked.get("editor_category", "unknown")),
            "tracker_category": self._canon_category(checked.get("tracker_category", "unknown")),
            "obsoletes_prior": self._canon_yesno(checked.get("obsoletes_prior", "unknown")),
            "number_in_editor": "YES" if str(checked.get("number_in_editor", "NO")).strip().upper() == "YES" else "NO",
            "number_in_tracker": "YES" if str(checked.get("number_in_tracker", "NO")).strip().upper() == "YES" else "NO",
        }

    def _record_check(self, standard_id, kind, check, result):
        index = str(int(self.check_count_total))
        self.checks[index] = StandardCheck(
            standard_id=standard_id,
            checker=str(gl.message.sender_address),
            kind=kind,
            editor_category=check["editor_category"],
            tracker_category=check["tracker_category"],
            obsoletes_prior=check["obsoletes_prior"],
            number_in_editor=check["number_in_editor"],
            number_in_tracker=check["number_in_tracker"],
            result=result,
            checked_at=u256(self._now()),
        )
        self.check_count_total = u256(int(self.check_count_total) + 1)
        if standard_id in self.check_index_lists and self.check_index_lists[standard_id]:
            self.check_index_lists[standard_id] = self.check_index_lists[standard_id] + "," + index
        else:
            self.check_index_lists[standard_id] = index

    def _apply_check(self, rec: StandardRecord, check: dict) -> None:
        rec.editor_category = check["editor_category"]
        rec.tracker_category = check["tracker_category"]
        rec.obsoletes_prior = check["obsoletes_prior"]
        rec.number_in_editor = check["number_in_editor"]
        rec.number_in_tracker = check["number_in_tracker"]
        rec.last_checked_at = u256(self._now())
        rec.check_count = u256(int(rec.check_count) + 1)

    @gl.public.write
    def register_standard(
        self,
        rfc_number: str,
        title: str,
        editor_url: str,
        tracker_url: str,
    ) -> None:
        clean_number = rfc_number.strip()
        if not clean_number.isdigit() or len(clean_number) > 6:
            raise Exception("RFC number must be 1..6 digits")
        if int(clean_number) < 1:
            raise Exception("RFC number must be at least 1")
        clean_title = title.strip()
        if len(clean_title) < 2 or len(clean_title) > 160:
            raise Exception("Title must be 2..160 characters")
        clean_editor = self._validate_url(editor_url)
        clean_tracker = self._validate_url(tracker_url)
        if self._host_of(clean_editor) == self._host_of(clean_tracker):
            raise Exception("Editor and tracker URLs must be on different hosts")
        standard_id = str(int(self.standard_count))
        self.standard_count = u256(int(self.standard_count) + 1)
        self.standards[standard_id] = StandardRecord(
            registrant=str(gl.message.sender_address),
            rfc_number=clean_number,
            title=clean_title,
            editor_url=clean_editor,
            tracker_url=clean_tracker,
            status="REGISTERED",
            category="unknown",
            editor_category="unknown",
            tracker_category="unknown",
            obsoletes_prior="unknown",
            number_in_editor="NO",
            number_in_tracker="NO",
            registered_at=u256(self._now()),
            verified_at=u256(0),
            last_checked_at=u256(0),
            check_count=u256(0),
        )
        self.standard_ids.append(standard_id)

    @gl.public.write
    def verify_standard(self, standard_id: str) -> None:
        clean_id = standard_id.strip()
        if clean_id not in self.standards:
            raise Exception("Standard not found")
        rec = self.standards[clean_id]
        if rec.status != "REGISTERED":
            raise Exception("Only a REGISTERED standard can be verified")
        check = self._run_check(rec)
        self._apply_check(rec, check)
        rec.verified_at = u256(self._now())
        ec = check["editor_category"]
        tc = check["tracker_category"]
        number_both = check["number_in_editor"] == "YES" and check["number_in_tracker"] == "YES"
        if ec == "unknown" or tc == "unknown" or not number_both:
            rec.status = "UNVERIFIED"
        elif ec == tc:
            rec.status = "CONFIRMED"
            rec.category = ec
        else:
            rec.status = "CONFLICTED"
        self.standards[clean_id] = rec
        self._record_check(clean_id, "VERIFY", check, rec.status)

    @gl.public.write
    def reverify_standard(self, standard_id: str) -> None:
        clean_id = standard_id.strip()
        if clean_id not in self.standards:
            raise Exception("Standard not found")
        rec = self.standards[clean_id]
        if rec.status != "CONFIRMED":
            raise Exception("Only a CONFIRMED standard can be re-verified")
        check = self._run_check(rec)
        self._apply_check(rec, check)
        ec = check["editor_category"]
        tc = check["tracker_category"]
        if ec != "unknown" and ec == tc and ec != rec.category:
            rec.status = "STATUS_CHANGED"
            rec.category = ec
        self.standards[clean_id] = rec
        self._record_check(clean_id, "REVERIFY", check, rec.status)

    def _standard_dict(self, standard_id: str, r: StandardRecord) -> dict:
        return {
            "standard_id": standard_id,
            "registrant": r.registrant,
            "rfc_number": r.rfc_number,
            "title": r.title,
            "editor_url": r.editor_url,
            "tracker_url": r.tracker_url,
            "status": r.status,
            "category": r.category,
            "editor_category": r.editor_category,
            "tracker_category": r.tracker_category,
            "obsoletes_prior": r.obsoletes_prior,
            "number_in_editor": r.number_in_editor,
            "number_in_tracker": r.number_in_tracker,
            "registered_at": int(r.registered_at),
            "verified_at": int(r.verified_at),
            "last_checked_at": int(r.last_checked_at),
            "check_count": int(r.check_count),
        }

    @gl.public.view
    def get_standard(self, standard_id: str) -> dict:
        if standard_id not in self.standards:
            raise Exception("Standard not found")
        return self._standard_dict(standard_id, self.standards[standard_id])

    @gl.public.view
    def get_standard_count(self) -> int:
        return int(self.standard_count)

    @gl.public.view
    def list_standards(self, offset: str, limit: str) -> dict:
        try:
            off = int(offset)
            lim = int(limit)
        except Exception:
            raise Exception("offset and limit must be integers")
        if off < 0:
            raise Exception("offset must be >= 0")
        lim = max(1, min(100, lim))
        total = int(self.standard_count)
        entries = []
        for i in range(off, min(off + lim, total)):
            sid = self.standard_ids[i]
            r = self.standards[sid]
            entries.append({
                "standard_id": sid,
                "rfc_number": r.rfc_number,
                "title": r.title,
                "status": r.status,
                "category": r.category,
                "obsoletes_prior": r.obsoletes_prior,
                "last_checked_at": int(r.last_checked_at),
            })
        return {"total": total, "offset": off, "limit": lim,
                "returned": len(entries), "entries": entries}

    @gl.public.view
    def get_check_count(self) -> int:
        return int(self.check_count_total)

    @gl.public.view
    def get_standard_checks(self, standard_id: str) -> dict:
        if standard_id in self.check_index_lists and self.check_index_lists[standard_id]:
            indices = self.check_index_lists[standard_id].split(",")
        else:
            indices = []
        entries = []
        for idx in indices:
            c = self.checks[idx]
            entries.append({
                "index": int(idx),
                "checker": c.checker,
                "kind": c.kind,
                "editor_category": c.editor_category,
                "tracker_category": c.tracker_category,
                "obsoletes_prior": c.obsoletes_prior,
                "number_in_editor": c.number_in_editor,
                "number_in_tracker": c.number_in_tracker,
                "result": c.result,
                "checked_at": int(c.checked_at),
            })
        return {"standard_id": standard_id, "total": len(entries), "entries": entries}
