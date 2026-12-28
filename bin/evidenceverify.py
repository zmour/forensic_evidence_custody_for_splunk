#!/usr/bin/env python3
"""| evidenceverify                      -> checks the whole ledger hash chain
   | evidenceverify case_id=<id>         -> re-runs the latest pack of the case and compares hashes
   | evidenceverify pack_id=<id>         -> same, for one pack
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch, validators  # noqa: E402

import evidence_lib as ev  # noqa: E402
import evidence_splunk as es  # noqa: E402

PACK_ID = r"^[0-9a-f]{16}$"


def chain_rows(records):
    prev = ev.GENESIS
    for r in records:
        mjson = r.get("manifest", "")
        try:
            m = json.loads(mjson)
        except ValueError:
            m = {}
        manifest_ok = ev.sha256_hex(mjson) == r.get("manifest_sha256")
        fields_ok = all(str(m.get(k)) == str(r.get(k)) for k in ("case_id", "pack_sha256", "row_count", "user"))
        link_ok = m.get("prev_manifest_sha256") == prev
        problems = [p for p, ok in (("manifest modified", manifest_ok), ("displayed fields modified", fields_ok),
                                    ("chain link broken", link_ok)) if not ok]
        yield {
            "_time": r.get("created_epoch"),
            "pack_id": r.get("pack_id"),
            "case_id": r.get("case_id"),
            "user": r.get("user"),
            "row_count": r.get("row_count"),
            "manifest_sha256": r.get("manifest_sha256"),
            "status": "INTACT" if not problems else "TAMPERED",
            "problems": "; ".join(problems),
        }
        prev = r.get("manifest_sha256")


@Configuration(type="reporting")
class EvidenceVerifyCommand(GeneratingCommand):
    case_id = Option(require=False, validate=validators.Match("case_id", es.CASE_ID.pattern))
    pack_id = Option(require=False, validate=validators.Match("pack_id", PACK_ID))

    def generate(self):
        log = es.audit_logger()
        info = self._metadata.searchinfo
        data = es.ledger(info)
        records = list(es.ledger_records(data))

        if not self.case_id and not self.pack_id:
            yield from chain_rows(records)
            log.info('action=verify_chain user="%s" packs=%d', info.username, len(records))
            return

        key, value = ("pack_id", self.pack_id) if self.pack_id else ("case_id", self.case_id)
        matches = [r for r in records if r.get(key) == value]
        if not matches:
            self.error_exit(ValueError(value), "no evidence pack found for %s=%s" % (key, value))
            return
        record = matches[-1]
        m = json.loads(record["manifest"])
        integrity = next(row for row in chain_rows(records) if row["pack_id"] == record["pack_id"])
        try:
            rows, _, _ = es.run_search(
                self.service, m["search"], m["earliest_epoch"] or "0", m["latest_epoch"] or "now",
                max(int(m["row_count"]) * 2, 1000),
            )
            recomputed = ev.pack_hash(ev.row_hash(r) for r in rows)
            count_now = len(rows)
        except Exception as exc:
            recomputed, count_now = "error: %s" % exc, -1

        if integrity["status"] != "INTACT":
            status = "TAMPERED_LEDGER"
        elif recomputed == m["pack_sha256"]:
            status = "VERIFIED"
        elif count_now > int(m["row_count"]):
            status = "CHANGED_MORE_ROWS"
        elif 0 <= count_now < int(m["row_count"]):
            status = "CHANGED_FEWER_ROWS"
        else:
            status = "CHANGED_CONTENT"
        log.info('action=verify_pack pack_id=%s case_id="%s" user="%s" status=%s', record["pack_id"],
                 m["case_id"], info.username, status)
        yield {
            "_time": record.get("created_epoch"),
            "pack_id": record["pack_id"],
            "case_id": m["case_id"],
            "created_by": m["user"],
            "created_utc": m["created_utc"],
            "status": status,
            "rows_sealed": m["row_count"],
            "rows_now": count_now,
            "pack_sha256_sealed": m["pack_sha256"],
            "pack_sha256_now": recomputed,
            "ledger_integrity": integrity["status"],
            "ledger_problems": integrity["problems"],
            "tsa_status": record.get("tsa_status", ""),
            "search": m["search"],
        }


dispatch(EvidenceVerifyCommand, sys.argv, sys.stdin, sys.stdout, __name__)
