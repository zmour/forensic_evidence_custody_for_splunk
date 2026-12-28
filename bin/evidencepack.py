#!/usr/bin/env python3
"""| evidencepack case_id=<id> search="<spl>" [earliest=] [latest=] [reason=] [max_rows=] [timestamp=]

Runs the search, hashes every result row (SHA-256), seals the result set into a
chained manifest stored in the evidence_ledger KV store, optionally timestamps it
with an RFC 3161 Time-Stamping Authority, and returns the rows with their hashes.
"""
import datetime
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch, validators  # noqa: E402

import evidence_lib as ev  # noqa: E402
import evidence_splunk as es  # noqa: E402


@Configuration(type="reporting")
class EvidencePackCommand(GeneratingCommand):
    case_id = Option(require=True, validate=validators.Match("case_id", es.CASE_ID.pattern))
    search = Option(require=True)
    earliest = Option(require=False, default="-24h")
    latest = Option(require=False, default="now")
    reason = Option(require=False, default="")
    max_rows = Option(require=False, default=50000, validate=validators.Integer(1, 500000))
    timestamp = Option(require=False, default=True, validate=validators.Boolean())

    def generate(self):
        log = es.audit_logger()
        info = self._metadata.searchinfo
        try:
            es.check_search(self.search)
            rows, earliest, latest = es.run_search(self.service, self.search, self.earliest, self.latest, self.max_rows)
        except Exception as exc:
            log.error('action=create status=failed case_id="%s" user="%s" error="%s"', self.case_id, info.username, exc)
            self.error_exit(exc, str(exc))
            return

        hashes = [ev.row_hash(r) for r in rows]
        pack = ev.pack_hash(hashes)
        data = es.ledger(info)
        last = data.query(sort="created_epoch:-1", limit=1)
        now = time.time()
        manifest = {
            "case_id": self.case_id,
            "reason": self.reason,
            "created_epoch": "%.3f" % now,
            "created_utc": datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat(),
            "user": info.username,
            "app": info.app,
            "search": self.search,
            "earliest_requested": self.earliest,
            "latest_requested": self.latest,
            "earliest_epoch": earliest,
            "latest_epoch": latest,
            "row_count": len(rows),
            "pack_sha256": pack,
            "hash_algorithm": "sha256",
            "hash_scope": "events: _time,_raw,host,source,sourcetype,index; tables: all non-internal fields",
            "tool": ev.TOOL,
            "prev_manifest_sha256": last[0]["manifest_sha256"] if last else ev.GENESIS,
        }
        mjson = ev.manifest_json(manifest)
        msha = ev.sha256_hex(mjson)

        cfg = es.settings()
        tsa_status, tsa_token = "disabled", ""
        if self.timestamp and cfg["tsa_enabled"]:
            tsa_status, tsa_token = ev.request_timestamp(msha, cfg["tsa_url"], cfg["tsa_timeout"])

        record = dict(manifest)
        record.update({
            "created_epoch": now,
            "pack_id": msha[:16],
            "manifest": mjson,
            "manifest_sha256": msha,
            "tsa_url": cfg["tsa_url"] if tsa_token else "",
            "tsa_status": tsa_status,
            "tsa_token_b64": tsa_token,
        })
        data.insert(record)
        log.info(
            'action=create status=success case_id="%s" pack_id=%s user="%s" rows=%d pack_sha256=%s manifest_sha256=%s tsa_status="%s"',
            self.case_id, msha[:16], info.username, len(rows), pack, msha, tsa_status,
        )

        for seq, (row, h) in enumerate(zip(rows, hashes), 1):
            out = dict(row)
            if "evidence_time" in row:
                out["_time"] = row["evidence_time"]
            out.update({
                "evidence_case_id": self.case_id,
                "forensic_evidence_custody_id": msha[:16],
                "evidence_seq": seq,
                "evidence_row_sha256": h,
                "forensic_evidence_custody_sha256": pack,
                "evidence_manifest_sha256": msha,
            })
            yield out


dispatch(EvidencePackCommand, sys.argv, sys.stdin, sys.stdout, __name__)
