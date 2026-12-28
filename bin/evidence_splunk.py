"""Forensic Evidence & Chain of Custody for Splunk - Splunk-side helpers (search execution, KV ledger, settings, audit log)."""
import configparser
import logging
import os
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib import client, results  # noqa: E402

import evidence_lib as ev  # noqa: E402

APP = "forensic_evidence_custody_for_splunk"
COLLECTION = "evidence_ledger"
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASE_ID = re.compile(r"^[A-Za-z0-9._:\-]{1,64}$")
# Evidence searches are re-run at verification time, so commands with side effects are refused.
FORBIDDEN = re.compile(
    r"\|\s*(delete|collect|outputlookup|outputcsv|outputtext|sendemail|sendalert|tscollect|mcollect|"
    r"meventcollect|script|run|map|dbxoutput|evidencepack|evidenceverify)\b",
    re.IGNORECASE,
)


def settings():
    cp = configparser.ConfigParser(interpolation=None)
    cp.read([os.path.join(APP_DIR, d, "forensic_evidence_custody_for_splunk.conf") for d in ("default", "local")])
    sec = cp["timestamping"] if cp.has_section("timestamping") else {}
    return {
        "tsa_enabled": str(sec.get("enabled", "1")).strip().lower() in ("1", "true", "yes"),
        "tsa_url": sec.get("url", "https://freetsa.org/tsr"),
        "tsa_timeout": int(sec.get("timeout", "5")),
    }


def audit_logger():
    log = logging.getLogger("forensic_evidence_custody_for_splunk")
    if not log.handlers:
        home = os.environ.get("SPLUNK_HOME")
        if home:
            path = os.path.join(home, "var", "log", "splunk", "forensic_evidence_custody_for_splunk.log")
            handler = logging.FileHandler(path)
            handler.setFormatter(logging.Formatter("%(asctime)s level=%(levelname)s %(message)s"))
            log.addHandler(handler)
        else:
            log.addHandler(logging.NullHandler())
        log.setLevel(logging.INFO)
        log.propagate = False
    return log


def check_search(search):
    if not search or not search.strip():
        raise ValueError("search= is required")
    if FORBIDDEN.search(search):
        raise ValueError("search= must not contain commands with side effects (delete, collect, outputlookup, sendemail, map...)")


def ledger(searchinfo):
    """KV collection bound to this app, whatever app the user searches from."""
    u = urlsplit(searchinfo.splunkd_uri)
    svc = client.Service(
        scheme=u.scheme, host=u.hostname, port=u.port,
        token=searchinfo.session_key, app=APP, owner="nobody",
    )
    return svc.kvstore[COLLECTION].data


def ledger_records(data, query=None, page=1000):
    skip = 0
    while True:
        kwargs = {"sort": "created_epoch:1", "limit": page, "skip": skip}
        if query:
            kwargs["query"] = query
        batch = data.query(**kwargs)
        yield from batch
        if len(batch) < page:
            return
        skip += page


def run_search(service, search, earliest, latest, max_rows, page=10000):
    """Runs the evidence search to completion. Returns (rows, earliest_epoch, latest_epoch)."""
    job = service.jobs.create(
        ev.evidence_query(search), exec_mode="blocking",
        earliest_time=earliest, latest_time=latest, max_count=max_rows + 1,
    )
    try:
        rows, offset = [], 0
        while True:
            reader = results.JSONResultsReader(job.results(output_mode="json", count=page, offset=offset))
            batch = [r for r in reader if isinstance(r, dict)]
            rows.extend(batch)
            offset += len(batch)
            if len(rows) > max_rows:
                raise ValueError("more than max_rows=%d results: narrow the search or raise max_rows" % max_rows)
            if len(batch) < page:
                break
        job.refresh()
        return rows, _epoch(job["earliestTime"]), _epoch(job["latestTime"])
    finally:
        try:
            job.cancel()
        except Exception:
            pass


def _epoch(iso):
    from datetime import datetime
    try:
        return "%.3f" % datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return ""
