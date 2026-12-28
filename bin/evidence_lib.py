"""Forensic Evidence & Chain of Custody for Splunk - hashing, manifest and RFC 3161 helpers (stdlib only)."""
import base64
import hashlib
import json
import os
import urllib.request

TOOL = "Forensic Evidence & Chain of Custody for Splunk 1.1.0"
GENESIS = "GENESIS"
# Event rows are hashed on stored data only, so knowledge-object changes do not alter the hash.
EVENT_FIELDS = ("evidence_time", "_raw", "host", "source", "sourcetype", "index")
SHA256_ALG_ID = bytes.fromhex("300d06096086480165030402010500")


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def row_scope(row):
    """Fields that make up the evidence for one result row."""
    if "_raw" in row:
        return {k: row[k] for k in EVENT_FIELDS if k in row}
    return {k: v for k, v in row.items() if not k.startswith("_") and not k.startswith("splunk_server")}


def row_hash(row):
    canonical = json.dumps(row_scope(row), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_hex(canonical)


def pack_hash(row_hashes):
    """Order-independent digest of a result set."""
    return sha256_hex("\n".join(sorted(row_hashes)))


def evidence_query(search):
    search = search.strip()
    if not search.startswith("|"):
        search = "search " + search
    # Epoch copy of _time: hashes must not depend on the viewer's timezone or time format.
    return search + " | eval evidence_time=_time"


def manifest_json(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# --- RFC 3161 -------------------------------------------------------------

def _der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def build_tsq(digest, nonce=None):
    """DER TimeStampReq for a SHA-256 digest, certReq=TRUE."""
    imprint = _der(0x30, SHA256_ALG_ID + _der(0x04, digest))
    body = _der(0x02, b"\x01") + imprint
    if nonce is not None:
        body += _der(0x02, nonce)
    body += _der(0x01, b"\xff")
    return _der(0x30, body)


def _read(buf, pos):
    tag = buf[pos]
    first = buf[pos + 1]
    pos += 2
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    else:
        length = first
    return tag, pos, length


def tsr_status(tsr):
    """PKIStatus of a TimeStampResp (0 granted, 1 granted with mods)."""
    tag, pos, _ = _read(tsr, 0)
    if tag != 0x30:
        raise ValueError("not a TimeStampResp")
    tag, pos, _ = _read(tsr, pos)
    if tag != 0x30:
        raise ValueError("missing PKIStatusInfo")
    tag, pos, length = _read(tsr, pos)
    if tag != 0x02:
        raise ValueError("missing PKIStatus")
    return int.from_bytes(tsr[pos:pos + length], "big")


def request_timestamp(hex_digest, url, timeout=5):
    """Returns (status, base64 token). Never raises: timestamping is best effort."""
    try:
        nonce = os.urandom(8)
        nonce = bytes([nonce[0] & 0x7F]) + nonce[1:]
        req = urllib.request.Request(
            url,
            data=build_tsq(bytes.fromhex(hex_digest), nonce),
            headers={"Content-Type": "application/timestamp-query"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            tsr = resp.read()
        status = tsr_status(tsr)
        if status in (0, 1):
            return "granted", base64.b64encode(tsr).decode("ascii")
        return "rejected (PKIStatus %d)" % status, ""
    except Exception as exc:  # network blocked, TSA down, bad response
        return "unavailable: %s" % type(exc).__name__, ""
