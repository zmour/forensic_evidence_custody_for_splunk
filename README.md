# Forensic Evidence & Chain of Custody for Splunk

**Download:** [forensic_evidence_custody_for_splunk-1.1.0.tgz](https://github.com/zmour/forensic_evidence_custody_for_splunk/releases/latest)

Turn any Splunk search into court-ready digital evidence, with a verifiable chain of custody.

## What it does

- `| evidencepack` runs a search, hashes every result row with SHA-256 and seals the result set.
- The manifest records the case, user, exact search, **absolute** time range, row count and pack hash.
- Each manifest is chained to the previous one (tamper-evident ledger in the `evidence_ledger` KV store).
- The manifest hash is timestamped by an **RFC 3161** Time-Stamping Authority (best effort, hash only).
- `| evidenceverify` re-runs a sealed search and proves the data is unchanged, or checks the whole chain.
- Every action is logged to `_internal` (sourcetype `forensic_evidence_custody_for_splunk:audit`).

Use cases: forensics, legal holds, HR investigations, police complaints, NIS2 / DORA incident notifications,
PCI DSS and ISO 27001 audits.

## Zero configuration

Install and open the app. Pages: **Ledger**, **Create Evidence Pack**, **Verify Evidence Pack**, **Getting started**.

## Commands

```
| evidencepack case_id=<id> search="<spl>" [earliest=-24h] [latest=now] [reason="..."] [max_rows=50000] [timestamp=true]
| evidenceverify [case_id=<id> | pack_id=<16 hex>]
```

Searches with side effects (`delete`, `collect`, `outputlookup`, `sendemail`, `map`...) are refused because
evidence searches are re-run at verification time. If the result set is larger than `max_rows`, the command
fails instead of sealing a truncated result.

## Hash scope

- Raw events: `_time` (epoch), `_raw`, `host`, `source`, `sourcetype`, `index`.
- Tables (stats, table...): every field except internal `_*` and `splunk_server*` fields.
- Pack hash: SHA-256 of the sorted row hashes joined with `\n`.

## Verification outside Splunk

See the *Verify Evidence Pack* page: `sha256sum` of the manifest, `openssl ts -reply` / `openssl ts -verify`
for the RFC 3161 token, and the pack hash recomputed from the exported `evidence_row_sha256` column.

## Permissions

`admin`, `sc_admin`, `power` can create and verify packs and read the ledger.

## Compatibility

Splunk Enterprise 10.x (Python 3.13), Splunk Cloud Platform, Splunk Enterprise Security.
Includes splunklib (Splunk Enterprise SDK for Python 3.0.2, Apache 2.0).

## Support

Ali Zemour - ali.zemour@gmail.com

## License

Apache-2.0. Bundled libraries keep their own license.
