# DMARC aggregate reports in DuckDB

Analyze sender counts, aligned authentication outcomes and repeated raw DKIM/SPF
results from supplied XML, gzip or ZIP reports. No mailbox or network access occurs.

TypeScript implementation, version 0.1.0. The [executed DMARC article](examples/audit/report.html)
shows how to preserve message counts while investigating authentication results.

## Attach a released worker

Use DuckDB 2.0.1 with VGI protocol 3.4. The release resolver selects the archive
for Linux x86-64/arm64, macOS arm64 or Windows x86-64:

```sql
SET allow_extension_repositories = 'allowed';
CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
WITH PREFIX 'https://duckdb-extensions.query.farm';
INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;
ATTACH 'dmarc' (TYPE vgi, LOCATION 'github-auto://Query-farm/vgi-dmarc@v0.1.0');
```

Archives, SHA-256 checksums, Sigstore signature bundles and build provenance are
available on the [release page](https://github.com/Query-farm/vgi-dmarc/releases/tag/v0.1.0).
For resident HTTP operation, download the matching archive and run the executable
with the flags below; compilation is only needed when working from source.

## Build and attach

Requires Bun 1.3.14 and uv:

```sh
make compile
./dist/vgi-dmarc-worker --http --host 127.0.0.1 --port 8000
```

Tested with stock DuckDB 2.0.1 and signed VGI extension `9773130dde`:

```sql
SET allow_extension_repositories='allowed';
CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
WITH PREFIX 'https://duckdb-extensions.query.farm';
INSTALL vgi FROM query_farm; LOAD vgi FROM query_farm;
INSTALL httpfs; LOAD httpfs;
ATTACH 'dmarc' (TYPE vgi, LOCATION 'http://127.0.0.1:8000');

SELECT r.source_ip, sum(r.message_count) messages, r.dmarc_pass
FROM read_blob('report.xml.gz') f, dmarc.main.read_report(f.content) r
WHERE r.error IS NULL
GROUP BY r.source_ip, r.dmarc_pass ORDER BY r.source_ip;

SELECT record_index, mechanism, auth_domain, selector, result
FROM read_blob('report.xml.gz') f, dmarc.main.read_auth_results(f.content) a
ORDER BY record_index, mechanism, auth_index;
```

Direct executable/stdio and `launch:/absolute/path/to/worker` attachments are also
verified with Haybarn 2.0.1rc3. HTTP binds to loopback by default; keep it private
or add authentication and access control before exposing a hosted service.

## Functions and schema

| Function | Input | Output |
| --- | --- | --- |
| `dmarc.main.parse(xml)` | VARCHAR document | One row per aggregate record |
| `dmarc.main.read_report(payload)` | BLOB: XML/gzip/ZIP | Same records, with archive-entry provenance |
| `dmarc.main.auth_results(xml)` | VARCHAR document | One row per raw DKIM/SPF result |
| `dmarc.main.read_auth_results(payload)` | BLOB: XML/gzip/ZIP | Same child results from compressed input |

Use `read_text` or `read_blob` in DuckDB to supply file contents. The worker never
interprets its input as a path and never extracts archive files. NULL returns one
`null_input` error row. A malformed document or archive fails atomically with one
error row, preventing apparently complete partial counts. Successful authentication
projections with no raw results return zero rows; use `LEFT JOIN LATERAL` to keep
those inputs. Results are buffered within documented bounds and returned in one
Arrow reply per input, including a zero-row reply for an empty projection.

Record fields include `source_ip`, exact BIGINT `message_count`, `disposition`,
`dkim_aligned`, `spf_aligned`, `dmarc_pass`, `header_from`, envelope identifiers,
reporting organization/contact, policy domain and published policy fields.
`report_begin` and `report_end` convert the supplied Unix seconds to UTC microsecond
TIMESTAMPTZ values; end inclusivity is not inferred. Counts above signed BIGINT and
out-of-range reporting dates fail explicitly instead of losing precision.

`dmarc_pass` is true if either reported **aligned** result passes. It summarizes
receiver-supplied values; no independent authentication occurs. Raw `result` values
belong to the separate authentication relation and may pass without alignment.
That relation deliberately omits message_count, so expanding repeated signatures
does not invite accidental summation. Aggregate children or use EXISTS before joining
back to counts. Receiver-reported disposition does not prove actual delivery.

`report_key` hashes reporter identity, report ID, policy domain and reporting
interval. `record_index` preserves the original record position. `document_sha256`
hashes the decoded XML text; recompression preserves this hash, formatting changes
do not. Exact redeliveries can be identified by that hash. A repeated report_key
with a different document hash requires investigation, not silent deduplication.
This identity hint does not authenticate the sender or establish uniqueness globally.

`raw_record_json`, `raw_policy_json` and `raw_auth_json` preserve namespace-aware
parsed trees, including untyped fields and nested extensions. This is a structural
representation, not byte-exact XML. Top-level report extensions are not projected;
retain source files when their complete contents are needed. Reporter-provided
`metadata_errors` are distinct from the parser's `error` column. Common parser errors
include `invalid_xml`, `doctype_forbidden`, `missing_element`, `duplicate_element`,
`invalid_integer`, `integer_overflow`, `invalid_source_ip`, `invalid_enum`,
`expanded_size_limit`, `invalid_zip` and `zip_crc_mismatch`.

## Formats and limits

The reader recognizes the current `urn:ietf:params:xml:ns:dmarc-2.0` namespace,
legacy `http://dmarc.org/dmarc-xml/0.1`, and unnamespaced legacy reports. Current
`np`, `testing` and `discovery_method` fields are preserved; legacy `pct` remains
available. Missing optional policy fields stay NULL rather than inventing defaults.
Required analytical fields, counts, date ranges and supported policy enums are
checked. This is **not full XSD validation**, forensic failure-report parsing,
DKIM signature verification, DNS lookup, or reporter authentication.

- 8 MiB input and decoded XML; at most 8 MiB total expanded data across a ZIP.
- At most 16 ZIP entries and 50,000 aggregate records per document.
- XML depth 32, 250,000 nodes, and 65,536 characters per text node.
- UTF-8 only. DTD/custom entities, unsafe archive paths, encrypted entries,
  unsupported compression, duplicate entry names and nested compressed payloads
  are rejected. ZIP accepts stored/deflate XML entries; gzip is detected by magic.
- ZIP declared and actual sizes and CRC are checked. Archives stay in memory and
  never write files. A non-XML file inside a ZIP is an error rather than silently skipped.

No permanent cache or automatic report deduplication is performed. Keep source
provenance and decide how to handle exact duplicates, overlapping reporting windows
and conflicting identities before aggregating a collection. Published authentication
reports can be forged; interpreting supplied data does not establish authenticity.

## Verification and provenance

```sh
make check          # static/unit, stdio/launch/HTTP SQL, metadata examples
make test-stock     # isolated compiled executable with authored fixtures
make example-audit  # execute and render the article
```

Official TypeScript starter v1.4.1, commit
`0df9d374915bde9ed9608b9cce1952443a203676`; its baseline passed before adaptation.
Locked SDK 0.52.1, RPC 0.30.1 and Arrow 21.1.1 retain protocol 3.4 compatibility.
Tests run locally on macOS arm64 using Bun 1.3.14, Haybarn 2.0.1rc3 and stock DuckDB
2.0.1. Fixtures are authored; no private mailbox or customer reports were used.
See [workflow results](https://github.com/Query-farm/vgi-dmarc/actions) for Linux and Windows checks.
No hosted deployment is provided by this repository.

Format references: [current aggregate reporting, RFC 9990](https://www.rfc-editor.org/rfc/rfc9990)
and [legacy DMARC, RFC 7489](https://www.rfc-editor.org/rfc/rfc7489).
Dependency notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Support

Report reproducible bugs and feature requests through [GitHub issues](https://github.com/Query-farm/vgi-dmarc/issues).
Include the release version, engine version and a small redacted input.
Support is best effort with no SLA; the documented resource and format limits apply.
