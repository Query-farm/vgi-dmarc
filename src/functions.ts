import { binary, bool, field, int32, int64, list, timestampMicros, utf8 } from "@query-farm/vgi";
import { documents } from "./archive.ts";
import { parseReport } from "./dmarc.ts";
import { type Field, type Row, reader } from "./rows.ts";

const text = utf8(),
  texts = list(field("item", text, false));
const base: Field[] = [
  [
    "report_key",
    text,
    "VARCHAR",
    "SHA256 of reporter, report ID, policy domain and reporting interval; identity hint, not authenticity.",
  ],
  [
    "document_sha256",
    text,
    "VARCHAR",
    "SHA256 of decoded XML text; compare hashes before collapsing duplicate report identities.",
  ],
  ["archive_entry", text, "VARCHAR", "ZIP entry filename when applicable; no file is extracted."],
  ["report_id", text, "VARCHAR", "Report identifier as supplied by the reporter."],
  ["record_index", int32, "INTEGER", "Zero-based record position, preserved through child expansion."],
  ["source_ip", text, "VARCHAR", "Reported sender IPv4/IPv6 address, not a verified attribution."],
];
const records: Field[] = [
  ...base,
  ["org_name", text, "VARCHAR", "Reporting organization name."],
  ["reporter_email", text, "VARCHAR", "Reporter contact address from metadata."],
  ["policy_domain", text, "VARCHAR", "Domain named in the published policy."],
  ["report_begin", timestampMicros("UTC"), "TIMESTAMPTZ", "Reporting-window start converted from Unix seconds."],
  [
    "report_end",
    timestampMicros("UTC"),
    "TIMESTAMPTZ",
    "Reported end timestamp, unchanged; no inclusive/exclusive inference.",
  ],
  ["schema_namespace", text, "VARCHAR", "Current or legacy XML namespace; NULL for unnamespaced legacy reports."],
  ["message_count", int64(), "BIGINT", "Exact non-negative message count; values above signed BIGINT fail explicitly."],
  ["disposition", text, "VARCHAR", "Receiver-reported disposition; not a delivery guarantee."],
  ["dkim_aligned", text, "VARCHAR", "Aligned DKIM policy result: pass or fail."],
  ["spf_aligned", text, "VARCHAR", "Aligned SPF policy result: pass or fail."],
  ["dmarc_pass", bool, "BOOLEAN", "True when either reported aligned result passes; not a new authentication check."],
  ["policy_p", text, "VARCHAR", "Published domain policy."],
  ["policy_sp", text, "VARCHAR", "Published subdomain policy, NULL if omitted."],
  ["policy_np", text, "VARCHAR", "Published nonexistent-subdomain policy, NULL if omitted."],
  ["policy_pct", int32, "INTEGER", "Legacy policy percentage, NULL if omitted; no invented default."],
  ["adkim", text, "VARCHAR", "Published DKIM alignment mode, NULL if omitted."],
  ["aspf", text, "VARCHAR", "Published SPF alignment mode, NULL if omitted."],
  ["policy_testing", text, "VARCHAR", "Current testing tag y/n, NULL if omitted."],
  ["discovery_method", text, "VARCHAR", "Reported psl or treewalk policy discovery, NULL if omitted."],
  ["header_from", text, "VARCHAR", "Reported message Author Domain."],
  ["envelope_from", text, "VARCHAR", "Reported SMTP MAIL FROM domain, NULL if absent."],
  ["envelope_to", text, "VARCHAR", "Reported envelope recipient domain, NULL if absent."],
  [
    "override_types",
    texts,
    "VARCHAR[]",
    "All reported policy override reason types; raw_record_json retains comments.",
  ],
  ["metadata_errors", texts, "VARCHAR[]", "Reporter-provided metadata error strings, distinct from parser error."],
  ["raw_policy_json", text, "VARCHAR", "Namespace-aware parsed policy tree, preserving untyped fields."],
  ["raw_record_json", text, "VARCHAR", "Namespace-aware parsed record tree, preserving untyped extensions."],
];
const auth: Field[] = [
  ...base,
  ["mechanism", text, "VARCHAR", "dkim or spf; raw results are not aligned policy results."],
  ["auth_index", int32, "INTEGER", "Zero-based result position within the mechanism and record."],
  ["auth_domain", text, "VARCHAR", "Domain checked by the receiver."],
  ["selector", text, "VARCHAR", "DKIM selector when supplied."],
  ["scope", text, "VARCHAR", "SPF scope when supplied."],
  ["result", text, "VARCHAR", "Raw authentication result as reported, preserving unknown extension values."],
  ["human_result", text, "VARCHAR", "Optional explanatory text."],
  ["raw_auth_json", text, "VARCHAR", "Original parsed authentication subtree."],
];
const EXAMPLE =
  "<feedback><report_metadata><org_name>Example Receiver</org_name><email>reports@example.test</email><report_id>demo</report_id><date_range><begin>1704067200</begin><end>1704153599</end></date_range></report_metadata><policy_published><domain>example.test</domain><p>reject</p></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>3</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.test</header_from></identifiers><auth_results><dkim><domain>example.test</domain><selector>demo</selector><result>pass</result></dkim></auth_results></record></feedback>";
export const readers = [false, true].flatMap((compressed) =>
  [false, true].map((authentication) => {
    const name = compressed
      ? authentication
        ? "read_auth_results"
        : "read_report"
      : authentication
        ? "auth_results"
        : "parse";
    return reader({
      name,
      title: authentication ? "Inspect raw authentication results" : "Analyze aggregate report counts",
      description: `${authentication ? "Expand raw DKIM/SPF result rows" : "Read aggregate message-count records"} from ${compressed ? "XML, gzip or ZIP report bytes" : "an uncompressed XML text string"}, preserving report provenance and parser diagnostics.`,
      inputType: compressed ? binary() : text,
      inputName: compressed ? "payload" : "xml",
      fields: authentication ? auth : records,
      inputDoc: compressed
        ? "Binary report payload. Use DuckDB read_blob to supply file content. Format detection is described in function documentation."
        : "Aggregate report document text to parse locally. See function documentation for supported schemas.",
      doc: [
        compressed
          ? "Accept payload `BLOB` bytes containing UTF-8 XML, gzip XML, or a ZIP of XML entries. Supply bytes with DuckDB read_blob. archive_entry is the ZIP entry name, or NULL for direct XML and gzip. Limits are 8 MiB input, 8 MiB total expanded content and 16 ZIP entries. ZIP size and CRC are validated; no files are extracted. Any invalid entry makes the entire input fail atomically with one error row and no successful rows."
          : `Accept xml text of type \`VARCHAR\`, containing uncompressed UTF-8 XML only. Supply text with DuckDB read_text. For gzip or ZIP bytes use dmarc.main.${authentication ? "read_auth_results" : "read_report"} instead. archive_entry is always NULL. The XML limit is 8 MiB. Any invalid record makes the entire document fail atomically with one error row and no successful rows.`,
        authentication
          ? `One row per raw DKIM or SPF observation, with repeated signatures preserved. No message_count column is emitted. Join to dmarc.main.${compressed ? "read_report" : "parse"} using report_key and record_index within the same document_sha256 and archive_entry (compare nullable archive names with IS NOT DISTINCT FROM). source_ip is the reported sender IP.  Aggregate children first or use EXISTS; joining raw children to parent counts and summing multiplies messages. A successful report with no raw authentication observations produces zero rows. mechanism is dkim or spf; auth_index is its zero-based position within the record. auth_domain, selector (DKIM), scope (SPF), result and human_result preserve receiver-supplied strings. raw_auth_json preserves the parsed subtree. Raw pass does not establish DMARC alignment.`
          : "One row per aggregate record. source_ip is the validated sender IP string. message_count is an exact nonnegative `BIGINT`. disposition, dkim_aligned and spf_aligned preserve reported policy outcomes; dmarc_pass is `BOOLEAN`, true when either aligned result passes. header_from and envelope_from/envelope_to retain reported identifiers. policy_domain, policy_p, policy_sp, policy_np, policy_pct, policy_testing and discovery_method preserve policy fields with missing optional values NULL. raw_record_json and raw_policy_json preserve parsed trees, including untyped fields. report_begin/report_end convert the supplied epoch seconds to UTC `TIMESTAMPTZ` with microsecond precision; end inclusivity is not inferred. org_name, reporter_email and report_id preserve reporter metadata; metadata_errors are reported errors, separate from parser error. Use the separate authentication reader for repeated raw DKIM/SPF observations.",
        "Shared provenance: report_key is a SHA-256 identity hint combining reporter identity, report ID, policy domain and reporting interval; document_sha256 hashes the decoded XML text, so recompression does not change it but whitespace can. Neither authenticates the reporter. record_index is zero-based within its XML document. Compare hashes before deduplicating repeated identities. error is NULL on success. Current RFC 9990 and legacy shapes are recognized; checks cover analytical fields and ranges, not full XSD validation. At most 50,000 records, XML depth 32, 250,000 nodes and 65,536 characters per text node. DTDs and custom entities are rejected. No DNS or cryptographic authentication occurs.",
      ].join(" "),
      run: async (input) => {
        const docs = compressed ? await documents(input as Uint8Array) : [{ name: null, xml: String(input) }];
        const rows: Row[] = [];
        for (const doc of docs) {
          const result = parseReport(doc.xml, doc.name);
          for (const row of authentication ? result.auth : result.records) rows.push(row);
        }
        return rows;
      },
      example: `SELECT ${authentication ? "mechanism, auth_domain, result" : "source_ip, message_count"} FROM dmarc.main.${name}(${compressed ? `encode('${EXAMPLE}')` : `'${EXAMPLE}'`}) ORDER BY ${authentication ? "mechanism, auth_domain, result" : "source_ip"}`,
      expected: [authentication ? ["dkim", "example.test", "pass"] : ["192.0.2.1", 3]],
    });
  }),
);
