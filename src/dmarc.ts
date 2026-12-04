import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { Row } from "./rows.ts";
import { child, children, DataError, type Node, parseXml, value } from "./xml.ts";
export const CURRENT_NS = "urn:ietf:params:xml:ns:dmarc-2.0";
export const hash = (value: string) => createHash("sha256").update(value).digest("hex");
function required(node: Node, name: string): Node {
  const result = child(node, name, true);
  if (!result) throw new DataError("missing_element");
  return result;
}
function uint(raw: string | null, maximum = 9223372036854775807n): bigint {
  if (raw === null || !/^\d{1,19}$/.test(raw)) throw new DataError("invalid_integer");
  const n = BigInt(raw);
  if (n > maximum) throw new DataError("integer_overflow");
  return n;
}
function choice(raw: string | null, choices: string[]): string | null {
  if (raw !== null && !choices.includes(raw)) throw new DataError("invalid_enum");
  return raw;
}
export function parseReport(xml: string, archiveEntry: string | null = null): { records: Row[]; auth: Row[] } {
  const root = parseXml(xml);
  if (root.name !== "feedback" || !["", "http://dmarc.org/dmarc-xml/0.1", CURRENT_NS].includes(root.uri))
    throw new DataError("not_dmarc_report");
  const metadata = required(root, "report_metadata"),
    policy = required(root, "policy_published");
  const dates = required(metadata, "date_range");
  // Bound conversion to the normal SQL calendar range while retaining exact counts.
  const begin = uint(value(dates, "begin", true), 253402300799n),
    end = uint(value(dates, "end", true), 253402300799n);
  if (end < begin) throw new DataError("invalid_date_range");
  const reportId = value(metadata, "report_id", true),
    org = value(metadata, "org_name", true);
  const reporterEmail = value(metadata, "email", true),
    domain = value(policy, "domain", true);
  const identity = [org, reporterEmail?.toLowerCase(), reportId, domain?.toLowerCase(), String(begin), String(end)];
  const base: Row = {
    report_key: hash(JSON.stringify(identity)),
    document_sha256: hash(xml),
    archive_entry: archiveEntry,
    report_id: reportId,
    org_name: org,
    reporter_email: reporterEmail,
    policy_domain: domain,
    report_begin: begin * 1000000n,
    report_end: end * 1000000n,
    schema_namespace: root.uri || null,
    policy_p: choice(value(policy, "p", true), ["none", "quarantine", "reject"]),
    policy_sp: choice(value(policy, "sp"), ["none", "quarantine", "reject"]),
    policy_np: choice(value(policy, "np"), ["none", "quarantine", "reject"]),
    adkim: choice(value(policy, "adkim"), ["r", "s"]),
    aspf: choice(value(policy, "aspf"), ["r", "s"]),
    policy_testing: choice(value(policy, "testing"), ["y", "n"]),
    discovery_method: choice(value(policy, "discovery_method"), ["psl", "treewalk"]),
    policy_pct: value(policy, "pct") === null ? null : Number(uint(value(policy, "pct"), 100n)),
    metadata_errors: children(metadata, "error").map((n) => n.text.trim()),
    raw_policy_json: JSON.stringify(policy),
  };
  const records: Row[] = [],
    auth: Row[] = [];
  const entries = children(root, "record");
  if (!entries.length) throw new DataError("missing_records");
  if (entries.length > 50000) throw new DataError("record_limit");
  for (const [index, record] of entries.entries()) {
    const row = required(record, "row"),
      evaluated = required(row, "policy_evaluated"),
      ids = required(record, "identifiers");
    const ip = value(row, "source_ip", true);
    if (!ip || !isIP(ip) || ip.includes("%")) throw new DataError("invalid_source_ip");
    const count = uint(value(row, "count", true));
    const dkim = choice(value(evaluated, "dkim", true), ["pass", "fail"]),
      spf = choice(value(evaluated, "spf", true), ["pass", "fail"]);
    const disposition = choice(
      value(evaluated, "disposition", true),
      root.uri === CURRENT_NS ? ["pass", "none", "quarantine", "reject"] : ["none", "quarantine", "reject"],
    );
    records.push({
      ...base,
      record_index: index,
      source_ip: ip,
      message_count: count,
      disposition,
      dkim_aligned: dkim,
      spf_aligned: spf,
      dmarc_pass: dkim === "pass" || spf === "pass",
      header_from: value(ids, "header_from", true),
      envelope_from: value(ids, "envelope_from"),
      envelope_to: value(ids, "envelope_to"),
      override_types: children(evaluated, "reason").map((n) => value(n, "type", true)),
      raw_record_json: JSON.stringify(record),
    });
    const results = child(record, "auth_results");
    if (!results) continue;
    for (const mechanism of ["dkim", "spf"]) {
      for (const [authIndex, a] of children(results, mechanism).entries()) {
        auth.push({
          report_key: base.report_key,
          document_sha256: base.document_sha256,
          archive_entry: archiveEntry,
          report_id: reportId,
          record_index: index,
          source_ip: ip,
          mechanism,
          auth_index: authIndex,
          auth_domain: value(a, "domain", true),
          selector: value(a, "selector"),
          scope: value(a, "scope"),
          result: value(a, "result", true),
          human_result: value(a, "human_result"),
          raw_auth_json: JSON.stringify(a),
        });
      }
    }
  }
  return { records, auth };
}
