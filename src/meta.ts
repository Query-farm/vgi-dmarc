import { field, type VgiDataType, type VgiField } from "@query-farm/vgi";
export const VERSION = "0.1.1";
export const CATALOG_NAME = "dmarc";
export const SOURCE_URL = "https://github.com/Query-farm/vgi-dmarc";
export const SCHEMA_CATEGORIES = [
  {
    name: "analysis",
    title: "Analysis",
    description: "Typed document analysis with provenance and explicit diagnostics.",
  },
];
export function column(name: string, type: VgiDataType, comment: string, nullable = true): VgiField {
  return field(name, type, nullable, new Map([["comment", comment]]));
}
export function objectTags(o: {
  title: string;
  category: string;
  keywords: string;
  docLlm: string;
  docMd: string;
}): Record<string, string> {
  return {
    "vgi.title": o.title,
    "vgi.category": o.category,
    "vgi.keywords": JSON.stringify(o.keywords.split(",").map((s) => s.trim())),
    "vgi.doc_llm": o.docLlm,
    "vgi.doc_md": o.docMd,
  };
}
export const CATALOG_COMMENT =
  "DMARC aggregate report records and raw authentication results with exact counts, report identity and bounded archive decoding.";
export const CATALOG_DOC_LLM =
  "Analyze receiver-reported email authentication in DuckDB without a mailbox integration. Typed report records preserve source IPs, exact message counts, policy outcomes and reporting windows. Separate authentication rows retain repeated DKIM and SPF observations without multiplying the message-count relation. Report identity and decoded-document hashes support caller-controlled duplicate detection. The reader handles current and legacy aggregate report namespaces with bounded XML and archive decoding. It interprets supplied report data and does not authenticate the reporter, perform DNS checks or certify message delivery.";
export const CATALOG_DOC_MD =
  "# DMARC Aggregate Reports\n\nAnalyze receiver-reported email authentication in DuckDB without a mailbox integration. Typed report records preserve source IPs, exact message counts, policy outcomes and reporting windows. Separate authentication rows retain repeated DKIM and SPF observations without multiplying the message-count relation. Report identity and decoded-document hashes support caller-controlled duplicate detection. The reader handles current and legacy aggregate report namespaces with bounded XML and archive decoding. It interprets supplied report data and does not authenticate the reporter, perform DNS checks or certify message delivery.\n\nUse report records for message-count aggregation and raw authentication rows to investigate signatures and SPF checks. The aligned policy results differ from raw authentication outcomes. Join child observations using report identity and record index after aggregation. Compare document hashes when report identities collide; do not silently choose between conflicting reports. No mailbox or network access occurs.";
export const SCHEMA_COMMENT =
  "Analyze sender counts, aligned authentication and report identity from XML or compressed reports.";
export const SCHEMA_DOC_LLM =
  "Use report records for message-count aggregation and raw authentication rows to investigate signatures and SPF checks. The aligned policy results differ from raw authentication outcomes. Join child observations using report identity and record index after aggregation. Compare document hashes when report identities collide; do not silently choose between conflicting reports. No mailbox or network access occurs.";
export const SCHEMA_DOC_MD =
  "## Document analysis\n\nUse report records for message-count aggregation and raw authentication rows to investigate signatures and SPF checks. The aligned policy results differ from raw authentication outcomes. Join child observations using report identity and record index after aggregation. Compare document hashes when report identities collide; do not silently choose between conflicting reports. No mailbox or network access occurs.\n\nReaders accept correlated inputs. Invalid documents return a diagnostic row and successful empty results produce zero rows. LEFT JOIN LATERAL retains the input relation when the output is empty. Use metadata for output columns and the README for exact resource and format boundaries.";
export const AGENT_TEST_TASKS = [
  { name: "parse", prompt: "Diagnose invalid XML in the DMARC text reader. Return error." },
  { name: "read_report", prompt: "Diagnose a NULL compressed report input. Return error." },
  { name: "auth_results", prompt: "Diagnose invalid XML in the authentication reader. Return error." },
  { name: "read_auth_results", prompt: "Diagnose a NULL compressed authentication report. Return error." },
];
export const CATALOG_TAGS: Record<string, string> = {
  "vgi.title": "DMARC Aggregate Reports",
  "vgi.subtitle": "Analyze sender counts, aligned authentication and report identity from XML or compressed reports.",
  "vgi.doc_llm": CATALOG_DOC_LLM,
  "vgi.doc_md":
    CATALOG_DOC_MD +
    "\n\nSource format: [DMARC aggregate reporting, RFC 9990](https://www.rfc-editor.org/rfc/rfc9990) and [legacy RFC 7489](https://www.rfc-editor.org/rfc/rfc7489).",
  "vgi.source_url": SOURCE_URL,
  "vgi.support_contact": `${SOURCE_URL}/issues`,
  "vgi.support_policy_url": `${SOURCE_URL}#support`,
  "vgi.icon_url": "https://query.farm/media-kit/products/vgi/vgi-logo.png",
  "vgi.license": "0BSD",
  "vgi.author": "Query.Farm",
  "vgi.copyright": "Copyright 2026 Query.Farm LLC",
  "vgi.keywords": JSON.stringify(["dmarc", "XML", "DuckDB", "SQL", "audit", "reports"]),
  "vgi.agent_test_tasks": JSON.stringify(AGENT_TEST_TASKS),
};
export const SCHEMA_TAGS: Record<string, string> = {
  domain: "dmarc",
  "vgi.keywords": JSON.stringify(["dmarc", "XML", "SQL", "audit"]),
  "vgi.title": "Document analysis",
  "vgi.doc_llm": SCHEMA_DOC_LLM,
  "vgi.doc_md": SCHEMA_DOC_MD,
  "vgi.categories": JSON.stringify(SCHEMA_CATEGORIES),
};
