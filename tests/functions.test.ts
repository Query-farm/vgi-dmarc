import { expect, test } from "bun:test";
import { gzipSync } from "node:zlib";
import { documents } from "../src/archive.ts";
import { parseReport } from "../src/dmarc.ts";
import { decode, MAX_BYTES, parseXml } from "../src/xml.ts";

const fixture = (name: string) => Bun.file(`${import.meta.dir}/../test/fixtures/${name}`);
const xml = await fixture("legacy.xml").text();
test("current and legacy namespaces preserve policy differences and exact counts", async () => {
  const legacy = parseReport(xml),
    current = parseReport(await fixture("current.xml").text());
  expect(legacy.records.map((r) => r.message_count)).toEqual([75n, 25n]);
  expect(current.records[0]?.discovery_method).toBe("treewalk");
  expect(current.records[0]?.policy_testing).toBe("n");
  expect(current.records[0]?.policy_np).toBe("reject");
  expect(current.records[0]?.policy_pct).toBeNull();
  expect(legacy.records[0]?.report_begin).toBe(1704067200000000n);
  expect(parseReport(await fixture("exact.xml").text()).records[0]?.message_count).toBe(9007199254740993n);
});
test("aligned results differ from repeated raw results and do not multiply counts", () => {
  const r = parseReport(xml);
  expect(r.auth).toHaveLength(6);
  expect(r.records).toHaveLength(2);
  expect(r.records.map((v) => v.dmarc_pass)).toEqual([true, false]);
  expect(r.auth.filter((a) => a.record_index === 1 && a.mechanism === "spf")[0]?.result).toBe("pass");
  expect(r.records[1]?.spf_aligned).toBe("fail");
  expect(r.records[1]?.override_types).toEqual(["local_policy"]);
});
test("report identity flags conflicting bodies while compression preserves document hashes", async () => {
  const original = parseReport(xml).records[0];
  const changed = parseReport(xml.replace("<count>75</count>", "<count>76</count>")).records[0];
  expect(original?.report_key).toBe(changed?.report_key);
  expect(original?.document_sha256).not.toBe(changed?.document_sha256);
  const decoded = await documents(await fixture("legacy.xml.gz").bytes());
  expect(parseReport(decoded[0]?.xml ?? "").records[0]?.document_sha256).toBe(original?.document_sha256);
});
test("gzip, ZIP and XML decode consistently; ZIP files stay in memory", async () => {
  for (const name of ["legacy.xml", "legacy.xml.gz", "one.zip"]) {
    const docs = await documents(await fixture(name).bytes());
    expect(docs).toHaveLength(1);
    expect(parseReport(docs[0]?.xml ?? "").records[0]?.message_count).toBe(75n);
  }
  const docs = await documents(await fixture("reports.zip").bytes());
  expect(docs.map((d) => d.name)).toEqual(["legacy.xml", "current.xml"]);
});
test("archive corruption, paths and expansion limits fail before producing records", async () => {
  for (const [name, code] of [
    ["corrupt.zip", "zip_crc_mismatch"],
    ["traversal.zip", "invalid_zip"],
    ["bomb.zip", "expanded_size_limit"],
  ])
    await expect(documents(await fixture(name ?? "").bytes())).rejects.toThrow(code);
  await expect(decode(gzipSync(Buffer.alloc(MAX_BYTES + 1, 120)))).rejects.toThrow("expanded_size_limit");
  await expect(decode(new Uint8Array([0xff]))).rejects.toThrow("invalid_utf8");
  const damaged = gzipSync(Buffer.from(xml));
  damaged[damaged.length - 8] = (damaged[damaged.length - 8] ?? 0) ^ 1;
  await expect(decode(damaged)).rejects.toThrow("invalid_gzip");
});
test("XML hardening blocks DTD, malformed documents, deep trees and huge text", () => {
  expect(() => parseXml('<!DOCTYPE feedback SYSTEM "file:///etc/passwd"><feedback/>')).toThrow("doctype_forbidden");
  expect(() => parseXml("<a>&unknown;</a>")).toThrow("invalid_xml");
  expect(() => parseXml("<a>".repeat(33) + "</a>".repeat(33))).toThrow("xml_complexity_limit");
  expect(() => parseXml(`<a>${"x".repeat(65537)}</a>`)).toThrow("xml_text_limit");
  expect(() => parseReport(xml.replace("<feedback>", '<feedback xmlns="https://unknown.test">'))).toThrow(
    "not_dmarc_report",
  );
});
test("malformed analytical fields fail atomically instead of silently undercounting", () => {
  for (const bad of [
    xml.replace("<count>25</count>", "<count>-1</count>"),
    xml.replace("<count>25</count>", "<count>9223372036854775808</count>"),
    xml.replace("<count>25</count>", "<count>25</count><count>30</count>"),
    xml.replace("2001:db8::1", "not-an-ip"),
    xml.replace("<end>1704153599</end>", "<end>1</end>"),
    xml.replace("<dkim>fail</dkim>", "<dkim>maybe</dkim>"),
  ])
    expect(() => parseReport(bad)).toThrow();
});
