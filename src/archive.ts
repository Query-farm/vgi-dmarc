import { crc32 } from "node:zlib";
import { fromBufferPromise, type ZipFile } from "yauzl";
import { bounded, DataError, decode, MAX_BYTES } from "./xml.ts";
export async function documents(payload: Uint8Array): Promise<{ name: string | null; xml: string }[]> {
  if (payload.byteLength > MAX_BYTES) throw new DataError("input_size_limit");
  const bytes = Buffer.from(payload);
  if (bytes[0] !== 80 || bytes[1] !== 75) return [{ name: null, xml: await decode(bytes) }];
  let zip: ZipFile;
  try {
    zip = await fromBufferPromise(bytes, { lazyEntries: true, validateEntrySizes: true, strictFileNames: true });
  } catch {
    throw new DataError("invalid_zip");
  }
  const results: { name: string; xml: string }[] = [];
  let total = 0;
  const names = new Set<string>();
  try {
    if (zip.entryCount > 16) throw new DataError("archive_entry_limit");
    for await (const entry of zip.eachEntry()) {
      if (entry.fileName.endsWith("/")) continue;
      if (names.has(entry.fileName)) throw new DataError("duplicate_archive_name");
      names.add(entry.fileName);
      if (!/\.xml$/i.test(entry.fileName)) throw new DataError("archive_requires_xml");
      if (entry.isEncrypted() || ![0, 8].includes(entry.compressionMethod))
        throw new DataError("unsupported_zip_entry");
      if (total + entry.uncompressedSize > MAX_BYTES) throw new DataError("expanded_size_limit");
      const data = await bounded(await zip.openReadStreamPromise(entry), MAX_BYTES - total);
      total += data.length;
      if (crc32(data) !== entry.crc32) throw new DataError("zip_crc_mismatch");
      if (data[0] === 31 && data[1] === 139) throw new DataError("nested_archive_forbidden");
      results.push({ name: entry.fileName, xml: await decode(data) });
    }
    if (results.length === 0) throw new DataError("empty_archive");
    return results;
  } catch (error) {
    throw error instanceof DataError ? error : new DataError("invalid_zip");
  } finally {
    zip.close();
  }
}
