import { Readable } from "node:stream";
import { createGunzip } from "node:zlib";
import { SaxesParser } from "saxes";

export class DataError extends Error {}
export type Node = { name: string; uri: string; attrs: Record<string, string>; text: string; children: Node[] };
export const MAX_BYTES = 8 * 1024 * 1024;
export async function bounded(stream: Readable, limit = MAX_BYTES): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of stream) {
      const part = Buffer.from(chunk);
      size += part.length;
      if (size > limit) throw new DataError("expanded_size_limit");
      chunks.push(part);
    }
    return Buffer.concat(chunks);
  } finally {
    stream.destroy();
  }
}
export async function decode(data: Uint8Array): Promise<string> {
  if (data.byteLength > MAX_BYTES) throw new DataError("input_size_limit");
  let buffer: Buffer = Buffer.from(data);
  if (buffer[0] === 31 && buffer[1] === 139) {
    const source = Readable.from([buffer]);
    const unzip = createGunzip();
    source.on("error", (error) => unzip.destroy(error));
    try {
      buffer = await bounded(source.pipe(unzip));
    } catch (error) {
      throw error instanceof DataError ? error : new DataError("invalid_gzip");
    } finally {
      source.destroy();
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    throw new DataError("invalid_utf8");
  }
}
export function parseXml(xml: string): Node {
  if (Buffer.byteLength(xml) > MAX_BYTES) throw new DataError("input_size_limit");
  const parser = new SaxesParser({ xmlns: true });
  const stack: Node[] = [];
  let root: Node | undefined;
  let nodes = 0;
  parser.on("doctype", () => {
    throw new DataError("doctype_forbidden");
  });
  parser.on("xmldecl", (declaration) => {
    if (declaration.encoding && !/^utf-?8$/i.test(declaration.encoding)) throw new DataError("unsupported_encoding");
  });
  parser.on("opentag", (tag) => {
    if (++nodes > 250000 || stack.length >= 32) throw new DataError("xml_complexity_limit");
    const node: Node = { name: tag.local, uri: tag.uri, attrs: {}, text: "", children: [] };
    for (const attribute of Object.values(tag.attributes)) node.attrs[attribute.name] = attribute.value;
    const parent = stack.at(-1);
    if (parent) parent.children.push(node);
    else root = node;
    stack.push(node);
  });
  const append = (text: string) => {
    const node = stack.at(-1);
    if (node) {
      if (node.text.length + text.length > 65536) throw new DataError("xml_text_limit");
      node.text += text;
    }
  };
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", () => {
    stack.pop();
  });
  try {
    parser.write(xml).close();
  } catch (error) {
    throw error instanceof DataError ? error : new DataError("invalid_xml");
  }
  if (!root) throw new DataError("invalid_xml");
  return root;
}
export const children = (node: Node, name: string): Node[] =>
  node.children.filter((n) => n.name === name && n.uri === node.uri);
export function child(node: Node, name: string, required = false): Node | undefined {
  const found = children(node, name);
  if (found.length > 1) throw new DataError("duplicate_element");
  if (required && found.length === 0) throw new DataError("missing_element");
  return found[0];
}
export function value(node: Node, name: string, required = false): string | null {
  const item = child(node, name, required);
  if (item?.children.length) throw new DataError("non_scalar_element");
  const text = item?.text.trim() || null;
  if (required && text === null) throw new DataError("missing_value");
  return text;
}
