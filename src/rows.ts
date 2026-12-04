import {
  batchFromColumns,
  defineRowTransformFunction,
  FunctionStability,
  int32,
  parentRowsMetadata,
  schema,
  utf8,
  type VgiDataType,
  type VgiField,
} from "@query-farm/vgi";
import { column, objectTags } from "./meta.ts";
import { DataError } from "./xml.ts";
export type Row = Record<string, unknown>;
export type Field = [string, VgiDataType, string, string];
export type Spec = {
  name: string;
  title: string;
  description: string;
  doc: string;
  fields: Field[];
  inputType?: VgiDataType;
  inputName?: string;
  inputDoc: string;
  args?: Record<string, { value: number; min: number; max: number; doc: string }>;
  run: (input: string | Uint8Array, args: Record<string, number>) => Promise<Row[]> | Row[];
  example: string;
  expected: unknown[][];
  volatile?: boolean;
};
export function reader(spec: Spec) {
  const fields: VgiField[] = [
    ...spec.fields.map(([name, type, , comment]) => column(name, type, comment)),
    column("error", utf8(), "Failure code; NULL on a successful row. Invalid input produces one error row."),
  ];
  const output = schema(fields);
  const args = Object.entries(spec.args ?? {});
  const docs =
    spec.doc +
    " NULL input produces one null_input error row. Empty successful documents may produce zero rows; use LEFT JOIN LATERAL to retain their source. Input is never interpreted as a filesystem path. The README documents bounds and format coverage.";
  return defineRowTransformFunction<Record<string, number>>({
    name: spec.name,
    description: spec.description,
    args: { [spec.inputName ?? "input"]: spec.inputType ?? utf8() },
    namedArgs: Object.fromEntries(args.map(([key]) => [key, int32])),
    argDefaults: Object.fromEntries(args.map(([key, item]) => [key, item.value])),
    argConstraints: Object.fromEntries(args.map(([key, item]) => [key, { ge: item.min, le: item.max }])),
    argDocs: {
      [spec.inputName ?? "input"]: spec.inputDoc,
      ...Object.fromEntries(args.map(([key, item]) => [key, item.doc])),
    },
    inputRowsPerCall: 1,
    maxWorkers: 1,
    stability: spec.volatile ? FunctionStability.VOLATILE : FunctionStability.CONSISTENT,
    onBind: () => ({ outputSchema: output }),
    process: async (params, batch, out) => {
      const inputs = batch.getChildAt(0);
      const allRows: Row[] = [],
        parents: number[] = [];
      for (let i = 0; i < batch.numRows; i++) {
        let rows: Row[];
        try {
          const input = inputs?.get(i) as string | Uint8Array | null;
          if (input == null) throw new DataError("null_input");
          rows = await spec.run(input, params.args);
        } catch (error) {
          rows = [{ error: error instanceof DataError ? error.message : "invalid_input" }];
        }
        for (const row of rows) {
          allRows.push(row);
          parents.push(i);
        }
      }
      // The pinned row-transform protocol requires exactly one reply batch,
      // including a zero-row batch for successful empty results.
      const columns = Object.fromEntries(fields.map((f) => [f.name, allRows.map((row) => row[f.name] ?? null)]));
      out.emit(batchFromColumns(columns, output), parentRowsMetadata(parents, allRows.length));
    },
    examples: [
      { sql: spec.example, description: spec.title },
      {
        sql: `SELECT error FROM dmarc.main.${spec.name}(NULL) ORDER BY error`,
        description: "Preserve a NULL input as a diagnostic row",
      },
    ],
    tags: {
      ...objectTags({
        title: spec.title,
        category: "analysis",
        keywords: `${spec.name}, SQL, XML, audit`,
        docLlm: docs,
        docMd: `## ${spec.title}\n\n${spec.description}\n\n${docs}`,
      }),
      "vgi.result_columns_schema": JSON.stringify([
        ...spec.fields.map(([name, , type, description]) => ({ name, type, description })),
        { name: "error", type: "VARCHAR", description: "Failure code; NULL on success." },
      ]),
      "vgi.executable_examples": JSON.stringify([
        { description: spec.title, sql: spec.example, expected_result: spec.expected },
      ]),
    },
  });
}
