/**
 * Deterministic OpenAPI 3.1 -> TypeScript type generator for the Sentinel Console.
 *
 * Usage:
 *   node scripts/gen-api-types.ts          # write src/lib/api-types.gen.ts
 *   node scripts/gen-api-types.ts --check  # fail if checked-in types are stale
 *
 * Zero external dependencies — runs natively on Node >= 26.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..");
const specPath = join(repoRoot, "api", "api", "openapi.yaml");
const outPath = join(here, "..", "src", "lib", "api-types.gen.ts");

/* ===================== Minimal Deterministic YAML Parser ===================== */

interface Line {
  indent: number;
  text: string;
  lineNo: number;
}

function stripComment(raw: string): string {
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === "\\" && quote === '"') {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i);
    }
  }
  return raw;
}

function tokenizeLines(src: string): Line[] {
  const out: Line[] = [];
  const rawLines = src.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < rawLines.length; i++) {
    const stripped = stripComment(rawLines[i]).trimEnd();
    if (!stripped.trim()) continue;
    const indent = stripped.length - stripped.trimStart().length;
    out.push({ indent, text: stripped.trimStart(), lineNo: i + 1 });
  }
  return out;
}

function parseScalar(raw: string): unknown {
  const s = raw.trim();
  if (s === "" || s === "null" || s === "~") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "{}") return {};
  if (s === "[]") return [];
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    if (s.startsWith('"')) return JSON.parse(s);
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (/^-?\d+$/.test(s)) return Number.parseInt(s, 10);
  if (/^-?\d+\.\d+$/.test(s)) return Number.parseFloat(s);
  if (s.startsWith("[") && s.endsWith("]")) return parseFlowSeq(s.slice(1, -1));
  if (s.startsWith("{") && s.endsWith("}")) return parseFlowMap(s.slice(1, -1));
  return s;
}

function splitFlow(inner: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "[" || ch === "{") depth++;
    else if (ch === "]" || ch === "}") depth--;
    else if (ch === "," && depth === 0) {
      parts.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function parseFlowSeq(inner: string): unknown[] {
  if (!inner.trim()) return [];
  return splitFlow(inner).map(parseScalar);
}

function findMappingColon(text: string): number {
  let quote: string | null = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "[" || ch === "{") depth++;
    else if (ch === "]" || ch === "}") depth--;
    else if (ch === ":" && depth === 0 && (i + 1 === text.length || text[i + 1] === " ")) {
      return i;
    }
  }
  return -1;
}

function parseFlowMap(inner: string): Record<string, unknown> {
  const obj: Record<string, unknown> = {};
  if (!inner.trim()) return obj;
  for (const part of splitFlow(inner)) {
    const idx = findMappingColon(part);
    if (idx < 0) throw new Error(`Invalid flow map entry: ${part}`);
    const key = String(parseScalar(part.slice(0, idx)));
    obj[key] = parseScalar(part.slice(idx + 1));
  }
  return obj;
}

function parseYaml(src: string): Record<string, unknown> {
  const lines = tokenizeLines(src);
  let pos = 0;

  function parseBlockScalar(indicator: string, parentIndent: number): string {
    const folded = indicator.startsWith(">");
    const strip = indicator.endsWith("-");
    const chunks: string[] = [];
    let blockIndent = -1;
    while (pos < lines.length && lines[pos].indent > parentIndent) {
      if (blockIndent < 0) blockIndent = lines[pos].indent;
      const extra = " ".repeat(Math.max(0, lines[pos].indent - blockIndent));
      chunks.push(extra + lines[pos].text);
      pos++;
    }
    const joined = folded ? chunks.join(" ") : chunks.join("\n");
    return strip ? joined : joined + "\n";
  }

  function isBlockScalar(valRaw: string): boolean {
    return /^[>|][+-]?$/.test(valRaw);
  }

  function parseBlock(minIndent: number): unknown {
    if (pos >= lines.length || lines[pos].indent < minIndent) return null;
    const baseIndent = lines[pos].indent;
    if (lines[pos].text.startsWith("- ") || lines[pos].text === "-") {
      return parseSeq(baseIndent);
    }
    return parseMap(baseIndent);
  }

  function parseSeq(seqIndent: number): unknown[] {
    const arr: unknown[] = [];
    while (pos < lines.length && lines[pos].indent === seqIndent && (lines[pos].text.startsWith("- ") || lines[pos].text === "-")) {
      const line = lines[pos];
      pos++;
      const rest = line.text === "-" ? "" : line.text.slice(2).trimStart();
      if (!rest) {
        arr.push(parseBlock(seqIndent + 1));
        continue;
      }
      const colonIdx = findMappingColon(rest);
      if (colonIdx >= 0 && !rest.startsWith("{") && !rest.startsWith("[")) {
        const itemIndent = seqIndent + 2;
        const obj: Record<string, unknown> = {};
        const key = String(parseScalar(rest.slice(0, colonIdx)));
        const valRaw = rest.slice(colonIdx + 1).trim();
        obj[key] = isBlockScalar(valRaw)
          ? parseBlockScalar(valRaw, itemIndent)
          : valRaw
            ? parseScalar(valRaw)
            : parseBlock(itemIndent + 1);
        while (pos < lines.length && lines[pos].indent >= itemIndent) {
          if (lines[pos].indent > itemIndent) {
            throw new Error(`Unexpected indent at line ${lines[pos].lineNo}`);
          }
          const sub = lines[pos];
          const subColon = findMappingColon(sub.text);
          if (subColon < 0) break;
          pos++;
          const subKey = String(parseScalar(sub.text.slice(0, subColon)));
          const subVal = sub.text.slice(subColon + 1).trim();
          obj[subKey] = isBlockScalar(subVal)
            ? parseBlockScalar(subVal, itemIndent)
            : subVal
              ? parseScalar(subVal)
              : parseBlock(itemIndent + 1);
        }
        arr.push(obj);
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return arr;
  }

  function parseMap(mapIndent: number): Record<string, unknown> {
    const obj: Record<string, unknown> = {};
    while (pos < lines.length && lines[pos].indent === mapIndent) {
      const line = lines[pos];
      if (line.text.startsWith("- ") || line.text === "-") break;
      const colonIdx = findMappingColon(line.text);
      if (colonIdx < 0) {
        throw new Error(`Expected mapping key at line ${line.lineNo}: ${line.text}`);
      }
      pos++;
      const key = String(parseScalar(line.text.slice(0, colonIdx)));
      const valRaw = line.text.slice(colonIdx + 1).trim();
      if (isBlockScalar(valRaw)) {
        obj[key] = parseBlockScalar(valRaw, mapIndent);
      } else if (valRaw) {
        obj[key] = parseScalar(valRaw);
      } else if (pos < lines.length && lines[pos].indent > mapIndent) {
        obj[key] = parseBlock(mapIndent + 1);
      } else if (pos < lines.length && lines[pos].indent === mapIndent && (lines[pos].text.startsWith("- ") || lines[pos].text === "-")) {
        obj[key] = parseSeq(mapIndent);
      } else {
        obj[key] = null;
      }
    }
    return obj;
  }

  return parseBlock(0) as Record<string, unknown>;
}

/* =========================== TypeScript Emitter ============================ */

type Schema = Record<string, unknown>;

interface OpenAPIDoc {
  paths?: Record<string, Record<string, Record<string, unknown>>>;
  components?: {
    schemas?: Record<string, Schema>;
    parameters?: Record<string, Record<string, unknown>>;
  };
}

function quoteProp(name: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) ? name : JSON.stringify(name);
}

function refTarget(ref: string): string {
  const schemaMatch = /^#\/components\/schemas\/(.+)$/.exec(ref);
  if (schemaMatch) return `components["schemas"][${JSON.stringify(schemaMatch[1])}]`;
  const paramMatch = /^#\/components\/parameters\/(.+)$/.exec(ref);
  if (paramMatch) return `components["parameters"][${JSON.stringify(paramMatch[1])}]`;
  return "unknown";
}

function emitSchema(schema: Schema | undefined, indent: string): string {
  if (!schema) return "unknown";
  if (typeof schema.$ref === "string") return refTarget(schema.$ref);

  if (Array.isArray(schema.enum)) {
    return schema.enum.map((v) => JSON.stringify(v)).join(" | ");
  }

  const rawType = schema.type;
  if (Array.isArray(rawType)) {
    return rawType
      .map((t) => (t === "null" ? "null" : emitSchema({ ...schema, type: t }, indent)))
      .join(" | ");
  }

  const nullable = schema.nullable === true;
  let rendered = "unknown";

  if (rawType === "string") {
    rendered = "string";
  } else if (rawType === "integer" || rawType === "number") {
    rendered = "number";
  } else if (rawType === "boolean") {
    rendered = "boolean";
  } else if (rawType === "array") {
    const itemType = emitSchema(schema.items as Schema | undefined, indent);
    rendered = itemType.includes(" | ") ? `(${itemType})[]` : `${itemType}[]`;
  } else if (rawType === "object" || schema.properties || schema.additionalProperties !== undefined) {
    const props = (schema.properties ?? {}) as Record<string, Schema>;
    const propNames = Object.keys(props);
    const req = new Set(Array.isArray(schema.required) ? (schema.required as string[]) : []);
    if (propNames.length === 0) {
      if (schema.additionalProperties === true || schema.additionalProperties === undefined) {
        rendered = "Record<string, unknown>";
      } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
        rendered = `Record<string, ${emitSchema(schema.additionalProperties as Schema, indent)}>`;
      } else {
        rendered = "Record<string, never>";
      }
    } else {
      const nextIndent = indent + "  ";
      const lines = propNames.map((name) => {
        const opt = req.has(name) ? "" : "?";
        return `${nextIndent}${quoteProp(name)}${opt}: ${emitSchema(props[name], nextIndent)};`;
      });
      if (schema.additionalProperties === true) {
        lines.push(`${nextIndent}[key: string]: unknown;`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
        lines.push(`${nextIndent}[key: string]: ${emitSchema(schema.additionalProperties as Schema, nextIndent)};`);
      }
      rendered = `{\n${lines.join("\n")}\n${indent}}`;
    }
  }

  return nullable ? `${rendered} | null` : rendered;
}

function resolveParam(doc: OpenAPIDoc, raw: Record<string, unknown>): Record<string, unknown> {
  if (typeof raw.$ref === "string") {
    const match = /^#\/components\/parameters\/(.+)$/.exec(raw.$ref);
    if (match && doc.components?.parameters?.[match[1]]) {
      return doc.components.parameters[match[1]];
    }
  }
  return raw;
}

function generate(doc: OpenAPIDoc): string {
  const out: string[] = [
    "// Generated by console/scripts/gen-api-types.ts from api/api/openapi.yaml.",
    "// Do not hand-edit. Run `npm run gen:api-types` in console/ to regenerate.",
    "",
    "export interface components {",
    "  schemas: {"
  ];

  const schemas = doc.components?.schemas ?? {};
  for (const name of Object.keys(schemas)) {
    out.push(`    ${quoteProp(name)}: ${emitSchema(schemas[name], "    ")};`);
  }
  out.push("  };");

  out.push("  parameters: {");
  const params = doc.components?.parameters ?? {};
  for (const name of Object.keys(params)) {
    const p = params[name];
    out.push(`    ${quoteProp(name)}: ${emitSchema(p.schema as Schema | undefined, "    ")};`);
  }
  out.push("  };");
  out.push("}");
  out.push("");

  out.push("export interface paths {");
  const paths = doc.paths ?? {};
  const methods = ["get", "post", "put", "patch", "delete"];
  for (const pathName of Object.keys(paths)) {
    const pathItem = paths[pathName];
    out.push(`  ${JSON.stringify(pathName)}: {`);
    for (const method of methods) {
      const op = pathItem[method];
      if (!op) continue;
      out.push(`    ${method}: {`);
      const opParams = (Array.isArray(op.parameters) ? op.parameters : []) as Record<string, unknown>[];
      const queryParams = opParams
        .map((p) => resolveParam(doc, p))
        .filter((p) => p.in === "query");
      if (queryParams.length > 0) {
        out.push("      query?: {");
        for (const qp of queryParams) {
          const opt = qp.required === true ? "" : "?";
          out.push(`        ${quoteProp(String(qp.name))}${opt}: ${emitSchema(qp.schema as Schema | undefined, "        ")};`);
        }
        out.push("      };");
      }
      const reqSchema = ((op.requestBody as Record<string, unknown> | undefined)?.content as Record<string, Record<string, unknown>> | undefined)?.["application/json"]?.schema as Schema | undefined;
      if (reqSchema) {
        out.push(`      requestBody: ${emitSchema(reqSchema, "      ")};`);
      }
      const responses = (op.responses ?? {}) as Record<string, Record<string, unknown>>;
      out.push("      responses: {");
      for (const code of Object.keys(responses)) {
        const resSchema = ((responses[code]?.content as Record<string, Record<string, unknown>> | undefined)?.["application/json"]?.schema) as Schema | undefined;
        out.push(`        ${quoteProp(code)}: ${resSchema ? emitSchema(resSchema, "        ") : "void"};`);
      }
      out.push("      };");
      out.push("    };");
    }
    out.push("  };");
  }
  out.push("}");
  out.push("");

  return out.join("\n");
}

const yamlText = readFileSync(specPath, "utf8");
const parsed = parseYaml(yamlText) as OpenAPIDoc;
const generated = generate(parsed);

if (process.argv.includes("--check")) {
  let existing = "";
  try {
    existing = readFileSync(outPath, "utf8");
  } catch {
    console.error(`Missing generated OpenAPI types file: ${outPath}`);
    console.error("Run `npm run gen:api-types` inside console/.");
    process.exit(1);
  }
  if (existing !== generated) {
    console.error("console/src/lib/api-types.gen.ts is out of date with api/api/openapi.yaml.");
    console.error("Run `npm run gen:api-types` inside console/.");
    process.exit(1);
  }
  console.log(`api-types.gen.ts OK — ${Object.keys(parsed.components?.schemas ?? {}).length} schemas, ${Object.keys(parsed.paths ?? {}).length} paths.`);
} else if (process.argv.includes("--dump-json")) {
  process.stdout.write(JSON.stringify(parsed));
} else {
  writeFileSync(outPath, generated, "utf8");
  console.log(`Generated ${outPath} (${Object.keys(parsed.components?.schemas ?? {}).length} schemas, ${Object.keys(parsed.paths ?? {}).length} paths).`);
}
