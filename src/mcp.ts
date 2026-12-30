#!/usr/bin/env node
import { createInterface } from "node:readline";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

import {
  auditLicenses,
  correlateVulnerabilities,
  parseAuto,
  parseOpenVexWaivers,
  validateBsiTr03183_2,
  type KevEntry,
  type OsvVulnRecord,
} from "../vendor/eu-compliance-core/src/index.ts";
import { DOC_TEMPLATES, generateAnnexViiDossier, type DocLanguage } from "./dossier.ts";
import { buildEnisaSrpDraft } from "./enisa_srp.ts";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const TOOL_DEFINITIONS = [
  {
    name: "audit_sbom_cra",
    description:
      "Parse CycloneDX/SPDX/manifest content, score BSI TR-03183-2 completeness (0-100), and summarize SPDX license risks.",
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: { type: "string", description: "Raw SBOM or lockfile text/JSON." },
        filenameHint: { type: "string", description: "Optional filename hint (e.g. Cargo.lock)." },
        minBsiScore: { type: "number", description: "Pass threshold (default 70)." },
      },
    },
  },
  {
    name: "check_kev_article14",
    description:
      "Correlate SBOM components against provided OSV and CISA KEV snapshots and OpenVEX waivers to evaluate EU CRA Article 14 24h triggers.",
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: { type: "string" },
        osvByRef: { type: "object" },
        kevEntries: { type: "array", items: { type: "object" } },
        vexJson: { type: "string" },
      },
    },
  },
  {
    name: "draft_enisa_srp_json",
    description:
      "Generate a 41-field ENISA Single Reporting Platform (SRP) Article 14 draft JSON with UTC 24h/72h/14d/30d deadlines. Technical prep aid only, not legal advice.",
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: { type: "string" },
        awarenessIso: { type: "string" },
        manufacturerName: { type: "string" },
        memberState: { type: "string" },
        kevEntries: { type: "array", items: { type: "object" } },
        osvByRef: { type: "object" },
      },
    },
  },
  {
    name: "generate_annex_vii_preview",
    description:
      "Generate a multilingual (en, de, fr, es, pt) EU CRA Annex VII technical dossier preview and SHA-256 bundle digest.",
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: { type: "string" },
        lang: { type: "string", enum: ["en", "de", "fr", "es", "pt"] },
        manufacturerName: { type: "string" },
      },
    },
  },
];

function mapFromOsvRecord(obj: unknown): Map<string, OsvVulnRecord[]> {
  const map = new Map<string, OsvVulnRecord[]>();
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return map;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (Array.isArray(v)) map.set(k, v as OsvVulnRecord[]);
  }
  return map;
}

function mapFromKevList(list: unknown): Map<string, KevEntry> {
  const map = new Map<string, KevEntry>();
  if (!Array.isArray(list)) return map;
  for (const item of list) {
    if (item && typeof item === "object" && typeof (item as KevEntry).cveID === "string") {
      const entry = item as KevEntry;
      map.set(entry.cveID.toUpperCase(), entry);
    }
  }
  return map;
}

export async function handleMcpMessage(
  msg: JsonRpcRequest
): Promise<JsonRpcResponse | null> {
  if (msg.method === "notifications/initialized" || msg.id === undefined) {
    return null;
  }
  const id = msg.id ?? null;

  try {
    if (msg.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "cra-gate-mcp", version: "0.1.0" },
        },
      };
    }

    if (msg.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: TOOL_DEFINITIONS },
      };
    }

    if (msg.method === "tools/call") {
      const params = msg.params ?? {};
      const name = typeof params.name === "string" ? params.name : "";
      const args =
        params.arguments && typeof params.arguments === "object"
          ? (params.arguments as Record<string, unknown>)
          : {};
      const content = typeof args.content === "string" ? args.content : "";
      if (!content) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "Missing required argument: content" },
        };
      }

      const sbom = parseAuto(
        content,
        typeof args.filenameHint === "string" ? args.filenameHint : undefined
      );

      if (name === "audit_sbom_cra") {
        const minBsi = typeof args.minBsiScore === "number" ? args.minBsiScore : 70;
        const bsiResult = validateBsiTr03183_2(sbom, minBsi);
        const licenseRisks = auditLicenses(sbom.components);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    format: sbom.format,
                    componentCount: sbom.components.length,
                    bsiResult,
                    licenseSummary: {
                      critical: licenseRisks.filter((l) => l.risk === "critical").length,
                      high: licenseRisks.filter((l) => l.risk === "high").length,
                      medium: licenseRisks.filter((l) => l.risk === "medium").length,
                      low: licenseRisks.filter((l) => l.risk === "low").length,
                    },
                  },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }

      if (name === "check_kev_article14") {
        const osvMap = mapFromOsvRecord(args.osvByRef);
        const kevMap = mapFromKevList(args.kevEntries);
        const waivers =
          typeof args.vexJson === "string" ? parseOpenVexWaivers(args.vexJson) : [];
        const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, waivers);
        const kevCount = findings.filter((f) => f.craArticle14Trigger).length;
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  { article14Triggered: kevCount > 0, kevCount, findings },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }

      if (name === "draft_enisa_srp_json") {
        const bsiResult = validateBsiTr03183_2(sbom);
        const osvMap = mapFromOsvRecord(args.osvByRef);
        const kevMap = mapFromKevList(args.kevEntries);
        const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, []);
        const draft = buildEnisaSrpDraft({
          sbom,
          bsiResult,
          findings,
          awarenessIso:
            typeof args.awarenessIso === "string" ? args.awarenessIso : undefined,
          manufacturerName:
            typeof args.manufacturerName === "string" ? args.manufacturerName : undefined,
          memberState: typeof args.memberState === "string" ? args.memberState : undefined,
        });
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(draft, null, 2) }] },
        };
      }

      if (name === "generate_annex_vii_preview") {
        const rawLang = typeof args.lang === "string" ? args.lang.toLowerCase() : "en";
        const lang: DocLanguage = rawLang in DOC_TEMPLATES ? (rawLang as DocLanguage) : "en";
        const bsiResult = validateBsiTr03183_2(sbom);
        const licenseRisks = auditLicenses(sbom.components);
        const enisaDraft = buildEnisaSrpDraft({ sbom, bsiResult, findings: [] });
        const dossier = generateAnnexViiDossier({
          sbom,
          bsiResult,
          vulns: [],
          licenseRisks,
          enisaDraft,
          lang,
          manufacturerName:
            typeof args.manufacturerName === "string" ? args.manufacturerName : undefined,
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    language: dossier.language,
                    bundleDigest: dossier.manifest.bundleDigest,
                    title: dossier.docTemplate.title,
                    htmlBytes: Buffer.byteLength(dossier.html, "utf8"),
                    disclaimer: dossier.docTemplate.disclaimerLabel,
                  },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${name}` },
      };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Unsupported method: ${msg.method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32000,
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isMain) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const res = await handleMcpMessage(req);
      if (res) process.stdout.write(JSON.stringify(res) + "\n");
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Invalid JSON" },
        }) + "\n"
      );
    }
  });
}
