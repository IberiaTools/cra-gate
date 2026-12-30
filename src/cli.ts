#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import {
  auditLicenses,
  correlateVulnerabilities,
  fetchCisaKevCatalog,
  parseAuto,
  parseOpenVexWaivers,
  queryOsvBatch,
  validateBsiTr03183_2,
  type AuditSummary,
  type KevEntry,
  type OsvVulnRecord,
  type VexWaiver,
} from "../vendor/eu-compliance-core/src/index.ts";
import { DOC_TEMPLATES, generateAnnexViiDossier, type DocLanguage } from "./dossier.ts";
import { buildEnisaSrpDraft, renderEnisaSrpWorksheet } from "./enisa_srp.ts";
import { validatePolarLicense } from "./polar_license.ts";
import { generateSarifReport } from "./sarif.ts";

interface CliFlags {
  vex?: string;
  minBsi: number;
  failOnKev: boolean;
  offline: boolean;
  kevFixture?: string;
  osvFixture?: string;
  polarKey?: string;
  polarOrg?: string;
  lang: DocLanguage;
  out?: string;
  json: boolean;
  worksheet: boolean;
}

function parseFlags(args: string[]): { positional: string[]; flags: CliFlags } {
  const positional: string[] = [];
  const flags: CliFlags = {
    minBsi: 70,
    failOnKev: false,
    offline: false,
    lang: "en",
    json: false,
    worksheet: false,
  };

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--vex" && args[i + 1]) flags.vex = args[++i];
    else if (a === "--min-bsi" && args[i + 1]) flags.minBsi = Number(args[++i]);
    else if (a === "--fail-on-kev") flags.failOnKev = true;
    else if (a === "--offline") flags.offline = true;
    else if (a === "--kev-fixture" && args[i + 1]) flags.kevFixture = args[++i];
    else if (a === "--osv-fixture" && args[i + 1]) flags.osvFixture = args[++i];
    else if (a === "--polar-key" && args[i + 1]) flags.polarKey = args[++i];
    else if (a === "--polar-org" && args[i + 1]) flags.polarOrg = args[++i];
    else if (a === "--lang" && args[i + 1]) {
      const candidate = args[++i].toLowerCase();
      flags.lang = candidate in DOC_TEMPLATES ? (candidate as DocLanguage) : "en";
    } else if (a === "--out" && args[i + 1]) flags.out = args[++i];
    else if (a === "--json") flags.json = true;
    else if (a === "--worksheet") flags.worksheet = true;
    else if (!a.startsWith("--")) positional.push(a);
  }
  return { positional, flags };
}

function loadKevFixture(filePath: string): Map<string, KevEntry> {
  const raw = JSON.parse(readFileSync(filePath, "utf8")) as {
    vulnerabilities?: KevEntry[];
    kev?: KevEntry[];
  };
  const map = new Map<string, KevEntry>();
  const list = Array.isArray(raw.vulnerabilities)
    ? raw.vulnerabilities
    : Array.isArray(raw.kev)
      ? raw.kev
      : [];
  for (const item of list) {
    if (item?.cveID) map.set(item.cveID.toUpperCase(), item);
  }
  return map;
}

function loadOsvFixture(
  filePath: string,
  componentRefs: string[]
): Map<string, OsvVulnRecord[]> {
  const raw = JSON.parse(readFileSync(filePath, "utf8")) as {
    osvByRef?: Record<string, OsvVulnRecord[]>;
    osv?: Record<string, OsvVulnRecord[]>;
  };
  const source = raw.osvByRef ?? raw.osv ?? {};
  const map = new Map<string, OsvVulnRecord[]>();
  for (const ref of componentRefs) {
    if (Array.isArray(source[ref])) map.set(ref, source[ref]);
  }
  return map;
}

export async function runCli(argv: string[]): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const { positional, flags } = parseFlags(argv);
  const cmd = positional[0];
  const filePath = positional[1];

  if (!cmd || !filePath || !["audit", "sarif", "enisa-srp", "dossier"].includes(cmd)) {
    return {
      exitCode: 2,
      stdout: "",
      stderr:
        "Usage: cra-gate <audit|sarif|enisa-srp|dossier> <sbom-or-manifest> [--vex file] [--min-bsi 70] [--fail-on-kev] [--offline] [--kev-fixture file] [--osv-fixture file] [--polar-key key] [--polar-org org] [--lang en|de|fr|es|pt] [--out file] [--json] [--worksheet]",
    };
  }

  let content: string;
  try {
    content = readFileSync(resolve(filePath), "utf8");
  } catch (err) {
    return {
      exitCode: 2,
      stdout: "",
      stderr: `Failed to read input file "${filePath}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const sbom = parseAuto(content, basename(filePath));
  const bsiResult = validateBsiTr03183_2(sbom, flags.minBsi);
  const licenseRisks = auditLicenses(sbom.components);

  let vexWaivers: VexWaiver[] = [];
  if (flags.vex) {
    try {
      vexWaivers = parseOpenVexWaivers(readFileSync(resolve(flags.vex), "utf8"));
    } catch (err) {
      return {
        exitCode: 2,
        stdout: "",
        stderr: `Failed to read VEX file "${flags.vex}": ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  let kevMap = new Map<string, KevEntry>();
  let osvMap = new Map<string, OsvVulnRecord[]>();

  if (flags.kevFixture) {
    kevMap = loadKevFixture(resolve(flags.kevFixture));
  } else if (!flags.offline) {
    try {
      kevMap = await fetchCisaKevCatalog();
    } catch {
      kevMap = new Map<string, KevEntry>();
    }
  }

  if (flags.osvFixture) {
    osvMap = loadOsvFixture(
      resolve(flags.osvFixture),
      sbom.components.map((c) => c.ref)
    );
  } else if (!flags.offline) {
    try {
      osvMap = await queryOsvBatch(sbom.components);
    } catch {
      osvMap = new Map<string, OsvVulnRecord[]>();
    }
  }

  const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, vexWaivers);
  const kevCount = findings.filter((f) => f.craArticle14Trigger).length;
  const waivedCount = findings.filter((f) => f.waived).length;

  const summary: AuditSummary = {
    totalComponents: sbom.components.length,
    bsiScore: bsiResult.score,
    bsiPassed: bsiResult.passed,
    totalVulns: findings.length,
    kevCount,
    waivedCount,
    article14Triggered: kevCount > 0,
    criticalLicenseCount: licenseRisks.filter((l) => l.risk === "critical").length,
    highLicenseCount: licenseRisks.filter((l) => l.risk === "high").length,
    unknownLicenseCount: licenseRisks.filter((l) => l.category === "unknown").length,
  };

  if (cmd === "sarif") {
    const sarif = generateSarifReport(sbom, bsiResult, findings, licenseRisks, basename(filePath));
    const jsonText = JSON.stringify(sarif, null, 2);
    if (flags.out) writeFileSync(resolve(flags.out), jsonText, "utf8");
    return {
      exitCode: flags.failOnKev && kevCount > 0 ? 1 : 0,
      stdout: flags.out ? `SARIF 2.1.0 written to ${flags.out} (${sarif.runs[0].results.length} results)` : jsonText,
      stderr: "",
    };
  }

  if (cmd === "enisa-srp") {
    const draft = buildEnisaSrpDraft({ sbom, bsiResult, findings });
    const output = flags.worksheet ? renderEnisaSrpWorksheet(draft) : JSON.stringify(draft, null, 2);
    if (flags.out) writeFileSync(resolve(flags.out), output, "utf8");
    return {
      exitCode: 0,
      stdout: flags.out ? `ENISA SRP 41-field draft written to ${flags.out}` : output,
      stderr: "",
    };
  }

  if (cmd === "dossier") {
    const license = await validatePolarLicense(flags.polarKey, flags.polarOrg);
    const enisaDraft = buildEnisaSrpDraft({ sbom, bsiResult, findings });
    const dossier = generateAnnexViiDossier({
      sbom,
      bsiResult,
      vulns: findings,
      licenseRisks,
      enisaDraft,
      lang: flags.lang,
    });
    if (flags.out) writeFileSync(resolve(flags.out), dossier.html, "utf8");
    const stdout = flags.json
      ? JSON.stringify({
          license,
          language: dossier.language,
          bundleDigest: dossier.manifest.bundleDigest,
          out: flags.out ?? null,
        })
      : flags.out
        ? `Annex VII dossier (${dossier.language}) written to ${flags.out} | digest=${dossier.manifest.bundleDigest}`
        : dossier.html;
    return { exitCode: 0, stdout, stderr: "" };
  }

  // Default: audit
  const failedPolicy = !bsiResult.passed || (flags.failOnKev && kevCount > 0);
  const stdout = flags.json
    ? JSON.stringify({ summary, bsiResult, findings, licenseRisks }, null, 2)
    : [
        `CRA-Gate Audit: ${basename(filePath)} (${sbom.format})`,
        `  Components:       ${summary.totalComponents}`,
        `  BSI TR-03183-2:   ${summary.bsiScore}/100 (threshold ${flags.minBsi}) [${summary.bsiPassed ? "PASS" : "FAIL"}]`,
        `  Vulnerabilities:  ${summary.totalVulns} (${summary.waivedCount} waived)`,
        `  CISA KEV Art.14:  ${summary.kevCount} [${summary.article14Triggered ? "24H CLOCK TRIGGERED" : "CLEAR"}]`,
        `  License Risks:    critical=${summary.criticalLicenseCount} high=${summary.highLicenseCount} unknown=${summary.unknownLicenseCount}`,
        "  Notice: Technical evidence tool only — not legal advice or CE certification.",
      ].join("\n");

  return { exitCode: failedPolicy ? 1 : 0, stdout, stderr: "" };
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isMain) {
  runCli(process.argv.slice(2)).then((res) => {
    if (res.stdout) process.stdout.write(res.stdout + "\n");
    if (res.stderr) process.stderr.write(res.stderr + "\n");
    process.exitCode = res.exitCode;
  });
}
