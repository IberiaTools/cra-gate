import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import {
  auditLicenses,
  correlateVulnerabilities,
  parseAuto,
  parseOpenVexWaivers,
  validateBsiTr03183_2,
  type KevEntry,
  type OsvVulnRecord,
} from "../vendor/eu-compliance-core/src/index.ts";
import { runCli } from "../src/cli.ts";
import {
  DOC_TEMPLATES,
  computeSha256Manifest,
  generateAnnexViiDossier,
  type DocLanguage,
} from "../src/dossier.ts";
import { buildEnisaSrpDraft, renderEnisaSrpWorksheet } from "../src/enisa_srp.ts";
import { handleMcpMessage } from "../src/mcp.ts";
import { POLAR_TIMEOUT_MS, validatePolarLicense } from "../src/polar_license.ts";
import { generateSarifReport } from "../src/sarif.ts";

const ROOT = resolve(import.meta.dirname, "..");
const FIX = (name: string) => join(ROOT, "fixtures", name);

function loadMockFeeds() {
  const raw = JSON.parse(readFileSync(FIX("mock-kev-osv.json"), "utf8")) as {
    vulnerabilities: KevEntry[];
    osvByRef: Record<string, OsvVulnRecord[]>;
  };
  const kevMap = new Map<string, KevEntry>(
    raw.vulnerabilities.map((k) => [k.cveID.toUpperCase(), k])
  );
  const osvMap = new Map<string, OsvVulnRecord[]>(Object.entries(raw.osvByRef));
  return { kevMap, osvMap };
}

// 1. Fixture 1: CycloneDX Node
test("fixture cyclonedx-node.json scores 100 on BSI TR-03183-2", () => {
  const sbom = parseAuto(readFileSync(FIX("cyclonedx-node.json"), "utf8"), "cyclonedx-node.json");
  const bsi = validateBsiTr03183_2(sbom);
  assert.equal(sbom.format, "cyclonedx");
  assert.equal(bsi.score, 100);
  assert.equal(bsi.passed, true);
});

// 2. Fixture 2: SPDX Python flags AGPL
test("fixture spdx-python.json parses SPDX-2.3 and detects critical AGPL license", () => {
  const sbom = parseAuto(readFileSync(FIX("spdx-python.json"), "utf8"), "spdx-python.json");
  const lic = auditLicenses(sbom.components);
  assert.equal(sbom.format, "spdx");
  assert.ok(lic.some((x) => x.name === "report-engine-agpl" && x.risk === "critical"));
});

// 3. Fixture 3: go.mod
test("fixture go.mod parses direct and indirect modules", () => {
  const sbom = parseAuto(readFileSync(FIX("go.mod"), "utf8"), "go.mod");
  assert.equal(sbom.format, "go-mod");
  assert.equal(sbom.components.length, 3);
  assert.equal(sbom.components.filter((c) => c.direct).length, 2);
});

// 4. Fixture 4: Cargo.lock
test("fixture Cargo.lock extracts crate hashes", () => {
  const sbom = parseAuto(readFileSync(FIX("Cargo.lock"), "utf8"), "Cargo.lock");
  assert.equal(sbom.format, "cargo-lock");
  assert.equal(sbom.components.length, 2);
  assert.equal(sbom.components[0].hashes[0].alg, "SHA-256");
});

// 5. Fixture 5: CycloneDX KEV alert triggers CRA Article 14
test("fixture cyclonedx-kev-alert.json triggers Article 14 with mocked KEV/OSV", () => {
  const sbom = parseAuto(
    readFileSync(FIX("cyclonedx-kev-alert.json"), "utf8"),
    "cyclonedx-kev-alert.json"
  );
  const { kevMap, osvMap } = loadMockFeeds();
  const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, []);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].inCisaKev, true);
  assert.equal(findings[0].craArticle14Trigger, true);
});

// 6. OpenVEX waiver clears Article 14 trigger
test("sample-vex.json waives KEV match and clears Article 14 trigger", () => {
  const sbom = parseAuto(
    readFileSync(FIX("cyclonedx-kev-alert.json"), "utf8"),
    "cyclonedx-kev-alert.json"
  );
  const { kevMap, osvMap } = loadMockFeeds();
  const waivers = parseOpenVexWaivers(readFileSync(FIX("sample-vex.json"), "utf8"));
  const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, waivers);
  assert.equal(findings[0].waived, true);
  assert.equal(findings[0].craArticle14Trigger, false);
});

// 7. SARIF 2.1.0 report schema
test("generateSarifReport emits valid SARIF 2.1.0 with CRA-ART14-KEV and CRA-LIC-RISK", () => {
  const sbom = parseAuto(
    readFileSync(FIX("cyclonedx-kev-alert.json"), "utf8"),
    "cyclonedx-kev-alert.json"
  );
  const bsi = validateBsiTr03183_2(sbom);
  const { kevMap, osvMap } = loadMockFeeds();
  const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, []);
  const lic = auditLicenses(sbom.components);
  const sarif = generateSarifReport(sbom, bsi, findings, lic, "cyclonedx-kev-alert.json");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "CRA-Gate");
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === "CRA-ART14-KEV"));
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === "CRA-LIC-RISK"));
});

// 8. ENISA SRP 41-field draft & exact UTC deadline math
test("buildEnisaSrpDraft emits 41 fields and accurate +24h/+72h/+14d/+30d UTC timestamps", () => {
  const sbom = parseAuto(
    readFileSync(FIX("cyclonedx-kev-alert.json"), "utf8"),
    "cyclonedx-kev-alert.json"
  );
  const bsi = validateBsiTr03183_2(sbom);
  const { kevMap, osvMap } = loadMockFeeds();
  const findings = correlateVulnerabilities(sbom.components, osvMap, kevMap, []);
  const awareness = "2026-12-30T10:00:00.000Z";
  const draft = buildEnisaSrpDraft({
    sbom,
    bsiResult: bsi,
    findings,
    awarenessIso: awareness,
    manufacturerName: "AnnexGate Example GmbH",
    memberState: "DE",
  });
  assert.equal(draft.fieldCount, 41);
  assert.equal(Object.keys(draft.fields).length, 41);
  assert.equal(draft.deadlinesUtc.earlyWarning24hDue, "2026-12-31T10:00:00.000Z");
  assert.equal(draft.deadlinesUtc.notification72hDue, "2027-01-02T10:00:00.000Z");
  assert.equal(draft.deadlinesUtc.finalReport14dDue, "2027-01-13T10:00:00.000Z");
  assert.equal(draft.deadlinesUtc.finalReport30dDue, "2027-01-29T10:00:00.000Z");
  assert.equal(draft.notificationStage, "early_warning_24h");
  assert.match(draft.disclaimer, /Not legal advice/i);
});

// 9. ENISA SRP plain-text worksheet render
test("renderEnisaSrpWorksheet outputs copy-ready text containing all 41 keys", () => {
  const sbom = parseAuto(readFileSync(FIX("cyclonedx-node.json"), "utf8"), "cyclonedx-node.json");
  const draft = buildEnisaSrpDraft({
    sbom,
    bsiResult: validateBsiTr03183_2(sbom),
    findings: [],
  });
  const ws = renderEnisaSrpWorksheet(draft);
  assert.match(ws, /srp_01_report_id:/);
  assert.match(ws, /srp_41_human_legal_signoff_required: true/);
});

// 10. Annex VII dossier multilingual parity (5 languages)
test("generateAnnexViiDossier supports all 5 languages (en, de, fr, es, pt) with parity", () => {
  const sbom = parseAuto(readFileSync(FIX("cyclonedx-node.json"), "utf8"), "cyclonedx-node.json");
  const bsi = validateBsiTr03183_2(sbom);
  const lic = auditLicenses(sbom.components);
  const enisaDraft = buildEnisaSrpDraft({ sbom, bsiResult: bsi, findings: [] });
  const baseKeys = Object.keys(DOC_TEMPLATES.en).sort();
  const langs: DocLanguage[] = ["en", "de", "fr", "es", "pt"];
  for (const lang of langs) {
    assert.deepEqual(Object.keys(DOC_TEMPLATES[lang]).sort(), baseKeys);
    const d = generateAnnexViiDossier({
      sbom,
      bsiResult: bsi,
      vulns: [],
      licenseRisks: lic,
      enisaDraft,
      lang,
    });
    assert.equal(d.language, lang);
    assert.match(d.html, new RegExp(`<html lang="${lang}">`));
    assert.match(d.html, /@media print/);
    assert.equal(d.manifest.bundleDigest.length, 64);
  }
});

// 11. SHA-256 manifest determinism
test("computeSha256Manifest returns deterministic SHA-256 digests", () => {
  const m1 = computeSha256Manifest({ "b.json": "2", "a.json": "1" });
  const m2 = computeSha256Manifest({ "a.json": "1", "b.json": "2" });
  assert.equal(m1.bundleDigest, m2.bundleDigest);
  assert.equal(m1.entries[0].name, "a.json");
});

// 12. Polar.sh license validation — Solo tier
test("validatePolarLicense grants solo tier on active Polar.sh response", async () => {
  assert.ok(POLAR_TIMEOUT_MS <= 15000);
  const status = await validatePolarLicense("key_solo_123", "org_001", {
    soloBenefitId: "ben_solo",
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ status: "granted", benefit_id: "ben_solo" }),
      text: async () => "",
    }),
  });
  assert.equal(status.valid, true);
  assert.equal(status.tier, "solo");
  assert.equal(status.source, "live");
});

// 13. Polar.sh license validation — Team tier
test("validatePolarLicense grants team tier when benefit_id matches team", async () => {
  const status = await validatePolarLicense("key_team_123", "org_001", {
    teamBenefitId: "ben_team",
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ status: "granted", benefit_id: "ben_team" }),
      text: async () => "",
    }),
  });
  assert.equal(status.valid, true);
  assert.equal(status.tier, "team");
});

// 14. Polar.sh license validation — revoked/expired rejected
test("validatePolarLicense rejects revoked or expired keys", async () => {
  const revoked = await validatePolarLicense("bad_key", "org_001", {
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ status: "revoked" }),
      text: async () => "",
    }),
  });
  assert.equal(revoked.valid, false);
  assert.equal(revoked.tier, "free");

  const expired = await validatePolarLicense("exp_key", "org_001", {
    nowMs: Date.parse("2027-01-01T00:00:00Z"),
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        status: "granted",
        expires_at: "2026-12-01T00:00:00Z",
      }),
      text: async () => "",
    }),
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.status, "expired");
});

// 15. Polar.sh offline cache fallback
test("validatePolarLicense falls back to fresh cache on network error", async () => {
  const status = await validatePolarLicense("key_cached", "org_001", {
    cachedStatus: {
      valid: true,
      tier: "team",
      status: "granted",
      source: "live",
      expiresAt: "2027-12-31T00:00:00Z",
      message: "cached",
    },
    nowMs: Date.parse("2026-12-30T12:00:00Z"),
    fetchFn: async () => {
      throw new Error("ECONNRESET");
    },
  });
  assert.equal(status.valid, true);
  assert.equal(status.tier, "team");
  assert.equal(status.source, "cache");
});

// 16. CLI audit exit code 0 (clean) and exit code 1 (KEV fail)
test("runCli returns exit 0 on clean SBOM and exit 1 on unwaived KEV with --fail-on-kev", async () => {
  const clean = await runCli(["audit", FIX("cyclonedx-node.json"), "--offline", "--json"]);
  assert.equal(clean.exitCode, 0);
  const cleanData = JSON.parse(clean.stdout);
  assert.equal(cleanData.summary.bsiScore, 100);

  const kevFail = await runCli([
    "audit",
    FIX("cyclonedx-kev-alert.json"),
    "--kev-fixture",
    FIX("mock-kev-osv.json"),
    "--osv-fixture",
    FIX("mock-kev-osv.json"),
    "--fail-on-kev",
    "--json",
  ]);
  assert.equal(kevFail.exitCode, 1);
  assert.equal(JSON.parse(kevFail.stdout).summary.article14Triggered, true);

  const kevWaived = await runCli([
    "audit",
    FIX("cyclonedx-kev-alert.json"),
    "--kev-fixture",
    FIX("mock-kev-osv.json"),
    "--osv-fixture",
    FIX("mock-kev-osv.json"),
    "--vex",
    FIX("sample-vex.json"),
    "--fail-on-kev",
  ]);
  assert.equal(kevWaived.exitCode, 0);
});

// 17. CLI sarif, enisa-srp, and dossier file outputs
test("runCli writes SARIF, ENISA SRP JSON, and multilingual Annex VII HTML", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cra-gate-test-"));
  try {
    const sarifOut = join(dir, "out.sarif.json");
    const srpOut = join(dir, "out.srp.json");
    const dossierOut = join(dir, "out.dossier.html");

    const r1 = await runCli(["sarif", FIX("cyclonedx-kev-alert.json"), "--offline", "--out", sarifOut]);
    assert.equal(r1.exitCode, 0);
    assert.equal(JSON.parse(readFileSync(sarifOut, "utf8")).version, "2.1.0");

    const r2 = await runCli(["enisa-srp", FIX("cyclonedx-kev-alert.json"), "--offline", "--out", srpOut]);
    assert.equal(r2.exitCode, 0);
    assert.equal(JSON.parse(readFileSync(srpOut, "utf8")).fieldCount, 41);

    const r3 = await runCli(["dossier", FIX("cyclonedx-node.json"), "--offline", "--lang", "de", "--out", dossierOut]);
    assert.equal(r3.exitCode, 0);
    assert.match(readFileSync(dossierOut, "utf8"), /EU-KONFORMITAETSERKLAERUNG/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// 18. CLI subprocess execution check
test("CLI subprocess runs cleanly via node src/cli.ts", () => {
  const out = execFileSync(
    process.execPath,
    [join(ROOT, "src", "cli.ts"), "audit", FIX("cyclonedx-node.json"), "--offline"],
    { encoding: "utf8" }
  );
  assert.match(out, /BSI TR-03183-2:\s+100\/100/);
});

// 19. MCP JSON-RPC initialize & tools/list
test("handleMcpMessage handles initialize and lists all 4 CRA-Gate tools", async () => {
  const init = await handleMcpMessage({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal((init?.result as { protocolVersion: string }).protocolVersion, "2024-11-05");

  const list = await handleMcpMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
  assert.equal(tools.length, 4);
  assert.deepEqual(
    tools.map((t) => t.name),
    [
      "audit_sbom_cra",
      "check_kev_article14",
      "draft_enisa_srp_json",
      "generate_annex_vii_preview",
    ]
  );

  const notif = await handleMcpMessage({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(notif, null);
});

// 20. MCP tools/call across audit, KEV, ENISA SRP, and Annex VII preview
test("handleMcpMessage executes all 4 tools cleanly", async () => {
  const cdx = readFileSync(FIX("cyclonedx-kev-alert.json"), "utf8");
  const { kevMap, osvMap } = loadMockFeeds();

  const t1 = await handleMcpMessage({
    jsonrpc: "2.0",
    id: 10,
    method: "tools/call",
    params: { name: "audit_sbom_cra", arguments: { content: cdx } },
  });
  const d1 = JSON.parse(((t1?.result as { content: Array<{ text: string }> }).content[0]).text);
  assert.equal(d1.bsiResult.score, 100);

  const t2 = await handleMcpMessage({
    jsonrpc: "2.0",
    id: 11,
    method: "tools/call",
    params: {
      name: "check_kev_article14",
      arguments: {
        content: cdx,
        osvByRef: Object.fromEntries(osvMap),
        kevEntries: Array.from(kevMap.values()),
      },
    },
  });
  const d2 = JSON.parse(((t2?.result as { content: Array<{ text: string }> }).content[0]).text);
  assert.equal(d2.article14Triggered, true);

  const t3 = await handleMcpMessage({
    jsonrpc: "2.0",
    id: 12,
    method: "tools/call",
    params: {
      name: "draft_enisa_srp_json",
      arguments: {
        content: cdx,
        osvByRef: Object.fromEntries(osvMap),
        kevEntries: Array.from(kevMap.values()),
      },
    },
  });
  const d3 = JSON.parse(((t3?.result as { content: Array<{ text: string }> }).content[0]).text);
  assert.equal(d3.fieldCount, 41);

  const t4 = await handleMcpMessage({
    jsonrpc: "2.0",
    id: 13,
    method: "tools/call",
    params: {
      name: "generate_annex_vii_preview",
      arguments: { content: cdx, lang: "pt" },
    },
  });
  const d4 = JSON.parse(((t4?.result as { content: Array<{ text: string }> }).content[0]).text);
  assert.equal(d4.language, "pt");
  assert.equal(d4.bundleDigest.length, 64);
});
