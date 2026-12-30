import type {
  BsiCheckResult,
  LicenseRiskItem,
  ParsedSbom,
  VulnerabilityFinding,
} from "../vendor/eu-compliance-core/src/index.ts";

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  defaultConfiguration: { level: "error" | "warning" | "note" };
  helpUri?: string;
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number };
    };
  }>;
  properties?: Record<string, unknown>;
}

export interface SarifReport {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}

export function generateSarifReport(
  sbom: ParsedSbom,
  bsiResult: BsiCheckResult,
  vulns: VulnerabilityFinding[],
  licenseRisks: LicenseRiskItem[],
  artifactUri = "sbom.json"
): SarifReport {
  const rules: SarifRule[] = [
    {
      id: "CRA-ART14-KEV",
      name: "CraArticle14KevTrigger",
      shortDescription: {
        text: "Actively exploited CISA KEV vulnerability triggers EU CRA Article 14 24h clock",
      },
      fullDescription: {
        text: "Component matches an unwaived vulnerability listed in CISA Known Exploited Vulnerabilities. Assess applicability immediately for 24h ENISA SRP early warning.",
      },
      defaultConfiguration: { level: "error" },
      helpUri: "https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act",
    },
    {
      id: "CRA-OSV-VULN",
      name: "CraKnownVulnerability",
      shortDescription: { text: "Known vulnerability reported by OSV.dev" },
      fullDescription: {
        text: "Component version matches an advisory in the OSV.dev database. Evaluate remediation or document an OpenVEX justification.",
      },
      defaultConfiguration: { level: "warning" },
      helpUri: "https://osv.dev",
    },
    {
      id: "CRA-BSI-CHECK",
      name: "CraBsiTr03183Gap",
      shortDescription: { text: "BSI TR-03183-2 SBOM completeness gap" },
      fullDescription: {
        text: "SBOM artifact is missing recommended or mandatory BSI TR-03183-2 fields required for robust EU CRA Annex VII technical documentation.",
      },
      defaultConfiguration: { level: "warning" },
      helpUri: "https://www.bsi.bund.de",
    },
    {
      id: "CRA-LIC-RISK",
      name: "CraSpdxLicenseRisk",
      shortDescription: { text: "High/critical or unknown SPDX license conflict" },
      fullDescription: {
        text: "Component declares network copyleft, strong copyleft, source-available, or unasserted licensing requiring review before distribution.",
      },
      defaultConfiguration: { level: "warning" },
    },
  ];

  const results: SarifResult[] = [];

  for (const v of vulns) {
    if (v.waived) continue;
    const isKev = v.craArticle14Trigger;
    results.push({
      ruleId: isKev ? "CRA-ART14-KEV" : "CRA-OSV-VULN",
      level: isKev ? "error" : v.severity === "CRITICAL" || v.severity === "HIGH" ? "error" : "warning",
      message: {
        text: `${isKev ? "[CRA ART 14 24H] " : ""}${v.vulnId} in ${v.componentName}@${v.componentVersion} (${v.severity})${v.fixedVersion ? ` — fixed in ${v.fixedVersion}` : ""}.`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
        },
      ],
      properties: {
        componentRef: v.componentRef,
        aliases: v.aliases,
        inCisaKev: v.inCisaKev,
        craArticle14Trigger: v.craArticle14Trigger,
      },
    });
  }

  for (const chk of bsiResult.checks) {
    if (chk.passed) continue;
    results.push({
      ruleId: "CRA-BSI-CHECK",
      level: bsiResult.passed ? "note" : "warning",
      message: {
        text: `${chk.id} (${chk.score}/${chk.weight}): ${chk.label} — ${chk.details}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
        },
      ],
      properties: {
        format: sbom.format,
        checkId: chk.id,
        score: chk.score,
        weight: chk.weight,
      },
    });
  }

  for (const lic of licenseRisks) {
    if (lic.risk === "low") continue;
    results.push({
      ruleId: "CRA-LIC-RISK",
      level: lic.risk === "critical" ? "error" : lic.risk === "high" ? "warning" : "note",
      message: {
        text: `License risk (${lic.risk.toUpperCase()}) in ${lic.name}@${lic.version}: ${lic.expression} — ${lic.reason}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
        },
      ],
      properties: {
        category: lic.category,
        expression: lic.expression,
      },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CRA-Gate",
            version: "0.1.0",
            informationUri: "https://github.com/annexgate-tools/cra-gate",
            rules,
          },
        },
        results,
      },
    ],
  };
}
