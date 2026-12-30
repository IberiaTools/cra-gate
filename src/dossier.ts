import { createHash } from "node:crypto";
import type {
  BsiCheckResult,
  LicenseRiskItem,
  ParsedSbom,
  VulnerabilityFinding,
} from "../vendor/eu-compliance-core/src/index.ts";
import type { EnisaSrpDraft } from "./enisa_srp.ts";

export type DocLanguage = "en" | "de" | "fr" | "es" | "pt";

export interface DocTemplate {
  title: string;
  subtitle: string;
  productLabel: string;
  manufacturerLabel: string;
  statement: string;
  standardsLabel: string;
  disclaimerLabel: string;
  signatureLabel: string;
}

export const DOC_TEMPLATES: Record<DocLanguage, DocTemplate> = {
  en: {
    title: "EU DECLARATION OF CONFORMITY (TEMPLATE)",
    subtitle: "Regulation (EU) 2024/2847 — Cyber Resilience Act (Annex V / Annex VII)",
    productLabel: "Product with Digital Elements",
    manufacturerLabel: "Manufacturer / Brand Persona",
    statement:
      "This template declaration supports technical documentation readiness indicating that the listed software release has been evaluated against automated SBOM, vulnerability, and license checks.",
    standardsLabel: "Referenced Technical Baseline",
    disclaimerLabel:
      "Notice: Automated technical evidence template only. Not legal advice, notified-body conformity assessment, or formal CE-marking certification.",
    signatureLabel: "Authorized Signatory / Date (Pending Human Review)",
  },
  de: {
    title: "EU-KONFORMITAETSERKLAERUNG (VORLAGE)",
    subtitle: "Verordnung (EU) 2024/2847 — Cyber Resilience Act (Anhang V / Anhang VII)",
    productLabel: "Produkt mit digitalen Elementen",
    manufacturerLabel: "Hersteller / Markenprofil",
    statement:
      "Diese Vorlage unterstuetzt die Vorbereitung der technischen Dokumentation und dokumentiert automatisierte SBOM-, Schwachstellen- und Lizenzpruefungen fuer die genannte Version.",
    standardsLabel: "Referenzierte technische Grundlage",
    disclaimerLabel:
      "Hinweis: Nur automatisierte technische Nachweisvorlage. Keine Rechtsberatung, keine Konformitaetsbewertung einer benannten Stelle und keine formelle CE-Zertifizierung.",
    signatureLabel: "Unterschriftsberechtigte Person / Datum (Manuelle Pruefung erforderlich)",
  },
  fr: {
    title: "DECLARATION UE DE CONFORMITE (MODELE)",
    subtitle: "Reglement (UE) 2024/2847 — Cyber Resilience Act (Annexe V / Annexe VII)",
    productLabel: "Produit comportant des elements numeriques",
    manufacturerLabel: "Fabricant / Entite de marque",
    statement:
      "Ce modele appuie la preparation de la documentation technique en consignant les controles automatises SBOM, vulnerabilites et licences pour la version indiquee.",
    standardsLabel: "Base technique referencee",
    disclaimerLabel:
      "Avis : modele automatise de preuve technique uniquement. Ne constitue pas un avis juridique, une evaluation d'organisme notifie ni une certification CE formelle.",
    signatureLabel: "Signataire autorise / Date (Revue humaine requise)",
  },
  es: {
    title: "DECLARACION UE DE CONFORMIDAD (PLANTILLA)",
    subtitle: "Reglamento (UE) 2024/2847 — Ley de Ciberresiliencia (Anexo V / Anexo VII)",
    productLabel: "Producto con elementos digitales",
    manufacturerLabel: "Fabricante / Identidad de marca",
    statement:
      "Esta plantilla respalda la preparacion de la documentacion tecnica registrando verificaciones automatizadas de SBOM, vulnerabilidades y licencias para la version indicada.",
    standardsLabel: "Base tecnica de referencia",
    disclaimerLabel:
      "Aviso: solo plantilla automatizada de evidencia tecnica. No constituye asesoramiento legal, evaluacion de organismo notificado ni certificacion CE formal.",
    signatureLabel: "Firmante autorizado / Fecha (Revision humana obligatoria)",
  },
  pt: {
    title: "DECLARACAO UE DE CONFORMIDADE (MODELO)",
    subtitle: "Regulamento (UE) 2024/2847 — Cyber Resilience Act (Anexo V / Anexo VII)",
    productLabel: "Produto com elementos digitais",
    manufacturerLabel: "Fabricante / Identidade de marca",
    statement:
      "Este modelo apoia a preparacao da documentacao tecnica ao registar verificacoes automatizadas de SBOM, vulnerabilidades e licencas para a versao indicada.",
    standardsLabel: "Base tecnica de referencia",
    disclaimerLabel:
      "Aviso: apenas modelo automatizado de evidencia tecnica. Nao constitui aconselhamento juridico, avaliacao de organismo notificado nem certificacao CE formal.",
    signatureLabel: "Signatario autorizado / Data (Revisao humana obrigatoria)",
  },
};

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function computeSha256Manifest(artifacts: Record<string, string>): {
  algorithm: "SHA-256";
  generatedAt: string;
  entries: Array<{ name: string; bytes: number; sha256: string }>;
  bundleDigest: string;
} {
  const names = Object.keys(artifacts).sort();
  const entries = names.map((name) => {
    const content = artifacts[name];
    const buf = Buffer.from(content, "utf8");
    const sha256 = createHash("sha256").update(buf).digest("hex");
    return { name, bytes: buf.byteLength, sha256 };
  });
  const combined = entries.map((e) => `${e.name}:${e.sha256}`).join("\n");
  const bundleDigest = createHash("sha256").update(combined, "utf8").digest("hex");
  return {
    algorithm: "SHA-256",
    generatedAt: new Date().toISOString(),
    entries,
    bundleDigest,
  };
}

export interface GenerateDossierParams {
  sbom: ParsedSbom;
  bsiResult: BsiCheckResult;
  vulns: VulnerabilityFinding[];
  licenseRisks: LicenseRiskItem[];
  enisaDraft: EnisaSrpDraft;
  lang?: DocLanguage;
  manufacturerName?: string;
}

export interface AnnexViiDossierOutput {
  language: DocLanguage;
  html: string;
  manifest: ReturnType<typeof computeSha256Manifest>;
  docTemplate: DocTemplate;
}

export function generateAnnexViiDossier(
  params: GenerateDossierParams
): AnnexViiDossierOutput {
  const lang: DocLanguage = params.lang && params.lang in DOC_TEMPLATES ? params.lang : "en";
  const tpl = DOC_TEMPLATES[lang];
  const productLabel = `${params.sbom.rootName ?? "Unnamed Software"}@${params.sbom.rootVersion ?? "0.0.0"}`;
  const manufacturer = params.manufacturerName ?? "AnnexGate Tools (REPLACE WITH LEGAL ENTITY)";
  const kevCount = params.vulns.filter((v) => v.craArticle14Trigger).length;
  const highLic = params.licenseRisks.filter((l) => l.risk === "critical" || l.risk === "high");

  const manifest = computeSha256Manifest({
    "sbom-summary.json": JSON.stringify({
      format: params.sbom.format,
      specVersion: params.sbom.specVersion,
      rootName: params.sbom.rootName,
      rootVersion: params.sbom.rootVersion,
      componentCount: params.sbom.components.length,
    }),
    "bsi-tr-03183-2.json": JSON.stringify(params.bsiResult),
    "vulnerabilities.json": JSON.stringify(params.vulns),
    "enisa-srp-draft.json": JSON.stringify(params.enisaDraft),
  });

  const bsiRows = params.bsiResult.checks
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.id)}</td><td>${escapeHtml(c.label)}</td><td>${c.score}/${c.weight}</td><td>${c.passed ? "PASS" : "GAP"}</td><td>${escapeHtml(c.details)}</td></tr>`
    )
    .join("");

  const vulnRows =
    params.vulns.length === 0
      ? `<tr><td colspan="5">No vulnerabilities matched in OSV.dev / CISA KEV snapshot.</td></tr>`
      : params.vulns
          .map(
            (v) =>
              `<tr><td>${escapeHtml(v.vulnId)}</td><td>${escapeHtml(v.componentName)}@${escapeHtml(v.componentVersion)}</td><td>${escapeHtml(v.severity)}</td><td>${v.craArticle14Trigger ? "KEV ART.14" : v.waived ? "WAIVED" : "MONITOR"}</td><td>${escapeHtml(v.fixedVersion ?? "TBD")}</td></tr>`
          )
          .join("");

  const licRows =
    highLic.length === 0
      ? `<tr><td colspan="4">Zero high/critical copyleft or source-available conflicts detected.</td></tr>`
      : highLic
          .map(
            (l) =>
              `<tr><td>${escapeHtml(l.name)}@${escapeHtml(l.version)}</td><td>${escapeHtml(l.expression)}</td><td>${escapeHtml(l.risk.toUpperCase())}</td><td>${escapeHtml(l.reason)}</td></tr>`
          )
          .join("");

  const manifestRows = manifest.entries
    .map((e) => `<tr><td>${escapeHtml(e.name)}</td><td>${e.bytes}</td><td class="mono">${e.sha256}</td></tr>`)
    .join("");

  const html = `<!doctype html>
<html lang="${lang}">
<head>
  <meta charset="utf-8" />
  <title>CRA-Gate Annex VII Dossier — ${escapeHtml(productLabel)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
    h1 { font-size: 22px; margin-bottom: 4px; }
    h2 { font-size: 15px; margin-top: 22px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
    .meta { color: #475569; font-size: 13px; margin-bottom: 16px; }
    .kpi { display: inline-block; border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px 14px; margin: 0 10px 10px 0; }
    .kpi strong { display: block; font-size: 18px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; }
    .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; word-break: break-all; }
    .disclaimer { background: #fef3c7; border: 1px solid #f59e0b; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin-top: 16px; }
    @media print { body { margin: 12mm; } .disclaimer { break-inside: avoid; } }
  </style>
</head>
<body>
  <h1>${escapeHtml(tpl.title)}</h1>
  <div class="meta">${escapeHtml(tpl.subtitle)}</div>

  <div>
    <div class="kpi"><span>BSI TR-03183-2</span><strong>${params.bsiResult.score}/100</strong></div>
    <div class="kpi"><span>Components</span><strong>${params.sbom.components.length}</strong></div>
    <div class="kpi"><span>KEV Art.14 Triggers</span><strong>${kevCount}</strong></div>
    <div class="kpi"><span>High/Crit Licenses</span><strong>${highLic.length}</strong></div>
  </div>

  <table>
    <tr><th>${escapeHtml(tpl.productLabel)}</th><td>${escapeHtml(productLabel)}</td></tr>
    <tr><th>${escapeHtml(tpl.manufacturerLabel)}</th><td>${escapeHtml(manufacturer)}</td></tr>
    <tr><th>${escapeHtml(tpl.standardsLabel)}</th><td>BSI TR-03183-2 / CycloneDX / SPDX / OSV.dev / CISA KEV / ENISA SRP 41-Field Glossary</td></tr>
    <tr><th>${escapeHtml(tpl.signatureLabel)}</th><td>__________________________________________</td></tr>
  </table>
  <p>${escapeHtml(tpl.statement)}</p>

  <h2>1. BSI TR-03183-2 SBOM Completeness</h2>
  <table><thead><tr><th>ID</th><th>Check</th><th>Score</th><th>Status</th><th>Details</th></tr></thead><tbody>${bsiRows}</tbody></table>

  <h2>2. Vulnerability &amp; Article 14 KEV Correlation</h2>
  <table><thead><tr><th>ID</th><th>Component</th><th>Severity</th><th>Status</th><th>Fixed</th></tr></thead><tbody>${vulnRows}</tbody></table>

  <h2>3. High / Critical SPDX License Flags</h2>
  <table><thead><tr><th>Component</th><th>Expression</th><th>Risk</th><th>Notes</th></tr></thead><tbody>${licRows}</tbody></table>

  <h2>4. Release Evidence SHA-256 Manifest</h2>
  <p class="mono">Bundle Digest (SHA-256): ${manifest.bundleDigest}</p>
  <table><thead><tr><th>Artifact</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>${manifestRows}</tbody></table>

  <div class="disclaimer">${escapeHtml(tpl.disclaimerLabel)}</div>
</body>
</html>`;

  return { language: lang, html, manifest, docTemplate: tpl };
}
