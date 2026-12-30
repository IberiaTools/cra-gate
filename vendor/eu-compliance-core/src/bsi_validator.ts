import type { BsiCheckItem, BsiCheckResult, ParsedSbom } from "./types.ts";

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/;

function ratioScore(count: number, total: number, weight: number): number {
  if (total <= 0) return 0;
  return Math.round((count / total) * weight);
}

export function validateBsiTr03183_2(
  sbom: ParsedSbom,
  threshold = 70
): BsiCheckResult {
  const total = sbom.components.length;
  const checks: BsiCheckItem[] = [];

  // BSI-01: Standard SBOM format (CycloneDX or SPDX)
  const isStandardFormat = sbom.format === "cyclonedx" || sbom.format === "spdx";
  checks.push({
    id: "BSI-01",
    label: "Standard SBOM format (CycloneDX / SPDX)",
    weight: 10,
    score: isStandardFormat ? 10 : 4,
    passed: isStandardFormat,
    details: isStandardFormat
      ? `Format is ${sbom.format}${sbom.specVersion ? ` (${sbom.specVersion})` : ""}.`
      : `Raw manifest (${sbom.format}); convert to CycloneDX 1.5/1.6 or SPDX 2.2/2.3 for full BSI TR-03183-2 compliance.`,
  });

  // BSI-02: Creator metadata present
  const hasCreator = Boolean(sbom.creator && sbom.creator.trim().length > 0);
  checks.push({
    id: "BSI-02",
    label: "SBOM creator metadata",
    weight: 10,
    score: hasCreator ? 10 : 0,
    passed: hasCreator,
    details: hasCreator ? `Creator: ${sbom.creator}` : "Missing creator tool or author metadata.",
  });

  // BSI-03: ISO-8601 UTC/offset creation timestamp
  const hasTimestamp = Boolean(sbom.timestamp && ISO_DATE_RE.test(sbom.timestamp.trim()));
  checks.push({
    id: "BSI-03",
    label: "ISO-8601 creation timestamp",
    weight: 10,
    score: hasTimestamp ? 10 : 0,
    passed: hasTimestamp,
    details: hasTimestamp
      ? `Timestamp: ${sbom.timestamp}`
      : "Missing or non-ISO-8601 SBOM creation timestamp.",
  });

  // BSI-04: Root product/subject name & version
  const hasRoot = Boolean(sbom.rootName && sbom.rootName.trim().length > 0);
  const hasRootVersion = Boolean(sbom.rootVersion && sbom.rootVersion.trim().length > 0);
  const bsi04Score = hasRoot ? (hasRootVersion ? 10 : 6) : 0;
  checks.push({
    id: "BSI-04",
    label: "Root product subject metadata",
    weight: 10,
    score: bsi04Score,
    passed: hasRoot && hasRootVersion,
    details: hasRoot
      ? `Root subject: ${sbom.rootName}${hasRootVersion ? `@${sbom.rootVersion}` : " (missing version)"}`
      : "Missing root product name/version in SBOM metadata.",
  });

  // BSI-05: Every component has name and version
  const withNameVer = sbom.components.filter((c) => c.name.trim() && c.version.trim()).length;
  const bsi05Score = ratioScore(withNameVer, total, 15);
  checks.push({
    id: "BSI-05",
    label: "Component name and version completeness",
    weight: 15,
    score: bsi05Score,
    passed: total > 0 && withNameVer === total,
    details: `${withNameVer}/${total} components declare both name and version.`,
  });

  // BSI-06: Package URL (purl) coverage
  const withPurl = sbom.components.filter((c) => Boolean(c.purl && c.purl.startsWith("pkg:"))).length;
  const bsi06Score = ratioScore(withPurl, total, 10);
  checks.push({
    id: "BSI-06",
    label: "Component purl identifier coverage",
    weight: 10,
    score: bsi06Score,
    passed: total > 0 && withPurl === total,
    details: `${withPurl}/${total} components include a valid Package URL (purl).`,
  });

  // BSI-07: Strong cryptographic hashes (SHA-256 / SHA-384 / SHA-512)
  const strongAlgs = new Set(["SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512"]);
  const withStrongHash = sbom.components.filter((c) =>
    c.hashes.some((h) => strongAlgs.has(h.alg.toUpperCase()) && h.content.length >= 32)
  ).length;
  const bsi07Score = ratioScore(withStrongHash, total, 15);
  checks.push({
    id: "BSI-07",
    label: "Strong cryptographic hashes (SHA-256/512)",
    weight: 15,
    score: bsi07Score,
    passed: total > 0 && withStrongHash === total,
    details: `${withStrongHash}/${total} components provide SHA-256/SHA-384/SHA-512 integrity hashes.`,
  });

  // BSI-08: License declarations
  const withLicense = sbom.components.filter((c) => c.licenses.length > 0).length;
  const bsi08Score = ratioScore(withLicense, total, 10);
  checks.push({
    id: "BSI-08",
    label: "Component license declarations",
    weight: 10,
    score: bsi08Score,
    passed: total > 0 && withLicense === total,
    details: `${withLicense}/${total} components include a license identifier or expression.`,
  });

  // BSI-09: Supplier/author metadata
  const withSupplier = sbom.components.filter((c) => Boolean(c.supplier && c.supplier.trim())).length;
  const bsi09Score = ratioScore(withSupplier, total, 5);
  checks.push({
    id: "BSI-09",
    label: "Component supplier/author attribution",
    weight: 5,
    score: bsi09Score,
    passed: total > 0 && withSupplier === total,
    details: `${withSupplier}/${total} components specify supplier, publisher, or author.`,
  });

  // BSI-10: Unique component refs
  const refSet = new Set(sbom.components.map((c) => c.ref));
  const uniqueOk = total > 0 && refSet.size === total;
  const bsi10Score = total === 0 ? 0 : ratioScore(refSet.size, total, 5);
  checks.push({
    id: "BSI-10",
    label: "Unique component references",
    weight: 5,
    score: bsi10Score,
    passed: uniqueOk,
    details: `${refSet.size}/${total} component refs are unique.`,
  });

  const score = checks.reduce((acc, item) => acc + item.score, 0);
  const maxScore = checks.reduce((acc, item) => acc + item.weight, 0);

  return {
    score,
    maxScore,
    passed: score >= threshold,
    threshold,
    checks,
  };
}
