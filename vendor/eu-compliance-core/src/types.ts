export type Ecosystem = "npm" | "PyPI" | "crates.io" | "Go" | "unknown";

export type SbomFormat =
  | "cyclonedx"
  | "spdx"
  | "package-lock"
  | "requirements-txt"
  | "pyproject-toml"
  | "cargo-lock"
  | "go-mod";

export type LicenseRiskLevel = "low" | "medium" | "high" | "critical";

export type LicenseCategory =
  | "permissive"
  | "weak-copyleft"
  | "strong-copyleft"
  | "network-copyleft"
  | "source-available"
  | "public-domain"
  | "unknown";

export interface ComponentHash {
  alg: string;
  content: string;
}

export interface NormalizedComponent {
  ref: string;
  name: string;
  version: string;
  ecosystem: Ecosystem;
  purl?: string;
  licenses: string[];
  supplier?: string;
  hashes: ComponentHash[];
  direct?: boolean;
}

export interface ParsedSbom {
  format: SbomFormat;
  specVersion?: string;
  creator?: string;
  timestamp?: string;
  rootName?: string;
  rootVersion?: string;
  components: NormalizedComponent[];
}

export interface BsiCheckItem {
  id: string;
  label: string;
  weight: number;
  score: number;
  passed: boolean;
  details: string;
}

export interface BsiCheckResult {
  score: number;
  maxScore: number;
  passed: boolean;
  threshold: number;
  checks: BsiCheckItem[];
}

export interface LicenseRiskItem {
  ref: string;
  name: string;
  version: string;
  expression: string;
  category: LicenseCategory;
  risk: LicenseRiskLevel;
  reason: string;
}

export interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
}

export interface OsvVulnRecord {
  id: string;
  aliases?: string[];
  summary?: string;
  severity?: string;
  cvssScore?: number;
  fixedVersion?: string;
  detailsUrl?: string;
}

export interface VexWaiver {
  vulnId: string;
  componentRef?: string;
  purl?: string;
  status: "not_affected" | "fixed" | "under_investigation" | "affected";
  justification?: string;
  impactStatement?: string;
}

export interface VulnerabilityFinding {
  vulnId: string;
  aliases: string[];
  componentRef: string;
  componentName: string;
  componentVersion: string;
  ecosystem: Ecosystem;
  purl?: string;
  summary: string;
  severity: string;
  cvssScore?: number;
  fixedVersion?: string;
  inCisaKev: boolean;
  kevDateAdded?: string;
  kevDueDate?: string;
  kevRequiredAction?: string;
  waived: boolean;
  waiverStatus?: VexWaiver["status"];
  waiverJustification?: string;
  craArticle14Trigger: boolean;
}

export interface RegistryMeta {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  latestVersion?: string;
  lastPublishedAt?: string;
  deprecated?: boolean;
  yanked?: boolean;
  license?: string;
  homepage?: string;
  repository?: string;
  source: "deps.dev" | "npm" | "pypi" | "crates.io" | "cache" | "unavailable";
}

export interface AuditSummary {
  totalComponents: number;
  bsiScore: number;
  bsiPassed: boolean;
  totalVulns: number;
  kevCount: number;
  waivedCount: number;
  article14Triggered: boolean;
  criticalLicenseCount: number;
  highLicenseCount: number;
  unknownLicenseCount: number;
}

export interface FetchResponseLike {
  ok: boolean;
  status: number;
  statusText?: string;
  json(): Promise<unknown>;
  text(): Promise<string>;
}

export type FetchLike = (
  url: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
  }
) => Promise<FetchResponseLike>;
