import type {
  Ecosystem,
  FetchLike,
  KevEntry,
  NormalizedComponent,
  OsvVulnRecord,
  RegistryMeta,
  VexWaiver,
  VulnerabilityFinding,
} from "./types.ts";

export const TIMEOUT_MS = 15000;
export const DEFAULT_USER_AGENT = "AnnexGate-EU-Compliance-Core/0.1.0 (+https://github.com/annexgate-tools)";

export interface FeedClientOptions {
  fetchFn?: FetchLike;
  timeoutMs?: number;
  userAgent?: string;
}

function getEffectiveFetch(fetchFn?: FetchLike): FetchLike {
  if (fetchFn) return fetchFn;
  return (url, init) => fetch(url, init) as Promise<ReturnType<FetchLike> extends Promise<infer R> ? R : never>;
}

function effectiveTimeout(timeoutMs?: number): number {
  const value = timeoutMs ?? TIMEOUT_MS;
  return Math.min(Math.max(100, value), TIMEOUT_MS);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function extractSeverity(raw: Record<string, unknown>): { severity: string; cvssScore?: number } {
  const dbSpec = asRecord(raw.database_specific);
  const dbSev = typeof dbSpec?.severity === "string" ? dbSpec.severity.toUpperCase() : undefined;
  let cvssScore: number | undefined;
  if (Array.isArray(raw.severity)) {
    for (const entry of raw.severity) {
      const obj = asRecord(entry);
      const score = obj?.score;
      if (typeof score === "number") {
        cvssScore = score;
        break;
      }
      if (typeof score === "string" && /^\d+(\.\d+)?$/.test(score)) {
        cvssScore = Number(score);
        break;
      }
    }
  }
  const severity =
    dbSev ??
    (cvssScore !== undefined
      ? cvssScore >= 9
        ? "CRITICAL"
        : cvssScore >= 7
          ? "HIGH"
          : cvssScore >= 4
            ? "MEDIUM"
            : "LOW"
      : "UNKNOWN");
  return { severity, cvssScore };
}

function extractFixedVersion(raw: Record<string, unknown>): string | undefined {
  if (!Array.isArray(raw.affected)) return undefined;
  for (const aff of raw.affected) {
    const aObj = asRecord(aff);
    if (!aObj || !Array.isArray(aObj.ranges)) continue;
    for (const range of aObj.ranges) {
      const rObj = asRecord(range);
      if (!rObj || !Array.isArray(rObj.events)) continue;
      for (const ev of rObj.events) {
        const eObj = asRecord(ev);
        if (typeof eObj?.fixed === "string" && eObj.fixed.length > 0) {
          return eObj.fixed;
        }
      }
    }
  }
  return undefined;
}

export async function queryOsvBatch(
  components: NormalizedComponent[],
  options: FeedClientOptions = {}
): Promise<Map<string, OsvVulnRecord[]>> {
  const result = new Map<string, OsvVulnRecord[]>();
  const queryable = components.filter((c) => c.version && (c.purl || c.ecosystem !== "unknown"));
  if (queryable.length === 0) return result;

  const fetchImpl = getEffectiveFetch(options.fetchFn);
  const timeoutMs = effectiveTimeout(options.timeoutMs);
  const queries = queryable.map((c) =>
    c.purl
      ? { package: { purl: c.purl } }
      : { version: c.version, package: { name: c.name, ecosystem: c.ecosystem } }
  );

  const response = await fetchImpl("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": options.userAgent ?? DEFAULT_USER_AGENT,
    },
    body: JSON.stringify({ queries }),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!response.ok) {
    throw new Error(`OSV.dev querybatch failed: HTTP ${response.status}`);
  }

  const payload = asRecord(await response.json());
  const rawResults = Array.isArray(payload?.results) ? payload.results : [];

  for (let i = 0; i < queryable.length; i++) {
    const comp = queryable[i];
    const entry = asRecord(rawResults[i]);
    const vulns = Array.isArray(entry?.vulns) ? entry.vulns : [];
    const mapped: OsvVulnRecord[] = [];
    for (const v of vulns) {
      const vObj = asRecord(v);
      if (!vObj || typeof vObj.id !== "string") continue;
      const { severity, cvssScore } = extractSeverity(vObj);
      mapped.push({
        id: vObj.id,
        aliases: Array.isArray(vObj.aliases)
          ? vObj.aliases.filter((a): a is string => typeof a === "string")
          : [],
        summary: typeof vObj.summary === "string" ? vObj.summary : "",
        severity,
        cvssScore,
        fixedVersion: extractFixedVersion(vObj),
        detailsUrl: `https://osv.dev/vulnerability/${encodeURIComponent(vObj.id)}`,
      });
    }
    result.set(comp.ref, mapped);
  }

  return result;
}

export async function fetchCisaKevCatalog(
  options: FeedClientOptions = {}
): Promise<Map<string, KevEntry>> {
  const fetchImpl = getEffectiveFetch(options.fetchFn);
  const timeoutMs = effectiveTimeout(options.timeoutMs);

  const response = await fetchImpl(
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    {
      method: "GET",
      headers: {
        "User-Agent": options.userAgent ?? DEFAULT_USER_AGENT,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(timeoutMs),
    }
  );

  if (!response.ok) {
    throw new Error(`CISA KEV catalog fetch failed: HTTP ${response.status}`);
  }

  const payload = asRecord(await response.json());
  const list = Array.isArray(payload?.vulnerabilities) ? payload.vulnerabilities : [];
  const map = new Map<string, KevEntry>();
  for (const item of list) {
    const obj = asRecord(item);
    const cveID = typeof obj?.cveID === "string" ? obj.cveID.toUpperCase() : "";
    if (!cveID) continue;
    map.set(cveID, {
      cveID,
      vendorProject: typeof obj?.vendorProject === "string" ? obj.vendorProject : undefined,
      product: typeof obj?.product === "string" ? obj.product : undefined,
      vulnerabilityName:
        typeof obj?.vulnerabilityName === "string" ? obj.vulnerabilityName : undefined,
      dateAdded: typeof obj?.dateAdded === "string" ? obj.dateAdded : undefined,
      shortDescription:
        typeof obj?.shortDescription === "string" ? obj.shortDescription : undefined,
      requiredAction: typeof obj?.requiredAction === "string" ? obj.requiredAction : undefined,
      dueDate: typeof obj?.dueDate === "string" ? obj.dueDate : undefined,
      knownRansomwareCampaignUse:
        typeof obj?.knownRansomwareCampaignUse === "string"
          ? obj.knownRansomwareCampaignUse
          : undefined,
    });
  }
  return map;
}

function depsDevSystem(ecosystem: Ecosystem): string | null {
  switch (ecosystem) {
    case "npm":
      return "npm";
    case "PyPI":
      return "pypi";
    case "crates.io":
      return "cargo";
    case "Go":
      return "go";
    default:
      return null;
  }
}

export async function fetchDepsDevPackage(
  ecosystem: Ecosystem,
  name: string,
  version: string,
  options: FeedClientOptions = {}
): Promise<RegistryMeta | null> {
  const system = depsDevSystem(ecosystem);
  if (!system) return null;

  const fetchImpl = getEffectiveFetch(options.fetchFn);
  const timeoutMs = effectiveTimeout(options.timeoutMs);
  const url = `https://api.deps.dev/v3alpha/systems/${system}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}`;

  const response = await fetchImpl(url, {
    method: "GET",
    headers: {
      "User-Agent": options.userAgent ?? DEFAULT_USER_AGENT,
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!response.ok) return null;
  const payload = asRecord(await response.json());
  if (!payload) return null;

  const licenses = Array.isArray(payload.licenses)
    ? payload.licenses.filter((x): x is string => typeof x === "string")
    : [];
  const links = Array.isArray(payload.links) ? payload.links : [];
  let homepage: string | undefined;
  let repository: string | undefined;
  for (const link of links) {
    const lObj = asRecord(link);
    const label = typeof lObj?.label === "string" ? lObj.label.toUpperCase() : "";
    const href = typeof lObj?.url === "string" ? lObj.url : undefined;
    if (!href) continue;
    if (label === "HOMEPAGE" && !homepage) homepage = href;
    if (label === "SOURCE_REPO" && !repository) repository = href;
  }

  return {
    ecosystem,
    name,
    version,
    lastPublishedAt: typeof payload.publishedAt === "string" ? payload.publishedAt : undefined,
    deprecated: payload.isDeprecated === true,
    license: licenses.length > 0 ? licenses.join(" AND ") : undefined,
    homepage,
    repository,
    source: "deps.dev",
  };
}

export async function fetchRegistryMeta(
  ecosystem: Ecosystem,
  name: string,
  version: string,
  options: FeedClientOptions = {}
): Promise<RegistryMeta> {
  const fetchImpl = getEffectiveFetch(options.fetchFn);
  const timeoutMs = effectiveTimeout(options.timeoutMs);
  const headers = {
    "User-Agent": options.userAgent ?? DEFAULT_USER_AGENT,
    Accept: "application/json",
  };

  try {
    if (ecosystem === "npm") {
      const url = `https://registry.npmjs.org/${encodeURIComponent(name)}`;
      const res = await fetchImpl(url, { method: "GET", headers, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) return { ecosystem, name, version, source: "unavailable" };
      const data = asRecord(await res.json());
      const distTags = asRecord(data?.["dist-tags"]);
      const time = asRecord(data?.time);
      const versions = asRecord(data?.versions);
      const verObj = asRecord(versions?.[version]);
      const latest = typeof distTags?.latest === "string" ? distTags.latest : undefined;
      const lastPub =
        (typeof time?.[version] === "string" ? (time[version] as string) : undefined) ??
        (latest && typeof time?.[latest] === "string" ? (time[latest] as string) : undefined);
      const licRaw = verObj?.license ?? data?.license;
      const license =
        typeof licRaw === "string"
          ? licRaw
          : typeof asRecord(licRaw)?.type === "string"
            ? (asRecord(licRaw)?.type as string)
            : undefined;
      return {
        ecosystem,
        name,
        version,
        latestVersion: latest,
        lastPublishedAt: lastPub,
        deprecated: Boolean(verObj?.deprecated),
        license,
        homepage: typeof data?.homepage === "string" ? data.homepage : undefined,
        source: "npm",
      };
    }

    if (ecosystem === "PyPI") {
      const url = `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
      const res = await fetchImpl(url, { method: "GET", headers, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) return { ecosystem, name, version, source: "unavailable" };
      const data = asRecord(await res.json());
      const info = asRecord(data?.info);
      const releases = asRecord(data?.releases);
      const latest = typeof info?.version === "string" ? info.version : undefined;
      const relFiles = Array.isArray(releases?.[version])
        ? releases?.[version]
        : latest && Array.isArray(releases?.[latest])
          ? releases?.[latest]
          : [];
      const firstFile = asRecord(relFiles[0]);
      return {
        ecosystem,
        name,
        version,
        latestVersion: latest,
        lastPublishedAt:
          typeof firstFile?.upload_time_iso_8601 === "string"
            ? firstFile.upload_time_iso_8601
            : undefined,
        yanked: firstFile?.yanked === true,
        license: typeof info?.license === "string" && info.license.trim() ? info.license.trim() : undefined,
        homepage: typeof info?.home_page === "string" ? info.home_page : undefined,
        source: "pypi",
      };
    }

    if (ecosystem === "crates.io") {
      const url = `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`;
      const res = await fetchImpl(url, { method: "GET", headers, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) return { ecosystem, name, version, source: "unavailable" };
      const data = asRecord(await res.json());
      const crate = asRecord(data?.crate);
      const versions = Array.isArray(data?.versions) ? data.versions : [];
      const matchVer = versions.map(asRecord).find((v) => v?.num === version);
      return {
        ecosystem,
        name,
        version,
        latestVersion: typeof crate?.newest_version === "string" ? crate.newest_version : undefined,
        lastPublishedAt:
          (typeof matchVer?.created_at === "string" ? matchVer.created_at : undefined) ??
          (typeof crate?.updated_at === "string" ? crate.updated_at : undefined),
        yanked: matchVer?.yanked === true,
        license: typeof matchVer?.license === "string" ? matchVer.license : undefined,
        homepage: typeof crate?.homepage === "string" ? crate.homepage : undefined,
        repository: typeof crate?.repository === "string" ? crate.repository : undefined,
        source: "crates.io",
      };
    }
  } catch {
    return { ecosystem, name, version, source: "unavailable" };
  }

  return { ecosystem, name, version, source: "unavailable" };
}

export function parseOpenVexWaivers(input: unknown): VexWaiver[] {
  const doc = typeof input === "string" ? JSON.parse(input) : input;
  const root = asRecord(doc);
  if (!root) return [];

  // Accept either OpenVEX statements[] or simplified waivers[]
  const waivers: VexWaiver[] = [];
  if (Array.isArray(root.statements)) {
    for (const stmt of root.statements) {
      const s = asRecord(stmt);
      if (!s) continue;
      const vuln = asRecord(s.vulnerability);
      const vulnId = typeof vuln?.name === "string" ? vuln.name : typeof s.vulnId === "string" ? s.vulnId : "";
      const rawStatus = typeof s.status === "string" ? s.status : "under_investigation";
      if (!vulnId) continue;
      const products = Array.isArray(s.products) ? s.products : [];
      if (products.length === 0) {
        waivers.push({
          vulnId,
          status: rawStatus as VexWaiver["status"],
          justification: typeof s.justification === "string" ? s.justification : undefined,
          impactStatement: typeof s.impact_statement === "string" ? s.impact_statement : undefined,
        });
      } else {
        for (const p of products) {
          const pObj = asRecord(p);
          const pid = typeof p === "string" ? p : typeof pObj?.["@id"] === "string" ? (pObj["@id"] as string) : undefined;
          waivers.push({
            vulnId,
            purl: pid?.startsWith("pkg:") ? pid : undefined,
            componentRef: pid && !pid.startsWith("pkg:") ? pid : undefined,
            status: rawStatus as VexWaiver["status"],
            justification: typeof s.justification === "string" ? s.justification : undefined,
            impactStatement: typeof s.impact_statement === "string" ? s.impact_statement : undefined,
          });
        }
      }
    }
  } else if (Array.isArray(root.waivers)) {
    for (const w of root.waivers) {
      const wObj = asRecord(w);
      if (!wObj || typeof wObj.vulnId !== "string") continue;
      waivers.push({
        vulnId: wObj.vulnId,
        componentRef: typeof wObj.componentRef === "string" ? wObj.componentRef : undefined,
        purl: typeof wObj.purl === "string" ? wObj.purl : undefined,
        status: (typeof wObj.status === "string" ? wObj.status : "not_affected") as VexWaiver["status"],
        justification: typeof wObj.justification === "string" ? wObj.justification : undefined,
        impactStatement: typeof wObj.impactStatement === "string" ? wObj.impactStatement : undefined,
      });
    }
  }
  return waivers;
}

export function correlateVulnerabilities(
  components: NormalizedComponent[],
  osvMap: Map<string, OsvVulnRecord[]>,
  kevMap: Map<string, KevEntry>,
  vexWaivers: VexWaiver[] = []
): VulnerabilityFinding[] {
  const findings: VulnerabilityFinding[] = [];

  for (const comp of components) {
    const records = osvMap.get(comp.ref) ?? [];
    for (const rec of records) {
      const aliases = rec.aliases ?? [];
      const candidateIds = [rec.id, ...aliases].map((x) => x.toUpperCase());
      let kevEntry: KevEntry | undefined;
      for (const id of candidateIds) {
        if (kevMap.has(id)) {
          kevEntry = kevMap.get(id);
          break;
        }
      }

      const waiver = vexWaivers.find((w) => {
        const idMatch = candidateIds.includes(w.vulnId.toUpperCase());
        if (!idMatch) return false;
        if (w.purl && comp.purl) return w.purl === comp.purl;
        if (w.componentRef) return w.componentRef === comp.ref;
        return true;
      });

      const waived = Boolean(
        waiver && (waiver.status === "not_affected" || waiver.status === "fixed")
      );
      const inCisaKev = Boolean(kevEntry);

      findings.push({
        vulnId: rec.id,
        aliases,
        componentRef: comp.ref,
        componentName: comp.name,
        componentVersion: comp.version,
        ecosystem: comp.ecosystem,
        purl: comp.purl,
        summary: rec.summary ?? kevEntry?.shortDescription ?? "",
        severity: rec.severity ?? "UNKNOWN",
        cvssScore: rec.cvssScore,
        fixedVersion: rec.fixedVersion,
        inCisaKev,
        kevDateAdded: kevEntry?.dateAdded,
        kevDueDate: kevEntry?.dueDate,
        kevRequiredAction: kevEntry?.requiredAction,
        waived,
        waiverStatus: waiver?.status,
        waiverJustification: waiver?.justification ?? waiver?.impactStatement,
        craArticle14Trigger: inCisaKev && !waived,
      });
    }
  }

  return findings;
}
