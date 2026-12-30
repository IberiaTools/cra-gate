import type { FetchLike } from "../vendor/eu-compliance-core/src/index.ts";

export const POLAR_TIMEOUT_MS = 15000;
export const POLAR_VALIDATE_URL =
  "https://api.polar.sh/v1/customer-portal/license-keys/validate";
export const DEFAULT_POLAR_ORG_ID = "64b00d54-f5e2-4965-8573-1ea974c40cda";
export const DEFAULT_SOLO_BENEFIT_ID = "be75b33f-feb4-45c1-aa18-b8864562073c";
export const DEFAULT_TEAM_BENEFIT_ID = "e9e47d7e-f64d-45af-91e5-1c7f8aaf2080";

export type LicenseTier = "free" | "solo" | "team";

export interface PolarLicenseStatus {
  valid: boolean;
  tier: LicenseTier;
  status: string;
  source: "live" | "cache" | "none";
  expiresAt?: string;
  benefitId?: string;
  message: string;
}

export interface PolarValidateOptions {
  fetchFn?: FetchLike;
  timeoutMs?: number;
  soloBenefitId?: string;
  teamBenefitId?: string;
  cachedStatus?: PolarLicenseStatus | null;
  nowMs?: number;
  cacheTtlMs?: number;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function resolveTier(
  benefitId: string | undefined,
  options: PolarValidateOptions,
  rawStatus: Record<string, unknown>
): LicenseTier {
  const teamId = options.teamBenefitId ?? DEFAULT_TEAM_BENEFIT_ID;
  const soloId = options.soloBenefitId ?? DEFAULT_SOLO_BENEFIT_ID;
  if (benefitId && teamId && benefitId === teamId) {
    return "team";
  }
  if (benefitId && soloId && benefitId === soloId) {
    return "solo";
  }
  const keyObj = asRecord(rawStatus.license_key);
  const meta = asRecord(keyObj?.meta) ?? asRecord(rawStatus.meta);
  const metaTier = typeof meta?.tier === "string" ? meta.tier.toLowerCase() : "";
  if (metaTier === "team") return "team";
  if (metaTier === "solo" || metaTier === "pro") return "solo";
  const usageLimit = Number(keyObj?.limit_usage ?? 0);
  if (usageLimit >= 10) return "team";
  return "solo";
}

function isCacheFresh(cached: PolarLicenseStatus | null | undefined, nowMs: number, ttlMs: number): boolean {
  if (!cached || !cached.valid) return false;
  if (cached.expiresAt) {
    const expMs = Date.parse(cached.expiresAt);
    if (!Number.isNaN(expMs) && expMs <= nowMs) return false;
    return true;
  }
  return ttlMs > 0;
}

export async function validatePolarLicense(
  licenseKey: string | undefined,
  organizationId: string | undefined,
  options: PolarValidateOptions = {}
): Promise<PolarLicenseStatus> {
  const key = (licenseKey ?? "").trim();
  const orgId = (organizationId ?? "").trim();
  const nowMs = options.nowMs ?? Date.now();
  const cacheTtlMs = options.cacheTtlMs ?? 24 * 3600 * 1000;

  if (!key || !orgId) {
    return {
      valid: false,
      tier: "free",
      status: "missing_credentials",
      source: "none",
      message: "No Polar.sh license key/organization ID provided; running MIT Free Core.",
    };
  }

  const fetchImpl: FetchLike =
    options.fetchFn ??
    ((url, init) =>
      fetch(url, init) as Promise<
        ReturnType<FetchLike> extends Promise<infer R> ? R : never
      >);
  const timeoutMs = Math.min(Math.max(100, options.timeoutMs ?? POLAR_TIMEOUT_MS), POLAR_TIMEOUT_MS);

  try {
    const res = await fetchImpl(POLAR_VALIDATE_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ key, organization_id: orgId }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      return {
        valid: false,
        tier: "free",
        status: `http_${res.status}`,
        source: "live",
        message: `Polar.sh validation returned HTTP ${res.status}.`,
      };
    }

    const data = asRecord(await res.json()) ?? {};
    const status = typeof data.status === "string" ? data.status.toLowerCase() : "unknown";
    const expiresAt = typeof data.expires_at === "string" ? data.expires_at : undefined;
    const benefitId = typeof data.benefit_id === "string" ? data.benefit_id : undefined;

    const expired = Boolean(expiresAt && Date.parse(expiresAt) <= nowMs);
    if (status === "granted" && !expired) {
      const tier = resolveTier(benefitId, options, data);
      return {
        valid: true,
        tier,
        status: "granted",
        source: "live",
        expiresAt,
        benefitId,
        message: `Active Polar.sh ${tier.toUpperCase()} license verified.`,
      };
    }

    return {
      valid: false,
      tier: "free",
      status: expired ? "expired" : status,
      source: "live",
      expiresAt,
      benefitId,
      message: `Polar.sh license is not active (status=${expired ? "expired" : status}).`,
    };
  } catch {
    if (isCacheFresh(options.cachedStatus, nowMs, cacheTtlMs) && options.cachedStatus) {
      return {
        ...options.cachedStatus,
        source: "cache",
        message: `Offline fallback: using cached Polar.sh ${options.cachedStatus.tier.toUpperCase()} license.`,
      };
    }
    return {
      valid: false,
      tier: "free",
      status: "network_error",
      source: "none",
      message: "Polar.sh API unreachable and no valid cached license available.",
    };
  }
}
