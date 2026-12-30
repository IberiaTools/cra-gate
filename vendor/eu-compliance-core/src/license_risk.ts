import type {
  LicenseCategory,
  LicenseRiskItem,
  LicenseRiskLevel,
  NormalizedComponent,
} from "./types.ts";

interface SingleLicenseClassification {
  category: LicenseCategory;
  risk: LicenseRiskLevel;
  reason: string;
}

const RISK_RANK: Record<LicenseRiskLevel, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function classifySingle(rawId: string): SingleLicenseClassification {
  const id = rawId.trim().replace(/^\(+|\)+$/g, "");
  if (!id || /^(unknown|noassertion|none)$/i.test(id)) {
    return {
      category: "unknown",
      risk: "medium",
      reason: "License is missing or unasserted; manual review required before commercial distribution.",
    };
  }

  const upper = id.toUpperCase();

  // Network copyleft / commercial-SaaS restriction
  if (/(^|-)AGPL(-|$|\.)/.test(upper) || /^SSPL(-|$|\.)/.test(upper)) {
    return {
      category: "network-copyleft",
      risk: "critical",
      reason: `${id} imposes network/SaaS source-disclosure obligations (high commercial conflict risk).`,
    };
  }

  // Source-available restricted licenses
  if (/^(BUSL|BSL|ELV2|CPAL|EUPL-1\.2-SOURCE|COMMONS-CLAUSE)/.test(upper)) {
    return {
      category: "source-available",
      risk: "high",
      reason: `${id} is source-available with commercial/production restrictions.`,
    };
  }

  // Strong copyleft
  if (/(^|-)GPL(-|$|\.)/.test(upper) || /^OSL-/.test(upper) || /^CDDL-/.test(upper)) {
    return {
      category: "strong-copyleft",
      risk: "high",
      reason: `${id} is strong copyleft; linking may trigger source-disclosure requirements.`,
    };
  }

  // Weak copyleft
  if (/^(LGPL|MPL|EPL|CPL|EUPL)/.test(upper)) {
    return {
      category: "weak-copyleft",
      risk: "medium",
      reason: `${id} is weak copyleft; file-level modifications must remain under the same license.`,
    };
  }

  // Public domain
  if (/^(CC0-1\.0|UNLICENSE|0BSD|WTFPL|PUBLIC-DOMAIN)$/.test(upper)) {
    return {
      category: "public-domain",
      risk: "low",
      reason: `${id} dedicates rights broadly with minimal/no obligations.`,
    };
  }

  // Common permissive SPDX IDs
  if (
    /^(MIT|MIT-0|ISC|APACHE-2\.0|BSD-2-CLAUSE|BSD-3-CLAUSE|BSD-3-CLAUSE-CLEAR|ZLIB|PYTHON-2\.0|PSF-2\.0|BSL-1\.0|BLUEOAK-1\.0\.0|ARTISTIC-2\.0)$/.test(
      upper
    )
  ) {
    return {
      category: "permissive",
      risk: "low",
      reason: `${id} is permissive for commercial use with standard attribution notices.`,
    };
  }

  return {
    category: "unknown",
    risk: "medium",
    reason: `Unrecognized license expression "${id}"; verify SPDX compliance manually.`,
  };
}

function splitTopLevel(expr: string, operator: "AND" | "OR"): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  const token = ` ${operator} `;
  let i = 0;

  while (i < expr.length) {
    const ch = expr[i];
    if (ch === "(") {
      depth++;
      current += ch;
      i++;
      continue;
    }
    if (ch === ")") {
      depth = Math.max(0, depth - 1);
      current += ch;
      i++;
      continue;
    }
    if (depth === 0 && expr.slice(i, i + token.length).toUpperCase() === token) {
      parts.push(current.trim());
      current = "";
      i += token.length;
      continue;
    }
    current += ch;
    i++;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function stripOuterParens(expr: string): string {
  let s = expr.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === "(") depth++;
      else if (s[i] === ")") depth--;
      if (depth === 0) {
        wrapsAll = false;
        break;
      }
    }
    if (wrapsAll) s = s.slice(1, -1).trim();
    else break;
  }
  return s;
}

export function classifyLicenseExpression(
  expression: string
): SingleLicenseClassification {
  const cleaned = stripOuterParens(expression);
  if (!cleaned) return classifySingle("");

  // Precedence: OR is evaluated first as outer disjunction (buyer can pick the lowest-risk option).
  const orParts = splitTopLevel(cleaned, "OR");
  if (orParts.length > 1) {
    const evaluated = orParts.map((p) => classifyLicenseExpression(p));
    evaluated.sort((a, b) => RISK_RANK[a.risk] - RISK_RANK[b.risk]);
    const best = evaluated[0];
    return {
      category: best.category,
      risk: best.risk,
      reason: `Dual/multi-license OR option permits ${best.category} path (${cleaned}).`,
    };
  }

  // AND requires complying with ALL clauses simultaneously (worst-case risk applies).
  const andParts = splitTopLevel(cleaned, "AND");
  if (andParts.length > 1) {
    const evaluated = andParts.map((p) => classifyLicenseExpression(p));
    evaluated.sort((a, b) => RISK_RANK[b.risk] - RISK_RANK[a.risk]);
    const worst = evaluated[0];
    return {
      category: worst.category,
      risk: worst.risk,
      reason: `Compound AND license inherits highest risk (${worst.category}) from ${cleaned}.`,
    };
  }

  return classifySingle(cleaned);
}

export function auditLicenses(components: NormalizedComponent[]): LicenseRiskItem[] {
  return components.map((comp) => {
    const expression =
      comp.licenses.length > 0 ? comp.licenses.join(" AND ") : "UNKNOWN";
    const classified = classifyLicenseExpression(expression);
    return {
      ref: comp.ref,
      name: comp.name,
      version: comp.version,
      expression,
      category: classified.category,
      risk: classified.risk,
      reason: classified.reason,
    };
  });
}
