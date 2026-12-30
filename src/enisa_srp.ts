import type {
  BsiCheckResult,
  ParsedSbom,
  VulnerabilityFinding,
} from "../vendor/eu-compliance-core/src/index.ts";

export interface EnisaSrpDraft {
  schemaVersion: string;
  disclaimer: string;
  fieldCount: number;
  notificationStage: "early_warning_24h" | "vulnerability_notification_72h" | "final_report_14d_1m";
  deadlinesUtc: {
    awarenessTimestamp: string;
    earlyWarning24hDue: string;
    notification72hDue: string;
    finalReport14dDue: string;
    finalReport30dDue: string;
  };
  fields: Record<string, string | number | boolean | string[]>;
  sections: {
    early_warning_24h: string[];
    vulnerability_notification_72h: string[];
    final_report_14d_1m: string[];
  };
}

export interface BuildEnisaSrpParams {
  sbom: ParsedSbom;
  bsiResult: BsiCheckResult;
  findings: VulnerabilityFinding[];
  awarenessIso?: string;
  manufacturerName?: string;
  contactEmail?: string;
  memberState?: string;
  productName?: string;
  productVersion?: string;
  stage?: EnisaSrpDraft["notificationStage"];
}

function addHoursIso(baseIso: string, hours: number): string {
  const ms = Date.parse(baseIso);
  const start = Number.isNaN(ms) ? Date.now() : ms;
  return new Date(start + hours * 3600 * 1000).toISOString();
}

export const ENISA_SRP_FIELD_GROUPS = {
  early_warning_24h: [
    "srp_01_report_id",
    "srp_02_report_type",
    "srp_03_legal_basis",
    "srp_04_reporting_entity_name",
    "srp_05_reporting_entity_role",
    "srp_06_contact_point_email",
    "srp_07_coordinator_member_state",
    "srp_08_awareness_timestamp_utc",
    "srp_09_early_warning_deadline_24h_utc",
    "srp_10_submission_timestamp_utc",
    "srp_11_suspected_malicious_act",
    "srp_12_cross_border_impact_suspected",
    "srp_13_affected_member_states",
    "srp_14_product_with_digital_elements_name",
  ],
  vulnerability_notification_72h: [
    "srp_15_product_version_or_range",
    "srp_16_product_category_cra_class",
    "srp_17_sbom_format_and_spec",
    "srp_18_sbom_bsi_tr03183_score",
    "srp_19_notification_72h_deadline_utc",
    "srp_20_primary_vuln_id",
    "srp_21_vuln_aliases_cve_ghsa",
    "srp_22_actively_exploited_flag",
    "srp_23_cisa_kev_date_added",
    "srp_24_severity_rating",
    "srp_25_cvss_score",
    "srp_26_affected_component_name",
    "srp_27_affected_component_version",
    "srp_28_affected_component_purl",
    "srp_29_technical_nature_summary",
    "srp_30_corrective_mitigation_steps",
    "srp_31_fixed_version_available",
    "srp_32_user_advisory_status",
  ],
  final_report_14d_1m: [
    "srp_33_final_report_14d_deadline_utc",
    "srp_34_final_report_30d_deadline_utc",
    "srp_35_root_cause_analysis_status",
    "srp_36_exploitation_severity_and_impact",
    "srp_37_affected_users_estimate",
    "srp_38_preventive_measures_taken",
    "srp_39_vex_waiver_summary",
    "srp_40_public_disclosure_timeline",
    "srp_41_human_legal_signoff_required",
  ],
};

export function buildEnisaSrpDraft(params: BuildEnisaSrpParams): EnisaSrpDraft {
  const awarenessIso = params.awarenessIso && !Number.isNaN(Date.parse(params.awarenessIso))
    ? new Date(Date.parse(params.awarenessIso)).toISOString()
    : new Date().toISOString();

  const earlyWarning24hDue = addHoursIso(awarenessIso, 24);
  const notification72hDue = addHoursIso(awarenessIso, 72);
  const finalReport14dDue = addHoursIso(awarenessIso, 14 * 24);
  const finalReport30dDue = addHoursIso(awarenessIso, 30 * 24);

  const primary =
    params.findings.find((f) => f.craArticle14Trigger) ??
    params.findings.find((f) => !f.waived) ??
    params.findings[0];

  const kevCount = params.findings.filter((f) => f.craArticle14Trigger).length;
  const waivedCount = params.findings.filter((f) => f.waived).length;
  const productName = params.productName ?? params.sbom.rootName ?? "REPLACE_PRODUCT_NAME";
  const productVersion = params.productVersion ?? params.sbom.rootVersion ?? "0.0.0";
  const stage = params.stage ?? (kevCount > 0 ? "early_warning_24h" : "vulnerability_notification_72h");

  const fields: Record<string, string | number | boolean | string[]> = {
    srp_01_report_id: `SRP-DRAFT-${awarenessIso.slice(0, 10).replace(/-/g, "")}-${primary ? primary.vulnId.replace(/[^A-Za-z0-9-]/g, "") : "PRELIM"}`,
    srp_02_report_type: stage,
    srp_03_legal_basis: "Regulation (EU) 2024/2847 Article 14",
    srp_04_reporting_entity_name: params.manufacturerName ?? "REPLACE_MANUFACTURER_NAME",
    srp_05_reporting_entity_role: "manufacturer",
    srp_06_contact_point_email: params.contactEmail ?? "security@localhost.invalid",
    srp_07_coordinator_member_state: params.memberState ?? "REPLACE_EU_MEMBER_STATE_ISO2",
    srp_08_awareness_timestamp_utc: awarenessIso,
    srp_09_early_warning_deadline_24h_utc: earlyWarning24hDue,
    srp_10_submission_timestamp_utc: "PENDING_HUMAN_SUBMISSION",
    srp_11_suspected_malicious_act: kevCount > 0 ? "TO_BE_ASSESSED" : "NO",
    srp_12_cross_border_impact_suspected: "TO_BE_ASSESSED",
    srp_13_affected_member_states: ["TO_BE_ASSESSED"],
    srp_14_product_with_digital_elements_name: productName,

    srp_15_product_version_or_range: productVersion,
    srp_16_product_category_cra_class: "Default / verify Important Class I/II or Critical",
    srp_17_sbom_format_and_spec: `${params.sbom.format}${params.sbom.specVersion ? ` (${params.sbom.specVersion})` : ""}`,
    srp_18_sbom_bsi_tr03183_score: params.bsiResult.score,
    srp_19_notification_72h_deadline_utc: notification72hDue,
    srp_20_primary_vuln_id: primary?.vulnId ?? "NONE_DETECTED",
    srp_21_vuln_aliases_cve_ghsa: primary?.aliases ?? [],
    srp_22_actively_exploited_flag: Boolean(primary?.craArticle14Trigger),
    srp_23_cisa_kev_date_added: primary?.kevDateAdded ?? "N/A",
    srp_24_severity_rating: primary?.severity ?? "NONE",
    srp_25_cvss_score: primary?.cvssScore ?? 0,
    srp_26_affected_component_name: primary?.componentName ?? "N/A",
    srp_27_affected_component_version: primary?.componentVersion ?? "N/A",
    srp_28_affected_component_purl: primary?.purl ?? "N/A",
    srp_29_technical_nature_summary:
      primary?.summary || "No unwaived actively exploited vulnerability detected in provided SBOM.",
    srp_30_corrective_mitigation_steps:
      primary?.kevRequiredAction ??
      (primary?.fixedVersion
        ? `Upgrade ${primary.componentName} to ${primary.fixedVersion} or apply OpenVEX verified mitigation.`
        : "Monitor vendor advisories and keep SBOM updated."),
    srp_31_fixed_version_available: primary?.fixedVersion ?? "UNKNOWN",
    srp_32_user_advisory_status: "DRAFT_PENDING_REVIEW",

    srp_33_final_report_14d_deadline_utc: finalReport14dDue,
    srp_34_final_report_30d_deadline_utc: finalReport30dDue,
    srp_35_root_cause_analysis_status: "IN_PROGRESS",
    srp_36_exploitation_severity_and_impact:
      kevCount > 0 ? `${kevCount} unwaived KEV match(es) detected — verify production exposure.` : "No KEV match detected.",
    srp_37_affected_users_estimate: "TO_BE_ASSESSED",
    srp_38_preventive_measures_taken: "Automated CI SBOM & KEV gating via CRA-Gate.",
    srp_39_vex_waiver_summary: `${waivedCount} finding(s) waived via OpenVEX statements.`,
    srp_40_public_disclosure_timeline: "Coordinate after patch availability and CSIRT alignment.",
    srp_41_human_legal_signoff_required: true,
  };

  return {
    schemaVersion: "enisa-srp-draft-v0.1-41fields",
    disclaimer:
      "SRP-mapped draft JSON and copy-ready worksheet for technical preparation only. Verify live ENISA SRP portal acceptance format before filing. Not legal advice.",
    fieldCount: Object.keys(fields).length,
    notificationStage: stage,
    deadlinesUtc: {
      awarenessTimestamp: awarenessIso,
      earlyWarning24hDue,
      notification72hDue,
      finalReport14dDue,
      finalReport30dDue,
    },
    fields,
    sections: ENISA_SRP_FIELD_GROUPS,
  };
}

export function renderEnisaSrpWorksheet(draft: EnisaSrpDraft): string {
  const lines: string[] = [
    "ENISA SRP ARTICLE 14 — COPY-READY WORKSHEET (41 FIELDS)",
    `Schema: ${draft.schemaVersion}`,
    `Stage: ${draft.notificationStage}`,
    `Notice: ${draft.disclaimer}`,
    "",
    "UTC DEADLINES:",
    `  Awareness:       ${draft.deadlinesUtc.awarenessTimestamp}`,
    `  24h Early Warn:  ${draft.deadlinesUtc.earlyWarning24hDue}`,
    `  72h Notify:      ${draft.deadlinesUtc.notification72hDue}`,
    `  14d Final Min:   ${draft.deadlinesUtc.finalReport14dDue}`,
    `  30d Final Max:   ${draft.deadlinesUtc.finalReport30dDue}`,
    "",
  ];

  for (const [section, keys] of Object.entries(draft.sections)) {
    lines.push(`[${section.toUpperCase()}]`);
    for (const k of keys) {
      const val = draft.fields[k];
      const rendered = Array.isArray(val) ? val.join(", ") : String(val);
      lines.push(`  ${k}: ${rendered}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}
