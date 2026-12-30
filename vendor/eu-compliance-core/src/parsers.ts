import type {
  ComponentHash,
  Ecosystem,
  NormalizedComponent,
  ParsedSbom,
} from "./types.ts";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : undefined;
}

function ecosystemFromPurl(purl?: string): Ecosystem {
  if (!purl) return "unknown";
  const lower = purl.toLowerCase();
  if (lower.startsWith("pkg:npm/")) return "npm";
  if (lower.startsWith("pkg:pypi/")) return "PyPI";
  if (lower.startsWith("pkg:cargo/")) return "crates.io";
  if (lower.startsWith("pkg:golang/") || lower.startsWith("pkg:go/")) return "Go";
  return "unknown";
}

export function buildPurl(ecosystem: Ecosystem, name: string, version: string): string {
  const cleanVer = version.replace(/^v(?=\d)/, "");
  switch (ecosystem) {
    case "npm": {
      if (name.startsWith("@")) {
        const [scope, pkg] = name.split("/");
        return `pkg:npm/${encodeURIComponent(scope)}/${pkg}@${cleanVer}`;
      }
      return `pkg:npm/${name}@${cleanVer}`;
    }
    case "PyPI":
      return `pkg:pypi/${name.toLowerCase().replace(/_/g, "-")}@${cleanVer}`;
    case "crates.io":
      return `pkg:cargo/${name}@${cleanVer}`;
    case "Go":
      return `pkg:golang/${name}@${version}`;
    default:
      return `pkg:generic/${name}@${cleanVer}`;
  }
}

function extractCdxLicenses(raw: unknown): string[] {
  const out: string[] = [];
  for (const item of asArray(raw)) {
    const obj = asRecord(item);
    if (!obj) continue;
    const expr = asString(obj.expression);
    if (expr) {
      out.push(expr);
      continue;
    }
    const lic = asRecord(obj.license);
    if (lic) {
      const id = asString(lic.id) ?? asString(lic.name);
      if (id) out.push(id);
    }
  }
  return out;
}

function extractCdxHashes(raw: unknown): ComponentHash[] {
  const out: ComponentHash[] = [];
  for (const item of asArray(raw)) {
    const obj = asRecord(item);
    if (!obj) continue;
    const alg = asString(obj.alg);
    const content = asString(obj.content);
    if (alg && content) {
      out.push({ alg: alg.toUpperCase(), content });
    }
  }
  return out;
}

export function parseCycloneDx(input: unknown): ParsedSbom {
  const doc = typeof input === "string" ? JSON.parse(input) : input;
  const root = asRecord(doc);
  if (!root || root.bomFormat !== "CycloneDX") {
    throw new Error("Invalid CycloneDX document: missing bomFormat='CycloneDX'.");
  }

  const meta = asRecord(root.metadata);
  const metaComponent = asRecord(meta?.component);
  let creator: string | undefined;
  const tools = meta?.tools;
  if (Array.isArray(tools) && tools.length > 0) {
    const t0 = asRecord(tools[0]);
    const tVendor = asString(t0?.vendor);
    const tName = asString(t0?.name);
    creator = [tVendor, tName].filter(Boolean).join(" ") || undefined;
  } else {
    const toolObj = asRecord(tools);
    const comps = asArray(toolObj?.components);
    if (comps.length > 0) {
      const c0 = asRecord(comps[0]);
      creator = [asString(c0?.group), asString(c0?.name)].filter(Boolean).join(" ") || undefined;
    }
  }
  if (!creator && Array.isArray(meta?.authors) && meta.authors.length > 0) {
    const a0 = asRecord(meta.authors[0]);
    creator = asString(a0?.name);
  }

  const components: NormalizedComponent[] = [];
  for (const rawComp of asArray(root.components)) {
    const c = asRecord(rawComp);
    if (!c) continue;
    const name = asString(c.name) ?? "";
    const group = asString(c.group);
    const fullName = group && !name.startsWith("@") && !name.includes("/")
      ? `${group}/${name}`
      : name;
    const version = asString(c.version) ?? "";
    const purl = asString(c.purl);
    const bomRef = asString(c["bom-ref"]) ?? purl ?? `${fullName}@${version}`;
    const supplierObj = asRecord(c.supplier);
    const supplier = asString(supplierObj?.name) ?? asString(c.author) ?? asString(c.publisher);
    components.push({
      ref: bomRef,
      name: fullName,
      version,
      ecosystem: ecosystemFromPurl(purl),
      purl,
      licenses: extractCdxLicenses(c.licenses),
      supplier,
      hashes: extractCdxHashes(c.hashes),
    });
  }

  return {
    format: "cyclonedx",
    specVersion: asString(root.specVersion),
    creator,
    timestamp: asString(meta?.timestamp),
    rootName: asString(metaComponent?.name),
    rootVersion: asString(metaComponent?.version),
    components,
  };
}

export function parseSpdx(input: unknown): ParsedSbom {
  const doc = typeof input === "string" ? JSON.parse(input) : input;
  const root = asRecord(doc);
  if (!root || !asString(root.spdxVersion)) {
    throw new Error("Invalid SPDX document: missing spdxVersion.");
  }

  const creationInfo = asRecord(root.creationInfo);
  const creators = asArray(creationInfo?.creators)
    .map((x) => asString(x))
    .filter((x): x is string => Boolean(x));

  const components: NormalizedComponent[] = [];
  for (const rawPkg of asArray(root.packages)) {
    const pkg = asRecord(rawPkg);
    if (!pkg) continue;
    const name = asString(pkg.name) ?? "";
    const version = asString(pkg.versionInfo) ?? "";
    const spdxId = asString(pkg.SPDXID) ?? `${name}@${version}`;
    let purl: string | undefined;
    for (const ref of asArray(pkg.externalRefs)) {
      const r = asRecord(ref);
      if (r?.referenceType === "purl") {
        purl = asString(r.referenceLocator);
        if (purl) break;
      }
    }
    const licCandidates = [
      asString(pkg.licenseConcluded),
      asString(pkg.licenseDeclared),
    ].filter((x): x is string => Boolean(x) && x !== "NOASSERTION" && x !== "NONE");
    const licenses = licCandidates.length > 0 ? [licCandidates[0]] : [];

    const hashes: ComponentHash[] = [];
    for (const chk of asArray(pkg.checksums)) {
      const ch = asRecord(chk);
      const alg = asString(ch?.algorithm);
      const content = asString(ch?.checksumValue);
      if (alg && content) hashes.push({ alg: alg.toUpperCase(), content });
    }

    const rawSupplier = asString(pkg.supplier) ?? asString(pkg.originator);
    const supplier =
      rawSupplier && rawSupplier !== "NOASSERTION" && rawSupplier !== "NONE"
        ? rawSupplier
        : undefined;

    components.push({
      ref: spdxId,
      name,
      version,
      ecosystem: ecosystemFromPurl(purl),
      purl,
      licenses,
      supplier,
      hashes,
    });
  }

  return {
    format: "spdx",
    specVersion: asString(root.spdxVersion),
    creator: creators.length > 0 ? creators.join("; ") : undefined,
    timestamp: asString(creationInfo?.created),
    rootName: asString(root.name),
    rootVersion: components[0]?.version,
    components,
  };
}

function integrityToHashes(integrity?: string): ComponentHash[] {
  if (!integrity) return [];
  const match = integrity.match(/^(sha512|sha384|sha256|sha1)-(.+)$/i);
  if (!match) return [];
  const algMap: Record<string, string> = {
    sha512: "SHA-512",
    sha384: "SHA-384",
    sha256: "SHA-256",
    sha1: "SHA-1",
  };
  return [{ alg: algMap[match[1].toLowerCase()] ?? match[1].toUpperCase(), content: match[2] }];
}

function cleanNodeModulesName(pkgPath: string): string {
  const marker = "node_modules/";
  const idx = pkgPath.lastIndexOf(marker);
  return idx >= 0 ? pkgPath.slice(idx + marker.length) : pkgPath;
}

export function parsePackageLock(input: unknown): ParsedSbom {
  const doc = typeof input === "string" ? JSON.parse(input) : input;
  const root = asRecord(doc);
  if (!root || (!asRecord(root.packages) && !asRecord(root.dependencies))) {
    throw new Error("Invalid package-lock.json: missing packages/dependencies.");
  }

  const lockfileVersion = Number(root.lockfileVersion ?? 1);
  const rootName = asString(root.name);
  const rootVersion = asString(root.version);
  const components: NormalizedComponent[] = [];
  const seen = new Set<string>();

  const packagesObj = asRecord(root.packages);
  if (packagesObj) {
    const rootPkg = asRecord(packagesObj[""]);
    const directDeps = new Set<string>([
      ...Object.keys(asRecord(rootPkg?.dependencies) ?? {}),
      ...Object.keys(asRecord(rootPkg?.devDependencies) ?? {}),
      ...Object.keys(asRecord(rootPkg?.optionalDependencies) ?? {}),
    ]);
    for (const [pkgPath, rawEntry] of Object.entries(packagesObj)) {
      if (pkgPath === "") continue;
      const entry = asRecord(rawEntry);
      if (!entry || entry.link === true) continue;
      const name = asString(entry.name) ?? cleanNodeModulesName(pkgPath);
      const version = asString(entry.version) ?? "";
      if (!name || !version) continue;
      const ref = `npm:${name}@${version}`;
      if (seen.has(ref)) continue;
      seen.add(ref);
      const lic = asString(entry.license);
      components.push({
        ref,
        name,
        version,
        ecosystem: "npm",
        purl: buildPurl("npm", name, version),
        licenses: lic ? [lic] : [],
        hashes: integrityToHashes(asString(entry.integrity)),
        direct: pkgPath === `node_modules/${name}` && directDeps.has(name),
      });
    }
  } else {
    const walkDeps = (depsObj: Record<string, unknown>, isDirect: boolean) => {
      for (const [name, rawEntry] of Object.entries(depsObj)) {
        const entry = asRecord(rawEntry);
        if (!entry) continue;
        const version = asString(entry.version) ?? "";
        if (name && version) {
          const ref = `npm:${name}@${version}`;
          if (!seen.has(ref)) {
            seen.add(ref);
            components.push({
              ref,
              name,
              version,
              ecosystem: "npm",
              purl: buildPurl("npm", name, version),
              licenses: [],
              hashes: integrityToHashes(asString(entry.integrity)),
              direct: isDirect,
            });
          }
        }
        const nested = asRecord(entry.dependencies);
        if (nested) walkDeps(nested, false);
      }
    };
    const deps = asRecord(root.dependencies);
    if (deps) walkDeps(deps, true);
  }

  return {
    format: "package-lock",
    specVersion: `lockfileVersion-${lockfileVersion}`,
    creator: "npm",
    rootName,
    rootVersion,
    components,
  };
}

export function parseRequirementsTxt(text: string): ParsedSbom {
  const components: NormalizedComponent[] = [];
  const seen = new Set<string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const withoutComment = rawLine.split("#")[0]?.trim() ?? "";
    if (!withoutComment || withoutComment.startsWith("-")) continue;
    const withoutMarker = withoutComment.split(";")[0]?.trim() ?? "";
    const match = withoutMarker.match(
      /^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:===|==|~=|>=|<=|>|<)\s*([A-Za-z0-9._+!-]+)/
    );
    if (!match) continue;
    const name = match[1];
    const version = match[2];
    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    components.push({
      ref: `pypi:${name.toLowerCase()}@${version}`,
      name,
      version,
      ecosystem: "PyPI",
      purl: buildPurl("PyPI", name, version),
      licenses: [],
      hashes: [],
      direct: true,
    });
  }
  return {
    format: "requirements-txt",
    specVersion: "pip-requirements",
    creator: "pip",
    components,
  };
}

export function parsePyprojectToml(text: string): ParsedSbom {
  const components: NormalizedComponent[] = [];
  const seen = new Set<string>();
  let rootName: string | undefined;
  let rootVersion: string | undefined;
  let section = "";
  let inDepsArray = false;

  const addDep = (name: string, version: string) => {
    const cleanVer = version.replace(/^[\^~>=<!\s]+/, "").split(",")[0]?.trim() || "0.0.0";
    const key = `${name.toLowerCase()}@${cleanVer}`;
    if (!name || seen.has(key)) return;
    seen.add(key);
    components.push({
      ref: `pypi:${name.toLowerCase()}@${cleanVer}`,
      name,
      version: cleanVer,
      ecosystem: "PyPI",
      purl: buildPurl("PyPI", name, cleanVer),
      licenses: [],
      hashes: [],
      direct: true,
    });
  };

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;

    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      inDepsArray = false;
      continue;
    }

    if (section === "project" || section === "tool.poetry") {
      const nameM = line.match(/^name\s*=\s*["']([^"']+)["']/);
      if (nameM && !rootName) rootName = nameM[1];
      const verM = line.match(/^version\s*=\s*["']([^"']+)["']/);
      if (verM && !rootVersion) rootVersion = verM[1];
    }

    if (section === "project" && /^dependencies\s*=\s*\[/.test(line)) {
      inDepsArray = !line.includes("]");
      const inlineItems = line.matchAll(/["']([^"']+)["']/g);
      for (const m of inlineItems) {
        const spec = m[1].split(";")[0]?.trim() ?? "";
        const dm = spec.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:===|==|~=|>=|<=|>|<)?\s*([A-Za-z0-9._+!-]*)/);
        if (dm) addDep(dm[1], dm[2] || "0.0.0");
      }
      continue;
    }

    if (inDepsArray) {
      if (line.includes("]")) inDepsArray = false;
      const items = line.matchAll(/["']([^"']+)["']/g);
      for (const m of items) {
        const spec = m[1].split(";")[0]?.trim() ?? "";
        const dm = spec.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:===|==|~=|>=|<=|>|<)?\s*([A-Za-z0-9._+!-]*)/);
        if (dm) addDep(dm[1], dm[2] || "0.0.0");
      }
      continue;
    }

    if (
      section === "tool.poetry.dependencies" ||
      section === "tool.poetry.group.dev.dependencies"
    ) {
      const pm = line.match(/^([A-Za-z0-9._-]+)\s*=\s*(.+)$/);
      if (!pm || pm[1].toLowerCase() === "python") continue;
      const val = pm[2].trim();
      const strM = val.match(/^["']([^"']+)["']/);
      const inlineVerM = val.match(/version\s*=\s*["']([^"']+)["']/);
      if (strM) addDep(pm[1], strM[1]);
      else if (inlineVerM) addDep(pm[1], inlineVerM[1]);
    }
  }

  return {
    format: "pyproject-toml",
    specVersion: "PEP-621/Poetry",
    creator: "pyproject.toml",
    rootName,
    rootVersion,
    components,
  };
}

export function parseCargoLock(text: string): ParsedSbom {
  const components: NormalizedComponent[] = [];
  const blocks = text.split(/\[\[package\]\]/);
  for (let i = 1; i < blocks.length; i++) {
    const block = blocks[i];
    const nameM = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verM = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (!nameM || !verM) continue;
    const sumM = block.match(/^\s*checksum\s*=\s*"([^"]+)"/m);
    const name = nameM[1];
    const version = verM[1];
    components.push({
      ref: `cargo:${name}@${version}`,
      name,
      version,
      ecosystem: "crates.io",
      purl: buildPurl("crates.io", name, version),
      licenses: [],
      hashes: sumM ? [{ alg: "SHA-256", content: sumM[1] }] : [],
    });
  }
  return {
    format: "cargo-lock",
    specVersion: "cargo-lock",
    creator: "cargo",
    components,
  };
}

export function parseGoMod(text: string): ParsedSbom {
  const components: NormalizedComponent[] = [];
  let rootName: string | undefined;
  let goVersion: string | undefined;
  let inRequireBlock = false;
  const seen = new Set<string>();

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("//")) continue;
    if (line.startsWith("module ")) {
      rootName = line.slice("module ".length).trim();
      continue;
    }
    if (line.startsWith("go ")) {
      goVersion = line.slice("go ".length).trim();
      continue;
    }
    if (/^require\s*\($/.test(line)) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && line === ")") {
      inRequireBlock = false;
      continue;
    }
    const reqLine = line.startsWith("require ")
      ? line.slice("require ".length).trim()
      : inRequireBlock
        ? line
        : "";
    if (!reqLine) continue;
    const isIndirect = /\/\/\s*indirect\b/i.test(reqLine);
    const clean = reqLine.split("//")[0]?.trim() ?? "";
    const parts = clean.split(/\s+/);
    if (parts.length < 2) continue;
    const [modPath, version] = parts;
    const key = `${modPath}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    components.push({
      ref: `go:${modPath}@${version}`,
      name: modPath,
      version,
      ecosystem: "Go",
      purl: buildPurl("Go", modPath, version),
      licenses: [],
      hashes: [],
      direct: !isIndirect,
    });
  }

  return {
    format: "go-mod",
    specVersion: goVersion ? `go-${goVersion}` : "go-mod",
    creator: "go",
    rootName,
    components,
  };
}

export function parseAuto(content: string, filenameHint?: string): ParsedSbom {
  const hint = (filenameHint ?? "").toLowerCase();
  const trimmed = content.trim();

  if (hint.endsWith("cargo.lock") || /^\s*\[\[package\]\]/m.test(trimmed)) {
    return parseCargoLock(content);
  }
  if (hint.endsWith("go.mod") || /^\s*module\s+\S+/m.test(trimmed)) {
    return parseGoMod(content);
  }
  if (hint.endsWith("pyproject.toml") || /^\[(project|tool\.poetry)/m.test(trimmed)) {
    return parsePyprojectToml(content);
  }
  if (hint.endsWith("requirements.txt")) {
    return parseRequirementsTxt(content);
  }

  if (trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (parsed.bomFormat === "CycloneDX") return parseCycloneDx(parsed);
    if (typeof parsed.spdxVersion === "string") return parseSpdx(parsed);
    if (parsed.packages || parsed.dependencies) return parsePackageLock(parsed);
    throw new Error("Unrecognized JSON SBOM/manifest format.");
  }

  return parseRequirementsTxt(content);
}
