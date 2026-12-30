# CRA-Gate — EU Cyber Resilience Act (Article 14) & BSI TR-03183-2 CI/CD Gate

> **Legal Notice:** Technical SBOM and documentation automation aid only — **NOT** legal advice, regulatory representation, or CE conformity certification. Verify all filings with qualified EU legal counsel.

**Try It Live in Your Browser (Zero Upload):** [Interactive EU CRA / SBOM Playground →](https://iberiatools-hub.iberiatools.workers.dev/cra-gate-eu-compliance)

![CRA-Gate Interactive EU CRA Readiness Playground](assets/preview-playground.png)

**Pro Checkout (Polar.sh MoR):** **[Pro Solo ($29/mo) →](https://buy.polar.sh/polar_cl_xBQYTTXIR5Hg2YTdg5mJLifXy0EGtNHQwcbjY05Yt2c)** · **[Team ($79/mo, 10 activations) →](https://buy.polar.sh/polar_cl_RVL0B8i1fjoAXKsm8m45sZzN1Ehgs6Zc7tSWo01308D)**

Validate CycloneDX, SPDX, npm, PyPI, Cargo, and Go manifests against **10 BSI TR-03183-2 checks**, correlate **OSV.dev CVEs** with **CISA KEV** for EU CRA Article 14 24h notification triggers, emit **SARIF 2.1.0**, and generate **41-field ENISA SRP JSON drafts** + **5-language (EN, DE, FR, ES, PT) Annex VII HTML dossiers**.

## Free MIT Core vs. Pro / Team

| Feature | Free MIT Core | Pro Solo (`$29/mo`) | Team (`$79/mo`, 10 activations) |
| :--- | :---: | :---: | :---: |
| 7 SBOM / lockfile parsers + 10-check BSI TR-03183-2 scorer | Included | Included | Included |
| OSV.dev + CISA KEV Article 14 trigger + SARIF 2.1.0 | Included | Included | Included |
| Composite GitHub Action (`action.yml`) + local `stdio` MCP | Included | Included | Included |
| **41-field ENISA SRP Article 14 JSON draft & worksheet** | — | Included | Included |
| **5-language (EN, DE, FR, ES, PT) Annex VII HTML dossier** | — | Included | Included |

## Quick Usage

```bash
# Audit an SBOM or lockfile (Node 22+)
node src/cli.ts audit fixtures/cyclonedx-node.json --min-bsi 70 --offline

# Emit SARIF 2.1.0 for GitHub Code Scanning
node src/cli.ts sarif fixtures/cyclonedx-node.json --out cra-gate.sarif.json --offline

# Generate Annex VII HTML dossier (Pro / Team license key)
node src/cli.ts dossier fixtures/cyclonedx-node.json --lang en --out dossier.html --polar-key <KEY> --polar-org 64b00d54-f5e2-4965-8573-1ea974c40cda
```

### GitHub Action

```yaml
- uses: IberiaTools/cra-gate@v0.1.0
```

Published by **AnnexGate Tools** · [IberiaTools Hub](https://iberiatools-hub.iberiatools.workers.dev/)