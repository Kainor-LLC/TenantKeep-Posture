# CycloneDX schemas (vendored)

`bom-1.6.schema.json` and `spdx.schema.json` are CycloneDX's own files, copied unchanged from the `schema/` folder of
https://github.com/CycloneDX/specification at tag `1.6.2`. They are licensed under the Apache License 2.0 by their
authors, not under this repository's licence.

`tests/SupplyChain.Tests.ps1` validates the SBOM that `build.ps1 -Task Sbom` writes against them, and checks each file's
SHA-256 so an edited copy fails. The schema's third file, `jsf-0.82.schema.json`, is not vendored; the test explains why
and what stands in for it.
