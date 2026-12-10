# Signing an evidence bundle

This page is about the v0.1 report bundle written by `discover`, `prove` and `report`. Tallyward writes `SHA256SUMS` over every file in that output directory and records hashes of the cited source files in `manifest.json`. It does not sign that bundle itself yet. Signing the checksum file covers the whole bundle.

The newer `scan`, `hub` and `package` commands do sign: their evidence is written as Keelhold Evidence Link (KEL) bundles with Ed25519 + ML-DSA-65 signatures, and an auditor package's `SHA256SUMS` carries a KEL blob signature. See [tallyward/kel/SPEC.md](../tallyward/kel/SPEC.md) and, for key handling, [THREAT_MODEL.md](THREAT_MODEL.md).

## With cosign (optional)

Key pair, no transparency log (keeps metadata about your estate out of the public Rekor log):

```sh
cosign generate-key-pair
cosign sign-blob --key cosign.key --tlog-upload=false --bundle SHA256SUMS.bundle tallyward-out/SHA256SUMS
```

Verify:

```sh
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true --bundle SHA256SUMS.bundle tallyward-out/SHA256SUMS
cd tallyward-out && sha256sum -c SHA256SUMS
```

Keyless signing with an OIDC identity (`cosign sign-blob --bundle SHA256SUMS.bundle SHA256SUMS`) records the signature in the public Rekor log. Use it only if publishing that metadata is acceptable.

Flag names differ between cosign releases; check `cosign sign-blob --help` for the version you run. Files ending in `.sig`, `.pem` or `.bundle` in the output directory are excluded from `SHA256SUMS` so a signature can sit next to the bundle.
