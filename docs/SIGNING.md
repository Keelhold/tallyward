# Signing an evidence bundle

Tallyward writes `SHA256SUMS` over every file in the output directory and records hashes of the cited source files in `manifest.json`. It does not sign anything itself yet. Signing the checksum file covers the whole bundle.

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
