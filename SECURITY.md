# Security Policy

## Trust Boundaries

- **Redaction Vault (`~/.agentveil/vaults/`)**: Stores plaintext sensitive values mapped to `__AV_KIND_N__` placeholders with `0600` file permissions. Never commit vault files or share them with untrusted models.
- **Trusted & Detector Models**: Only models matching `trusted` or selected as `detectorModel` receive unredacted text (with deterministic rules/dictionary pre-masked where configured).
- **Tool Privacy Guard**: Untrusted main models are guarded against reading `~/.agentveil/`, forging placeholders, unconfirmed visual image reads, exit-code side channels, and obfuscated exfiltration scripts.

## License & Package Provenance

- `@psychoscales/agentveil-dsh` and `@psychoscales/agentveil-pi` in this repository are open-source (MIT) and verifiable from source.
- `@psychoscales/agentveil` is distributed as proprietary compiled binaries (`dist/index.js` + `wasm/agentveil_core_bg.wasm`) maintained in a separate private repository.

## Reporting a Vulnerability

Please do **not** open public GitHub issues with exploit details or leaked credentials. Contact the maintainers privately via security advisories / direct maintainer contact to coordinate a fix before disclosure.
