# Certificate Viewer for Seer

**Inspect X.509 certificates, chains, SANs and PKCS#12 containers — instantly, offline, inside [Seer](https://1218.io).**

CertViewer is a native DLL preview plugin built with C++17 and Qt 6.8. Press **Space** on a `.cer`, `.crt`, `.pem`, `.der`, `.p7b`, `.pfx` or `.p12` file and get a readable certificate summary, the chain as a tree, per-node details and one-key copy — without opening a certificate manager.

## What you get

- **Chain tree** from root → intermediate → leaf, including "Other certificates" and private-key groups.
- **Summary card** with expiry countdown, structural state, trust state, revocation status, private-key state, algorithm strength and certificate purpose.
- **Full detail pane**: subject/issuer DN, serial, validity, key usage, EKU, SANs (Punycode decoded), SHA-1/SHA-256 fingerprints, AIA/OCSP URLs.
- **PKCS#12** containers unlocked by an inline password field, imported into memory only.
- **Multi-certificate PEM** bundles (`fullchain.pem`) and PEM-embedded PKCS#7.

## Guarantees

- **No network access.** Chain building uses `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL`, AIA and automatic root updates are disabled, and revocation is never queried. The UI always shows `Revocation unchecked`.
- **Private keys never touch disk.** PKCS#12 imports use `PKCS12_NO_PERSIST_KEY`; key material is read into memory, compared, and zeroed. The private-key body is never rendered; only metadata is shown.
- **Only reads the file.** Nothing is written next to the inspected file.

## Supported files

| Suffix | Behaviour |
| :--- | :--- |
| `.pem` | Certificate bundles, `TRUSTED CERTIFICATE`, PKCS#7 armor, private keys, CSRs |
| `.cer` `.crt` `.der` | Single DER certificate |
| `.p7b` | PKCS#7 certificate store |
| `.pfx` `.p12` | PKCS#12 container (password prompt when needed) |

Files that are not certificates are forwarded to Seer's text viewer automatically, so nothing becomes unreadable because of this plugin.

## Installation

1. Build the plugin (see below) or download a release.
2. In Seer open **Settings → Viewers → Local → +** and pick the packaged `.zip`
   (`plugin.json` must sit at the archive root).
3. Press Space on a certificate file.

## Building

Requirements: Qt 6.8 (MSVC 2022 x64), CMake 3.22+, and the [Seer SDK](https://github.com/ccseer/Seer-sdk) checked out next to this repository (or fetched automatically).

```powershell
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo `
      -DCMAKE_PREFIX_PATH=C:/path/to/Qt/6.8.3/msvc2022_64
cmake --build build
```

Adjust `CMAKE_PREFIX_PATH` for your Qt installation. The plugin `CertViewer.dll` is written to `build/`.

Release builds must use the **dynamic CRT (`/MD`)**; Debug or `/MT` builds fail to load in Seer.

## Tests

```powershell
ctest --test-dir build --output-on-failure
```

Fixtures are generated once with `tests/tools/make_fixtures.ps1` (requires OpenSSL) and committed; the test suite never needs an external toolchain. All certificates, private keys and passwords under `tests/fixtures/` are generated test-only material and must never be used or trusted in production.

## Packaging

The archive root holds exactly `plugin.json` and `CertViewer.dll`; this DLL plugin takes no command-line arguments, so no package `README.md` is staged. The repository README above remains the project documentation.

```powershell
Push-Location bin
7z a -tzip -mx=9 "$PWD/../../cert-viewer-1.0.0.zip" *
Pop-Location
```

When `7z` is unavailable, use `Compress-Archive -Path * -DestinationPath <zip> -CompressionLevel Optimal`.

## Limitations

- v1 does not claim `.key`, `.csr` or `.req`; view those through the text viewer.
- No OCSP/CRL lookups, no certificate installation, no trust-store writes, no key export.
- Certificate parsing happens in-process: a malformed input could take the host down. Files are capped at 16 MB and hostile KDF parameters are rejected before import.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
