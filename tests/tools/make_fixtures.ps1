#requires -Version 5.1
<#
    One-shot fixture generator. Committed output lives in tests/fixtures/ and
    the test suite never needs openssl at run time.
#>
param(
    [string]$OpenSSL = "openssl",
    [switch]$Large
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$fixtures = Join-Path $root "fixtures"
New-Item -ItemType Directory -Force -Path $fixtures | Out-Null
Push-Location $fixtures
try {
    $env:OPENSSL_CONF = ""
    # openssl writes keygen progress to stderr; PowerShell would treat that as a
    # terminating native-command error under "Stop".
    $ErrorActionPreference = "Continue"

    function New-Keys([string]$name, [string]$alg) {
        if ($alg -eq "rsa") {
            & $OpenSSL genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 `
                -out "$name.key" 2>$null | Out-Null
        } else {
            & $OpenSSL genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 `
                -out "$name.key" 2>$null | Out-Null
        }
        if ($LASTEXITCODE -ne 0) { throw "openssl genpkey failed for $name" }
    }

    # --- basic self-signed -------------------------------------------------
    New-Keys "rsa2048-selfsigned" "rsa"
    & $OpenSSL req -x509 -new -key "rsa2048-selfsigned.key" -sha256 -days 3650 `
        -subj "/CN=Self Signed Test/O=Seer" -out "rsa2048-selfsigned.pem"
    & $OpenSSL x509 -in "rsa2048-selfsigned.pem" -outform DER -out "rsa2048.der"
    & $OpenSSL pkcs8 -topk8 -nocrypt -in "rsa2048-selfsigned.key" `
        -outform DER -out "rsa2048.key.der"

    # --- 3-level chain -----------------------------------------------------
    $ext = Join-Path $fixtures "ext.cnf"
    @"
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:example.com,DNS:www.example.com,IP:192.0.2.10
"@ | Set-Content -Encoding ascii $ext

    New-Keys "chain3-root" "rsa"
    & $OpenSSL req -x509 -new -key "chain3-root.key" -sha256 -days 7300 `
        -subj "/CN=Seer Test Root CA/O=Seer" -extensions ca `
        -config $ext -out "chain3-root.pem"

    New-Keys "chain3-intermediate" "rsa"
    & $OpenSSL req -new -key "chain3-intermediate.key" `
        -subj "/CN=Seer Test Intermediate CA/O=Seer" -out "intermediate.csr"
    & $OpenSSL x509 -req -in "intermediate.csr" -CA "chain3-root.pem" `
        -CAkey "chain3-root.key" -CAcreateserial -days 3650 -sha256 `
        -extfile $ext -extensions ca -out "chain3-intermediate.pem"

    New-Keys "chain3-leaf" "rsa"
    & $OpenSSL req -new -key "chain3-leaf.key" `
        -subj "/CN=example.com/O=Seer" -out "leaf.csr"
    & $OpenSSL x509 -req -in "leaf.csr" -CA "chain3-intermediate.pem" `
        -CAkey "chain3-intermediate.key" -CAcreateserial -days 825 -sha256 `
        -extfile $ext -extensions leaf -out "leaf.pem"

    Get-Content "leaf.pem", "chain3-intermediate.pem", "chain3-root.pem" |
        Set-Content -Encoding ascii "chain3.pem"
    Copy-Item "leaf.pem" "chain-missing-intermediate.pem"

    # expired intermediate
    New-Keys "expired-intermediate" "rsa"
    & $OpenSSL req -new -key "expired-intermediate.key" `
        -subj "/CN=Seer Expired Intermediate/O=Seer" -out "expired.csr"
    & $OpenSSL x509 -req -in "expired.csr" -CA "chain3-root.pem" `
        -CAkey "chain3-root.key" -days -1 -sha256 -extfile $ext -extensions ca `
        -out "expired-intermediate.pem" 2>$null

    # key-only
    Copy-Item "chain3-leaf.key" "key-only.pem"

    # mixed cert + key
    Get-Content "leaf.pem", "chain3-leaf.key" |
        Set-Content -Encoding ascii "rsa-with-key.pem"

    New-Keys "wrong-key" "rsa"
    Get-Content "leaf.pem", "wrong-key.key" |
        Set-Content -Encoding ascii "rsa-wrong-key.pem"

    # EC leaf + key
    & $OpenSSL req -x509 -newkey EC -pkeyopt ec_paramgen_curve:P-256 `
        -nodes -keyout "ec-leaf.key" -sha256 -days 825 `
        -subj "/CN=ec.example.com/O=Seer" -out "ec-leaf.pem"
    Get-Content "ec-leaf.pem", "ec-leaf.key" |
        Set-Content -Encoding ascii "ec-with-key.pem"
    # Same shape as ec-with-key.pem, but the key is exported with a compressed
    # public point (0x02 lead) while the certificate keeps the uncompressed one:
    # byte equality between the two encodings reports a false mismatch.
    & $OpenSSL req -x509 -newkey EC -pkeyopt ec_paramgen_curve:P-256 -nodes `
        -keyout "ec-compressed.key" -sha256 -days 825 `
        -subj "/CN=ec-compressed.example.com/O=Seer" -out "ec-compressed.pem"
    & $OpenSSL ec -in "ec-compressed.key" -conv_form compressed `
        -out "ec-compressed-sec1.key"
    Get-Content "ec-compressed.pem", "ec-compressed-sec1.key" |
        Set-Content -Encoding ascii "ec-compressed-key.pem"
    & $OpenSSL ec -in "ec-leaf.key" -no_public -out "ec-no-pubkey.key"
    Get-Content "ec-leaf.pem", "ec-no-pubkey.key" |
        Set-Content -Encoding ascii "ec-no-pubkey.pem"
    & $OpenSSL pkcs8 -topk8 -nocrypt -in "ec-no-pubkey.key" `
        -out "ec-no-pubkey-pkcs8.key"
    Get-Content "ec-leaf.pem", "ec-no-pubkey-pkcs8.key" |
        Set-Content -Encoding ascii "ec-pkcs8-no-pubkey.pem"

    # CSR only
    Copy-Item "leaf.csr" "request.pem" -ErrorAction SilentlyContinue

    # plain text
    "This is a text file renamed to .pem`r`nNo certificate here." |
        Set-Content -Encoding ascii "text.pem"
    "not a certificate at all" | Set-Content -Encoding ascii "garbage.cer"

    # --- PKCS#12 -----------------------------------------------------------
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "cert-only.pfx" -nokeys -passout pass:
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "empty-pass-empty.pfx" -passout pass:
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "pass123.pfx" -passout pass:pass123
    # NULL vs L"" is a runtime API difference, not a file difference; two
    # files with an empty password cover both call styles.
    Copy-Item "empty-pass-empty.pfx" "empty-pass-null.pfx"
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "openssl-rsa.pfx" -passout pass:pass123
    # MAC digest Crypt32 cannot compute: PFXVerifyPassword rejects it with the
    # same ERROR_INVALID_PASSWORD a wrong password produces, so only the scan can
    # tell "unsupported container" from "wrong password".
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "mac-sha3.pfx" -passout pass:pass123 -macalg sha3-256

    New-Keys "ec-pfx" "ec"
    & $OpenSSL req -x509 -new -key "ec-pfx.key" -sha256 -days 825 `
        -subj "/CN=ec-pfx.example.com/O=Seer" -out "ec-pfx.pem"
    & $OpenSSL pkcs12 -export -inkey "ec-pfx.key" -in "ec-pfx.pem" `
        -out "openssl-ec.pfx" -passout pass:pass123

    # truncated + heavy KDF pfx
    $bytes = [IO.File]::ReadAllBytes((Join-Path $fixtures "pass123.pfx"))
    [IO.File]::WriteAllBytes((Join-Path $fixtures "truncated.pfx"),
        $bytes[0..([int]($bytes.Length / 2))])
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "kdf-heavy.pfx" -passout pass:pass123 -iter 3000000
    # No MacData at all: the inner PBES2/PBKDF2 count is the only signal the
    # pre-import scan can use.
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "kdf-no-mac.pfx" -passout pass:pass123 -iter 3000000 -nomac

    # PBES2/PBKDF2 container (openssl 3 defaults): the KDF params live one
    # SEQUENCE deeper than a legacy PBEParameter, which is what the anti-DoS
    # guard must still see.
    New-Keys "pbes2" "rsa"
    & $OpenSSL req -x509 -new -key "pbes2.key" -sha256 -days 825 `
        -subj "/CN=PBES2 Test/O=Seer" -out "pbes2.pem"
    & $OpenSSL pkcs12 -export -inkey "pbes2.key" -in "pbes2.pem" `
        -out "pbes2-iter.pfx" -passout pass:pass123 -iter 3000000
    & $OpenSSL pkcs12 -export -inkey "chain3-leaf.key" -in "leaf.pem" `
        -out "pbes2-normal.pfx" -passout pass:pass123
    Remove-Item "pbes2.key","pbes2.pem","pbes2.csr" -ErrorAction SilentlyContinue

    # --- containers --------------------------------------------------------
    & $OpenSSL crl2pkcs7 -nocrl -certfile "chain3.pem" -out "pkcs7.pem"
    & $OpenSSL crl2pkcs7 -nocrl -certfile "chain3.pem" -outform DER `
        -out "pkcs7.p7b"

    # same subject, different SKI
    New-Keys "rollover-a" "rsa"
    & $OpenSSL req -x509 -new -key "rollover-a.key" -sha256 -days 3650 `
        -subj "/CN=Seer Rollover CA/O=Seer" -out "rollover-a.pem"
    New-Keys "rollover-b" "rsa"
    & $OpenSSL req -x509 -new -key "rollover-b.key" -sha256 -days 3650 `
        -subj "/CN=Seer Rollover CA/O=Seer" -out "rollover-b.pem"
    Get-Content "rollover-a.pem", "rollover-b.pem" |
        Set-Content -Encoding ascii "same-subject-diff-ski.pem"

    # cross-signed pair: root A signs B, B's clone in bundle signed by A
    New-Keys "cross-1" "rsa"
    & $OpenSSL req -new -key "cross-1.key" `
        -subj "/CN=Seer Cross 1/O=Seer" -out "cross-1.csr"
    & $OpenSSL x509 -req -in "cross-1.csr" -CA "rollover-a.pem" `
        -CAkey "rollover-a.key" -days 3650 -sha256 -extfile $ext -extensions ca `
        -out "cross-1.pem"
    New-Keys "cross-2" "rsa"
    & $OpenSSL req -new -key "cross-2.key" `
        -subj "/CN=Seer Cross 2/O=Seer" -out "cross-2.csr"
    & $OpenSSL x509 -req -in "cross-2.csr" -CA "cross-1.pem" `
        -CAkey "cross-1.key" -days 3650 -sha256 -extfile $ext -extensions ca `
        -out "cross-2.pem"
    Get-Content "cross-1.pem", "cross-2.pem" |
        Set-Content -Encoding ascii "cross-signed.pem"

    # two independent leaves
    New-Keys "independent-1" "rsa"
    & $OpenSSL req -x509 -new -key "independent-1.key" -sha256 -days 825 `
        -subj "/CN=independent-1.example.com/O=Seer" -out "independent-1.pem"
    New-Keys "independent-2" "rsa"
    & $OpenSSL req -x509 -new -key "independent-2.key" -sha256 -days 825 `
        -subj "/CN=independent-2.example.com/O=Seer" -out "independent-2.pem"
    Get-Content "independent-1.pem", "independent-2.pem" |
        Set-Content -Encoding ascii "multi-leaf.pem"

    # --- AIA with one method the pane does not claim -------------------------
    # OCSP and caIssuers are the two methods the details row reports; the third
    # AccessDescription uses 1.3.6.1.5.5.7.48.5 (caRepository) and must not be
    # listed under an "AIA" label.
    $aia_ext = Join-Path $fixtures "aia.cnf"
    @"
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = AIA Mixed Test
O = Seer
[v3]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityInfoAccess = OCSP;URI:http://ocsp.example.com/, caIssuers;URI:http://ca.example.com/ca.crt, 1.3.6.1.5.5.7.48.5;URI:http://other.example.com/x
"@ | Set-Content -Encoding ascii $aia_ext
    & $OpenSSL req -x509 -newkey rsa:2048 -nodes -keyout "aia.key" `
        -sha256 -days 365 -config $aia_ext -out "aia-mixed.pem" 2>$null | Out-Null

    if ($Large) {
        # 1000 distinct self-signed certificates: duplicates are deduplicated
        # by the parser, so a bundle of repeated copies would not exercise the
        # display cap or the relation graph at all.
        $bundle = New-Object System.Text.StringBuilder
        for ($i = 0; $i -lt 1000; $i++) {
            & $OpenSSL req -x509 -newkey rsa:2048 -nodes `
                -keyout "bulk.key" -out "bulk.pem" -days 3650 `
                -subj "/CN=Bundle Root CA $i/O=Seer" 2>$null | Out-Null
            [void]$bundle.AppendLine((Get-Content "bulk.pem" -Raw).TrimEnd())
            if ($i % 100 -eq 0) { Write-Host "  generated $i/1000" }
        }
        Remove-Item "bulk.key","bulk.pem" -ErrorAction SilentlyContinue
        Set-Content -Encoding ascii -Path "bundle-1000.pem" -Value $bundle.ToString()
    }

    Remove-Item "*.csr", "*.srl", "ext.cnf", "aia.cnf", "aia.key" -ErrorAction SilentlyContinue
}
finally {
    Pop-Location
}
