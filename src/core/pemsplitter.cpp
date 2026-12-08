#include "pemsplitter.h"

#include <QSet>

#include "securebytes.h"

namespace cert {

namespace {

// Decodes into caller-owned storage. A guard on a returned local would depend
// on NRVO: with NRVO the local is the return object and would be scrubbed
// before the caller receives it.
bool decodeBase64(const QByteArray &encoded, QByteArray *out)
{
    DWORD needed = 0;
    if (!CryptStringToBinaryA(encoded.constData(),
                              static_cast<DWORD>(encoded.size()),
                              CRYPT_STRING_BASE64, nullptr, &needed, nullptr,
                              nullptr)) {
        return false;
    }
    QByteArray buffer(static_cast<int>(needed), '\0');
    if (!CryptStringToBinaryA(encoded.constData(),
                              static_cast<DWORD>(encoded.size()),
                              CRYPT_STRING_BASE64,
                              reinterpret_cast<BYTE *>(buffer.data()), &needed,
                              nullptr, nullptr)) {
        ScrubBytes scrub_failed{buffer};
        return false;
    }
    buffer.resize(static_cast<int>(needed));
    *out = std::move(buffer);
    return true;
}

// `complete` reports whether the closing dash run exists. A header that lacks
// it cannot pair with an END, but its label is still returned so sensitive
// armor is recorded before the pairing decision (see splitPem).
QString armorType(const QByteArray &line, bool begin, bool *complete = nullptr)
{
    static const QByteArray begin_marker = "-----BEGIN ";
    static const QByteArray end_marker   = "-----END ";
    const QByteArray &marker             = begin ? begin_marker : end_marker;
    if (!line.startsWith(marker)) {
        return {};
    }
    const int dash = line.indexOf('-', marker.size());
    if (complete) {
        *complete = dash >= 0;
    }
    const QByteArray label
        = dash < 0 ? line.mid(marker.size())
                   : line.mid(marker.size(), dash - marker.size());
    return QString::fromLatin1(label).trimmed().toUpper();
}

// Distinct sensitive labels are attacker-controlled, and the list is only used
// to classify the file, so a small cap keeps the pass linear.
constexpr int kMaxSensitiveLabels = 32;

}  // namespace

bool isSensitiveArmorType(const QString &type)
{
    return type.contains(QStringLiteral("PRIVATE KEY"))
           || type.contains(QStringLiteral("SECRET KEY"));
}

PemParseResult splitPem(const QByteArray &raw)
{
    PemParseResult result;
    QByteArray bytes = raw;
    ScrubBytes scrub_bytes{bytes};
    if (bytes.startsWith("\xEF\xBB\xBF")) {
        bytes.remove(0, 3);
    }
    bytes.replace("\r\n", "\n");
    bytes.replace('\r', '\n');

    QList<QByteArray> lines = bytes.split('\n');
    ScrubByteList scrub_lines{lines};

    QSet<QString> sensitive_labels;
    // Armor is recorded at the BEGIN line, before any pairing decision: a
    // header damaged enough to never pair (or one nested inside another block)
    // must still keep the key body out of the text-viewer fallback.
    auto recordArmor = [&result, &sensitive_labels](const QString &type) {
        if (!isSensitiveArmorType(type) || sensitive_labels.contains(type)) {
            return;
        }
        if (sensitive_labels.size() >= kMaxSensitiveLabels) {
            return;
        }
        sensitive_labels.insert(type);
        result.sensitiveArmorTypes.append(type);
    };

    int blocks_seen     = 0;
    QString open_type;  // empty while no block is open
    bool open_headers   = false;
    bool open_encrypted = false;
    QByteArray encoded;
    ScrubBytes scrub_encoded{encoded};

    auto closeBlock = [&](bool terminated) {
        if (!terminated) {
            // An unterminated block never was a complete armor unit, so nothing
            // may be decoded from the bytes it accumulated.
            result.malformed = true;
            encoded.fill('\0');
            encoded.clear();
            open_type.clear();
            open_headers   = false;
            open_encrypted = false;
            return;
        }
        QByteArray decoded;
        ScrubBytes scrub_decoded{decoded};
        const bool decoded_ok = decodeBase64(encoded, &decoded);
        if (!decoded_ok && !encoded.trimmed().isEmpty()) {
            result.malformed = true;
        }
        else if (decoded.size() > kMaxBlockBytes) {
            ++result.truncatedBlocks;
        }
        else {
            // Armor aliases share one decoder; an unknown armor still yields a
            // block so the UI can name it instead of dropping it silently.
            PemBlock block;
            block.type      = open_type;
            block.body      = decoded;
            block.encrypted = open_encrypted;
            result.blocks.append(block);
        }
        encoded.fill('\0');
        encoded.clear();
        open_type.clear();
        open_headers   = false;
        open_encrypted = false;
    };

    // One pass over the file: a second BEGIN without an END, or an END for a
    // different label, never sends the scanner back to re-read the tail, which
    // is what made a file of unmatched headers quadratic.
    for (int i = 0; i < lines.size(); ++i) {
        QByteArray line = lines.at(i).trimmed();
        ScrubBytes scrub_line{line};
        bool complete      = false;
        const QString type = armorType(line, true, &complete);
        if (!type.isEmpty()) {
            recordArmor(type);
            if (complete) {
                if (!open_type.isEmpty()) {
                    // The open block has no END of its own; discard it and let
                    // this header start the next block.
                    closeBlock(false);
                }
                // Every BEGIN counts, including malformed and oversized
                // blocks: a hostile file must not evade the cap by failing to
                // decode.
                ++blocks_seen;
                if (blocks_seen > kMaxPemBlocks) {
                    result.tooManyBlocks = true;
                    break;
                }
                open_type      = type;
                open_headers   = true;
                open_encrypted = false;
            }
            continue;
        }
        bool end_complete      = false;
        const QString end_type = armorType(line, false, &end_complete);
        if (!end_type.isEmpty() && end_complete) {
            // A stray or mismatched END never opens a block and never ends a
            // different one.
            if (!open_type.isEmpty() && end_type == open_type) {
                closeBlock(true);
            }
            continue;
        }
        if (open_type.isEmpty()) {
            continue;
        }
        if (open_headers) {
            // Headers are the only lines whose case has to be folded;
            // upper-casing the base64 body would copy key material into an
            // unscrubbed temporary.
            QByteArray header = line.toUpper();
            ScrubBytes scrub_header{header};
            if (header.isEmpty()) {
                open_headers = false;
                continue;
            }
            if (header.startsWith("PROC-TYPE:")
                || header.startsWith("DEK-INFO:")) {
                if (header.startsWith("PROC-TYPE:")
                    && header.contains("ENCRYPTED")) {
                    open_encrypted = true;
                }
                continue;
            }
            open_headers = false;
        }
        encoded += line;
    }
    if (!open_type.isEmpty()) {
        closeBlock(false);
    }
    if (result.blocks.isEmpty()) {
        result.malformed = true;
    }
    return result;
}

}  // namespace cert
