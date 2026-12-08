#pragma once

#include <QString>

namespace config {

// Persisted names are a compatibility contract: define them once so a read,
// a write and every UI comparison cannot drift apart.
inline constexpr auto kIniName              = "certviewer.ini";
inline constexpr auto kGroupGeneral         = "General";
inline constexpr auto kKeyFingerprintFormat = "FingerprintFormat";
inline constexpr auto kFormatHex            = "hex";
inline constexpr auto kFormatColon          = "colon";

}  // namespace config

// Single-source configuration. The ini lives next to the DLL when that
// directory is writable; otherwise AppData becomes the one and only source (no
// "read both" fallback, which would make new values unreadable forever).
class Config {
public:
    static Config &ins();

    // Returns config::kFormatHex or config::kFormatColon.
    QString fingerprintFormat() const;
    void setFingerprintFormat(const QString &format);

    // Overrides the auto-detected source. Empty means auto.
    void setSourcePathForTest(const QString &path);

private:
    Config();
    void load();
    void save();
    void resolveSource();

    QString m_source_path;
    QString m_fingerprint_format = QLatin1String(config::kFormatColon);
};
