#include "config.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QUuid>

#include "seer/viewerhelper.h"

namespace {

QString appDataDir()
{
    QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (base.isEmpty()) {
        return {};
    }
    // AppDataLocation already points at the app-specific root, but the plugin
    // must not collide with the host's own files.
    return QDir(base).filePath(QStringLiteral("CertViewer"));
}

bool isWritableFile(const QString &path)
{
    QFile file(path);
    if (!QFile::exists(path)) {
        // Creating the real ini only to delete it would race another instance
        // that is starting at the same time; see acceptsNewFile().
        return false;
    }
    // Append tests the write bit without truncating an existing ini.
    if (!file.open(QIODevice::ReadWrite | QIODevice::Append)) {
        return false;
    }
    file.close();
    return true;
}

// An existing ini can be writable while the directory refuses new files, and
// QSettings rewrites an ini through a temporary file in that directory. The
// probe therefore uses a unique name of its own: it tests the permission the
// real write needs without touching certviewer.ini.
bool acceptsNewFile(const QString &dir)
{
    if (dir.isEmpty() || !QDir(dir).exists()) {
        return false;
    }
    const QString name = QStringLiteral(".certviewer-write-%1.tmp")
                             .arg(QUuid::createUuid().toString(QUuid::Id128));
    QFile probe(QDir(dir).filePath(name));
    if (!probe.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        return false;
    }
    const bool written = probe.write("x", 1) == 1;
    probe.close();
    // A probe that cannot be removed leaves a stray file behind and says the
    // directory cannot complete the rename QSettings performs on every save.
    const bool removed = probe.remove();
    return written && removed;
}

// QSaveFile writes through its own temporary and only replaces the target on
// commit, so a failed or short write can never leave a seeded file behind that
// the next launch would mistake for a complete one.
bool writeSeedFile(const QString &from, const QString &to)
{
    if (from.isEmpty() || to.isEmpty() || !QFile::exists(from)) {
        return false;
    }
    QFile source(from);
    if (!source.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QByteArray data = source.readAll();
    // A read that failed halfway returns the bytes it did get; seeding those
    // would produce a truncated ini that the next launch accepts as complete.
    if (source.error() != QFileDevice::NoError) {
        return false;
    }
    QSaveFile target(to);
    if (!target.open(QIODevice::WriteOnly)) {
        return false;
    }
    if (target.write(data) != data.size()) {
        target.cancelWriting();
        return false;
    }
    return target.commit();
}

}  // namespace

Config &Config::ins()
{
    static Config inst;
    return inst;
}

Config::Config()
{
    resolveSource();
    load();
}

void Config::setSourcePathForTest(const QString &path)
{
    if (path.isEmpty()) {
        return;
    }
    m_source_path = QDir(path).filePath(config::kIniName);
    load();
}

void Config::resolveSource()
{
    const QString dll_dir = seer::getDLLPath();
    const QString app_dir = appDataDir();

    // The packaged location wins only when an ini can actually be created and
    // rewritten there: a directory that denies new files cannot host the
    // temporary QSettings renames into place.
    if (!dll_dir.isEmpty() && acceptsNewFile(dll_dir)) {
        const QString packaged = QDir(dll_dir).filePath(config::kIniName);
        if (!QFile::exists(packaged) || isWritableFile(packaged)) {
            m_source_path = packaged;
            return;
        }
    }
    if (app_dir.isEmpty() || !QDir().mkpath(app_dir)
        || !acceptsNewFile(app_dir)) {
        // No approved location: keep the preference session-only instead of
        // writing into whatever directory the process happens to run in.
        m_source_path.clear();
        return;
    }
    m_source_path = QDir(app_dir).filePath(config::kIniName);
    const QString packaged = dll_dir.isEmpty()
                                 ? QString()
                                 : QDir(dll_dir).filePath(config::kIniName);
    if (!packaged.isEmpty() && dll_dir != app_dir && QFile::exists(packaged)
        && !QFile::exists(m_source_path)) {
        // One-time seed, then AppData stays the only source. A seed that could
        // not be written completely leaves no file, so the next launch retries.
        writeSeedFile(packaged, m_source_path);
    }
}

void Config::load()
{
    m_fingerprint_format = QLatin1String(config::kFormatColon);
    // Without an approved source the preference stays session-only: handing an
    // empty name to QSettings would silently use the host's own settings file.
    if (m_source_path.isEmpty()) {
        return;
    }
    QSettings settings(m_source_path, QSettings::IniFormat);
    settings.beginGroup(QLatin1String(config::kGroupGeneral));
    m_fingerprint_format
        = settings
              .value(QLatin1String(config::kKeyFingerprintFormat),
                     QLatin1String(config::kFormatColon))
              .toString();
    settings.endGroup();
    if (m_fingerprint_format != QLatin1String(config::kFormatHex)
        && m_fingerprint_format != QLatin1String(config::kFormatColon)) {
        m_fingerprint_format = QLatin1String(config::kFormatColon);
    }
}

void Config::save()
{
    if (m_source_path.isEmpty()) {
        return;
    }
    QSettings settings(m_source_path, QSettings::IniFormat);
    settings.beginGroup(QLatin1String(config::kGroupGeneral));
    settings.setValue(QLatin1String(config::kKeyFingerprintFormat),
                      m_fingerprint_format);
    settings.endGroup();
    // sync() status is the only real signal: a QSettings that constructs fine
    // can still fail to write (read-only file, full disk, ACL change).
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        qWarning("[CertViewer] cannot write config %s: %d",
                 qPrintable(m_source_path), int(settings.status()));
    }
}

QString Config::fingerprintFormat() const
{
    return m_fingerprint_format;
}

void Config::setFingerprintFormat(const QString &format)
{
    if (format != QLatin1String(config::kFormatHex)
        && format != QLatin1String(config::kFormatColon)) {
        return;
    }
    if (m_fingerprint_format == format) {
        return;
    }
    m_fingerprint_format = format;
    save();
}
