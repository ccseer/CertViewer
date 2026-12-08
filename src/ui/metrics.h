#pragma once

#include <QColor>
#include <QFont>
#include <QString>

namespace cert::ui {

// Seer baseline tokens. Copied from the sibling DataTableViewer / JsonTreeViewer
// style_assets.h: the SDK does not ship colors.
namespace Colors {
inline const QString Accent     = "#0288D1";
inline const QString DarkBG      = "#121212";
inline const QString DarkSurface = "#1E1E1E";
inline const QString DarkText    = "#EEEEEE";
inline const QString DarkTextDim = "#BDBDBD";
inline const QString DarkBorder  = "#333333";
inline const QString LightBG      = "#FFFFFF";
inline const QString LightSurface = "#F5F5F5";
inline const QString LightFrameSurface = "#FAFAFA";
inline const QString LightText    = "#212121";
inline const QString LightTextDim = "#666666";
inline const QString LightBorder  = "#E0E0E0";

// One semantic color pair only; DESIGN.md forbids a second decorative accent.
inline const QString WarningLight = "#9A4D00";
inline const QString WarningDark  = "#E0A030";
inline const QString ErrorLight   = "#C62828";
inline const QString ErrorDark    = "#EF9A9A";
}  // namespace Colors

struct Metrics {
    qreal dpr = 1.0;

    qreal px(double v) const
    {
        return v * dpr;
    }
    int i(double v) const
    {
        return qRound(v * dpr);
    }

    // Layout
    qreal cardPadding() const
    {
        return px(12);
    }
    qreal cardSpacing() const
    {
        return px(6);
    }
    qreal contentPadding() const
    {
        return px(14);
    }
    QFont titleFont() const
    {
        QFont f(QStringLiteral("Segoe UI"));
        f.setPixelSize(i(14));
        return f;
    }

    qreal rowHeight() const
    {
        return px(22);
    }
    qreal indent() const
    {
        return px(14);
    }
    qreal chipRadius() const
    {
        return px(4);
    }
    qreal chipPaddingH() const
    {
        return px(7);
    }
    qreal chipPaddingV() const
    {
        return px(3);
    }
    qreal narrowThreshold() const
    {
        return px(600);
    }
    QSize preferredSize() const
    {
        // The size contract fixes the default content box at 760 x 560 logical
        // pixels; the host only trims it further by screen ratio.
        return QSize(qRound(760 * dpr), qRound(560 * dpr));
    }
    QSize minSize() const
    {
        return QSize(qRound(420 * dpr), qRound(320 * dpr));
    }

    QFont bodyFont() const
    {
        QFont f(QStringLiteral("Segoe UI"));
        f.setPixelSize(i(12));
        return f;
    }
    QFont smallFont() const
    {
        QFont f(QStringLiteral("Segoe UI"));
        f.setPixelSize(i(11));
        return f;
    }
    QFont monoFont() const
    {
        QFont f(QStringLiteral("Consolas"));
        f.setPixelSize(i(11));
        return f;
    }
};

inline QColor textColor(bool dark)
{
    return QColor(dark ? Colors::DarkText : Colors::LightText);
}
inline QColor dimTextColor(bool dark)
{
    return QColor(dark ? Colors::DarkTextDim : Colors::LightTextDim);
}
inline QColor surfaceColor(bool dark)
{
    return QColor(dark ? Colors::DarkSurface : Colors::LightSurface);
}
inline QColor frameSurfaceColor(bool dark)
{
    return QColor(dark ? Colors::DarkSurface : Colors::LightFrameSurface);
}
inline QColor windowColor(bool dark)
{
    return QColor(dark ? Colors::DarkBG : Colors::LightBG);
}
inline QColor borderColor(bool dark)
{
    return QColor(dark ? Colors::DarkBorder : Colors::LightBorder);
}
inline QColor warningColor(bool dark)
{
    return QColor(dark ? Colors::WarningDark : Colors::WarningLight);
}
inline QColor errorColor(bool dark)
{
    return QColor(dark ? Colors::ErrorDark : Colors::ErrorLight);
}

}  // namespace cert::ui
