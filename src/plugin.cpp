#include "plugin.h"

#include "certviewer.h"

ViewerBase *CertPlugin::createViewer(QWidget *parent)
{
    return new CertViewer(parent);
}
