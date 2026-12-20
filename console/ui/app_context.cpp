#include "app_context.h"
#include "validation.h"
#include <QNetworkInterface>
QString consoleAddress() {
    QString any;
    for (const auto& a : QNetworkInterface::allAddresses()) {
        if (a.protocol() != QAbstractSocket::IPv4Protocol) continue;
        QString s = a.toString(); if (!cc::isPrivateIPv4(s.toStdString())) continue;
        if (s.startsWith("192.168.100.")) return s;          // the lab network (eth1)
        if (any.isEmpty()) any = s;
    }
    return any.isEmpty() ? "<console-ip>" : any;
}
