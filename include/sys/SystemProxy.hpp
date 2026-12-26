#pragma once

#include <QString>

// Per-platform. Both return what failed (empty on success) and may be called from any thread.

// windowsFormat is the Proxy Format setting, e.g. "{ip}:{port}" or "socks={ip}:{port}"; other platforms ignore it.
QString SystemProxy_Apply(const QString &host, int port, const QString &windowsFormat);

// Undoes SystemProxy_Apply(); does nothing unless this process applied a proxy, so proxies set by other apps survive.
QString SystemProxy_Clear();

// What Clear() needs to undo Apply() after this process is gone; valid while a proxy is applied.
QString SystemProxy_State();

// Switches off a proxy to host:port left by a run that died, wherever it is still set. state comes from that run.
QString SystemProxy_Recover(const QString &host, int port, const QString &state);
