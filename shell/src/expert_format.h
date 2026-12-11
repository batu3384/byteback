#ifndef BYTEBACK_EXPERT_FORMAT_H
#define BYTEBACK_EXPERT_FORMAT_H

#include <QByteArray>
#include <QString>

// Offset, hex bytes and an ASCII column, 16 bytes per line, for the first
// maxBytes of the input. Non-printable bytes show as a dot.
QString formatHexDump(const QByteArray& bytes, int maxBytes);

// One CSV field. Quoted when it needs quoting, and a leading formula character
// is neutralised with an apostrophe so spreadsheets never run it.
QString csvField(const QString& value);

// Text for an HTML element or attribute: markup characters become entities.
QString htmlEscape(const QString& value);

#endif // BYTEBACK_EXPERT_FORMAT_H
