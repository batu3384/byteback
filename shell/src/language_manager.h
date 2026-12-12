#ifndef BYTEBACK_LANGUAGE_MANAGER_H
#define BYTEBACK_LANGUAGE_MANAGER_H

#include <QString>

class QQmlEngine;

namespace byteback::shell {

void bindTranslationEngine(QQmlEngine* engine);
QString currentLanguage();
void setCurrentLanguage(const QString& lang);

} // namespace byteback::shell

#endif // BYTEBACK_LANGUAGE_MANAGER_H
