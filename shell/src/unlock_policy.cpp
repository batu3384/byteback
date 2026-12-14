#include "unlock_policy.h"

#include "byteback_api.h"

#include <QRegularExpression>

int unlockKindFor(int encryption, const QString& secret)
{
    if (encryption == BB_ENCRYPTION_NONE) {
        return BB_UNLOCK_NONE;
    }
    if (secret.trimmed().isEmpty()) {
        return -1;
    }
    if (encryption == BB_ENCRYPTION_LUKS1) {
        return BB_UNLOCK_LUKS1;
    }
    if (encryption == BB_ENCRYPTION_LUKS2) {
        return BB_UNLOCK_LUKS2;
    }
    if (encryption == BB_ENCRYPTION_FILEVAULT2) {
        return BB_UNLOCK_FILEVAULT2_PASSWORD;
    }
    if (encryption == BB_ENCRYPTION_VERACRYPT) {
        return BB_UNLOCK_VERACRYPT;
    }
    if (encryption == BB_ENCRYPTION_IOS_BACKUP) {
        return BB_UNLOCK_IOS_BACKUP;
    }
    if (encryption == BB_ENCRYPTION_ZFS_NATIVE) {
        return BB_UNLOCK_ZFS_NATIVE;
    }
    if (encryption == BB_ENCRYPTION_ECRYPTFS) {
        return BB_UNLOCK_ECRYPTFS;
    }
    if (encryption == BB_ENCRYPTION_WD_BRIDGE) {
        return BB_UNLOCK_WD_BRIDGE;
    }
    const QString trimmed = secret.trimmed();
    if (trimmed.compare(QStringLiteral("__CLEARKEY__"), Qt::CaseInsensitive) == 0) {
        return BB_UNLOCK_BITLOCKER_CLEARKEY;
    }
    if (trimmed.endsWith(QStringLiteral(".bek"), Qt::CaseInsensitive)) {
        return BB_UNLOCK_BITLOCKER_BEK;
    }
    return looksLikeRecoveryKey(trimmed) ? BB_UNLOCK_BITLOCKER_RECOVERY
                                         : BB_UNLOCK_BITLOCKER_PASSWORD;
}

bool looksLikeRecoveryKey(const QString& secret)
{
    static const QRegularExpression pattern(QStringLiteral("^\\d{6}(-\\d{6}){7}$"));
    return pattern.match(secret.trimmed()).hasMatch();
}
