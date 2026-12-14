#include <QString>

#include <cstdio>

#include "byteback_api.h"
#include "unlock_policy.h"

namespace {

int failures = 0;

void check(bool ok, const char* name)
{
    if (!ok) {
        std::fprintf(stderr, "UNLOCK_POLICY_FAIL %s\n", name);
        ++failures;
    }
}

void plainSourceNeedsNoSecret()
{
    check(unlockKindFor(BB_ENCRYPTION_NONE, QString()) == BB_UNLOCK_NONE, "plain source needs no secret");
    check(unlockKindFor(BB_ENCRYPTION_NONE, QStringLiteral("ignored")) == BB_UNLOCK_NONE,
          "a typed secret is ignored for a plain source");
}

void encryptedSourceNeedsASecret()
{
    check(unlockKindFor(BB_ENCRYPTION_LUKS1, QString()) == -1, "LUKS needs a passphrase");
    check(unlockKindFor(BB_ENCRYPTION_BITLOCKER, QStringLiteral("   ")) == -1,
          "whitespace is not a secret");
}

void kindFollowsContainerAndSecretShape()
{
    check(unlockKindFor(BB_ENCRYPTION_LUKS1, QStringLiteral("passphrase")) == BB_UNLOCK_LUKS1,
          "LUKS1 takes a passphrase");
    check(unlockKindFor(BB_ENCRYPTION_LUKS2, QStringLiteral("passphrase")) == BB_UNLOCK_LUKS2,
          "LUKS2 takes a passphrase");
    check(unlockKindFor(BB_ENCRYPTION_BITLOCKER, QStringLiteral("correct horse")) == BB_UNLOCK_BITLOCKER_PASSWORD,
          "BitLocker takes a password");
    check(unlockKindFor(BB_ENCRYPTION_BITLOCKER,
                        QStringLiteral("111111-222222-333333-444444-555555-666666-777777-888888")) ==
              BB_UNLOCK_BITLOCKER_RECOVERY,
          "a 48-digit key is a recovery key");
    check(unlockKindFor(BB_ENCRYPTION_FILEVAULT2, QStringLiteral("user password")) ==
              BB_UNLOCK_FILEVAULT2_PASSWORD,
          "FileVault2 takes the user password as-is");
    check(unlockKindFor(BB_ENCRYPTION_VERACRYPT, QStringLiteral("password")) == BB_UNLOCK_VERACRYPT,
          "explicit VeraCrypt sources take a password");
    check(unlockKindFor(BB_ENCRYPTION_IOS_BACKUP, QStringLiteral("backup-pass")) == BB_UNLOCK_IOS_BACKUP,
          "encrypted iOS backup takes a password");
    check(unlockKindFor(BB_ENCRYPTION_IOS_BACKUP, QString()) == -1,
          "encrypted iOS backup requires a secret");
    check(unlockKindFor(BB_ENCRYPTION_ZFS_NATIVE, QStringLiteral("zfs-pass")) == BB_UNLOCK_ZFS_NATIVE,
          "ZFS native encrypted pool takes a passphrase or hex key");
    check(unlockKindFor(BB_ENCRYPTION_ECRYPTFS, QStringLiteral("ecryptfs-pass")) == BB_UNLOCK_ECRYPTFS,
          "eCryptFS takes a passphrase or 16-byte FEK");
    check(unlockKindFor(BB_ENCRYPTION_WD_BRIDGE, QStringLiteral("initio:wd-pass")) == BB_UNLOCK_WD_BRIDGE,
          "WD hardware bridge takes a bridge mode/passphrase");
    check(unlockKindFor(BB_ENCRYPTION_BITLOCKER, QStringLiteral("C:\\Keys\\usb.BEK")) == BB_UNLOCK_BITLOCKER_BEK,
          "BitLocker accepts .BEK keyfile path");
    check(unlockKindFor(BB_ENCRYPTION_BITLOCKER, QStringLiteral("__CLEARKEY__")) == BB_UNLOCK_BITLOCKER_CLEARKEY,
          "BitLocker accepts clear-key sentinel");
    check(unlockKindFor(BB_ENCRYPTION_FILEVAULT2, QString()) == -1, "FileVault2 needs a secret");
}

void recoveryKeyShapeIsStrict()
{
    check(looksLikeRecoveryKey(QStringLiteral("111111-222222-333333-444444-555555-666666-777777-888888")),
          "well-formed recovery key");
    check(looksLikeRecoveryKey(QStringLiteral("  111111-222222-333333-444444-555555-666666-777777-888888 ")),
          "surrounding spaces are tolerated");
    check(!looksLikeRecoveryKey(QStringLiteral("111111-222222-333333-444444-555555-666666-777777")),
          "seven groups are not a key");
    check(!looksLikeRecoveryKey(QStringLiteral("11111a-222222-333333-444444-555555-666666-777777-888888")),
          "letters are not a key");
    check(!looksLikeRecoveryKey(QStringLiteral("correct horse")), "a passphrase is not a key");
}

} // namespace

int main()
{
    plainSourceNeedsNoSecret();
    encryptedSourceNeedsASecret();
    kindFollowsContainerAndSecretShape();
    recoveryKeyShapeIsStrict();
    if (failures != 0) {
        return 1;
    }
    std::printf("UNLOCK_POLICY_OK\n");
    return 0;
}
