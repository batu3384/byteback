#ifndef BYTEBACK_UNLOCK_POLICY_H
#define BYTEBACK_UNLOCK_POLICY_H

#include <QString>

// Chooses the facade unlock kind for a detected container and the secret the
// user typed. Returns BB_UNLOCK_NONE for a plain source, a BB_UNLOCK_* kind for
// an encrypted one, and -1 when the source is encrypted and no secret was given.
int unlockKindFor(int encryption, const QString& secret);

// BitLocker recovery keys are eight groups of six digits, separated by dashes.
bool looksLikeRecoveryKey(const QString& secret);

#endif // BYTEBACK_UNLOCK_POLICY_H
