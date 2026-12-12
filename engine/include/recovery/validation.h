#pragma once

#include "byteback_recovery.h"
#include <cstddef>
#include <cstdint>
#include <string>

namespace byteback {

std::string extensionFromRecord(const FileRecord& record);

int validateCarvedBuffer(const std::string& ext, const uint8_t* data, size_t size);


// repairEnabled gates every rewriting pass (jpeg tables/scan, png IEND,
// pdf xref, zip directory). When false the recovered bytes are never
// modified and no _repaired sidecar is written; validation scoring is
// unaffected.
void applyPostRecoveryValidation(RecoveryResult& result, const FileRecord& record,
                                 bool repairEnabled = false);

} // namespace byteback
