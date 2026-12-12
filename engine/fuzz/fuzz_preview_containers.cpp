#include "fuzz_parsers_core.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    byteback::fuzz::runPreviewAndContainerFuzz(data, size);
    return 0;
}
