#include "fuzz_parsers_core.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    byteback::fuzz::fuzzCryptoAndForensics(data, size);
    byteback::fuzz::fuzzVideoAndBgc(data, size);
    return 0;
}
