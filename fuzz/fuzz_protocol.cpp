// fuzz_protocol.cpp - libFuzzer harness for everything a guardian parses from
// the network: frame headers, frame bodies and every message decoder. Any
// input must either decode or throw ProtocolError; nothing else is allowed
// (no crash, no other exception, no sanitizer report). Decoded messages are
// re-encoded and decoded again to check the encoders and decoders agree.
#include "zkg/protocol.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

using namespace zkg::proto;

namespace {
template <typename Decode, typename Check>
void roundtrip(std::span<const std::uint8_t> p, Decode decode, Check same) {
    try {
        const auto m = decode(p);
        const auto again = decode(encode(m));
        if (!same(m, again)) std::abort();
    } catch (const ProtocolError&) {
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> in(data, size);
    if (size >= kHeaderSize) {
        try {
            (void)parse_frame_length(in.first<kHeaderSize>());
        } catch (const ProtocolError&) {
        }
    }
    try {
        (void)decode_frame(in);
    } catch (const ProtocolError&) {
    }
    try {
        (void)decode_frame_body(in);
    } catch (const ProtocolError&) {
    }
    const auto p = size > 0 ? in.subspan(1) : in;
    switch (size > 0 ? data[0] % 9 : 0) {
        case 0: roundtrip(p, decode_challenge_request, [](auto& a, auto& b) { return a.account_id == b.account_id; }); break;
        case 1: roundtrip(p, decode_challenge_response, [](auto& a, auto& b) { return a.nonce == b.nonce && a.timestamp_unix == b.timestamp_unix; }); break;
        case 2: roundtrip(p, decode_shard_recovery_request, [](auto& a, auto& b) { return a.account_id == b.account_id && a.proof.proof_bytes == b.proof.proof_bytes && a.proof.nullifier == b.proof.nullifier; }); break;
        case 3: roundtrip(p, decode_shard_recovery_response, [](auto& a, auto& b) { return a.error == b.error && a.sealed.ciphertext == b.sealed.ciphertext && a.pending_id == b.pending_id && a.release_at_unix == b.release_at_unix; }); break;
        case 4: roundtrip(p, decode_claim_request, [](auto& a, auto& b) { return a.pending_id == b.pending_id; }); break;
        case 5: roundtrip(p, decode_cancel_request, [](auto& a, auto& b) { return a.pending_id == b.pending_id && a.signature == b.signature; }); break;
        case 6: roundtrip(p, decode_params_request, [](auto& a, auto& b) { return a.account_id == b.account_id; }); break;
        case 7: roundtrip(p, decode_params_response, [](auto& a, auto& b) { return a.kdf_salt == b.kdf_salt && a.ops_limit == b.ops_limit && a.mem_limit_kib == b.mem_limit_kib && a.user_salt == b.user_salt; }); break;
        default: roundtrip(p, decode_cancel_response, [](auto& a, auto& b) { return a.cancelled == b.cancelled; }); break;
    }
    return 0;
}
