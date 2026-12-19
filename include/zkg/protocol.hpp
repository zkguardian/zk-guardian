// protocol.hpp - ZK-Guardian wire protocol.
//
// Frame:   [u32 big-endian length][u8 msg_type][payload ...]
//          `length` counts msg_type + payload, so 1 <= length <= kMaxFrameSize.
//          Frames above 64 KiB are rejected from the 4-byte header alone,
//          before any allocation, to block memory-exhaustion attacks.
//
// Payload encodings (all integers big-endian, strings = u8 length + bytes):
//   CHALLENGE_REQ       : str account_id
//   CHALLENGE_RESP      : nonce[32] | i64 timestamp_unix
//   SHARD_RECOVERY_REQ  : str account_id | str guardian_id | requester_kx_pk[32]
//                         | commitment[32] | nullifier[32] | challenge_nonce[32]
//                         | i64 timestamp | u16 proof_len | proof_bytes
//   SHARD_RECOVERY_RESP : u8 error_code, and when error_code == Ok:
//                         guardian_kx_pk[32] | str account_id | str guardian_id
//                         | u8 share_index | u64 epoch | nonce[24]
//                         | u16 ct_len | ciphertext
//                         when error_code == Pending or TimeLocked:
//                         pending_id[16] | i64 release_at_unix
//   CLAIM_REQ           : pending_id[16]          (answered with SHARD_RECOVERY_RESP)
//   CANCEL_REQ          : pending_id[16] | ed25519_signature[64]
//   CANCEL_RESP         : u8 cancelled (0 or 1)
//   PARAMS_REQ          : str account_id
//   PARAMS_RESP         : u8 version (1) | kdf_salt[16] | u32 ops_limit
//                         | u32 mem_limit_kib | user_salt[32]
//                         (public recovery-passphrase parameters; a guardian
//                         answers unknown accounts with stable fake values)
//
// Time-lock (optional, per guardian): a valid proof starts a delay instead of
// releasing at once. The owner's other devices can cancel during the delay with
// a signature from the veto key enrolled with the guardian. The nullifier is
// spent only when a shard is actually released, so cancelling a thief's
// request never locks the owner out of the epoch.
//
// Extension beyond the minimal spec: SHARD_RECOVERY_REQ carries the
// requester's ephemeral X25519 public key and the response carries the
// guardian's. The share is re-sealed under a per-session crypto_kx key, so it
// is never sent under the guardian's long-term storage key and a passive
// observer of the loopback/TCP link learns nothing.
#pragma once

#include "zkg/secure_bytes.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/zk_identity.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace zkg::proto {

inline constexpr std::uint32_t kMaxFrameSize = 64U * 1024U;  // type + payload
inline constexpr std::size_t kHeaderSize = 4;
inline constexpr std::size_t kMaxProofBytes = 16U * 1024U;

class ProtocolError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class MsgType : std::uint8_t {
    ChallengeReq = 0x01,
    ChallengeResp = 0x02,
    ShardRecoveryReq = 0x03,
    ShardRecoveryResp = 0x04,
    ClaimReq = 0x05,
    CancelReq = 0x06,
    CancelResp = 0x07,
    ParamsReq = 0x08,
    ParamsResp = 0x09,
};

enum class ErrorCode : std::uint8_t {
    Ok = 0,
    BadRequest = 1,
    UnknownAccount = 2,
    WrongGuardian = 3,
    CommitmentMismatch = 4,
    UnknownChallenge = 5,
    ProofMalformed = 6,
    ProofInvalid = 7,
    StaleTimestamp = 8,
    NonceMismatch = 9,
    NullifierReplayed = 10,
    InternalError = 11,
    Pending = 12,         // proof accepted; release after the time-lock
    TimeLocked = 13,      // claimed before the time-lock ended
    Cancelled = 14,       // unknown, cancelled or already-collected request
    TooManyPending = 15,  // open time-locked requests per owner are capped
    Denied = 16,          // uniform answer before any proof is checked
    RateLimited = 17,     // too many challenge requests right now
};

inline constexpr std::size_t kPendingIdSize = 16;
using PendingId = std::array<std::uint8_t, kPendingIdSize>;

const char* to_string(ErrorCode e) noexcept;
ErrorCode from_verify_status(zk::VerifyStatus s) noexcept;

struct Frame {
    MsgType type = MsgType::ChallengeReq;
    std::vector<std::uint8_t> payload;
};

std::vector<std::uint8_t> encode_frame(const Frame& frame);
// Validates the header and returns `length` (type + payload byte count).
std::uint32_t parse_frame_length(std::span<const std::uint8_t, kHeaderSize> header);
// Decodes exactly one complete frame occupying the whole buffer.
Frame decode_frame(std::span<const std::uint8_t> bytes);
// Decodes the type byte + payload after the header has been read.
Frame decode_frame_body(std::span<const std::uint8_t> body);

struct ChallengeRequest {
    std::string account_id;
};

struct ChallengeResponse {
    Bytes32 nonce{};
    std::int64_t timestamp_unix = 0;
};

struct ShardRecoveryRequest {
    std::string account_id;
    std::string guardian_id;
    Bytes32 requester_kx_public_key{};
    zk::ZKProofPayload proof;
};

struct ShardRecoveryResponse {
    ErrorCode error = ErrorCode::InternalError;
    Bytes32 guardian_kx_public_key{};  // valid only when error == Ok
    vault::SealedShard sealed;         // valid only when error == Ok
    PendingId pending_id{};            // valid when error == Pending / TimeLocked
    std::int64_t release_at_unix = 0;  // valid when error == Pending / TimeLocked
};

struct ClaimRequest {
    PendingId pending_id{};
};

struct CancelRequest {
    PendingId pending_id{};
    std::array<std::uint8_t, 64> signature{};  // Ed25519 over veto_message(pending_id)
};

struct CancelResponse {
    bool cancelled = false;
};

struct ParamsRequest {
    std::string account_id;
};

struct ParamsResponse {
    std::array<std::uint8_t, 16> kdf_salt{};
    std::uint32_t ops_limit = 0;
    std::uint32_t mem_limit_kib = 0;
    std::array<std::uint8_t, 32> user_salt{};
};

// Signed replies (protocol v1.1). Every guardian reply payload is followed by a
// 64-byte Ed25519 signature from the guardian's identity key over
//   "zk-guardian:reply:v1" || reply type || BLAKE2b-256(request payload) || reply payload.
// Binding the request hash stops an old reply (say, a Denied) being replayed as
// the answer to a new request. Clients that pin the guardian's identity key
// reject unsigned, altered or misdirected replies.
inline constexpr std::size_t kReplySigSize = 64;
std::vector<std::uint8_t> reply_signing_message(MsgType reply_type, std::span<const std::uint8_t> request_payload,
                                                std::span<const std::uint8_t> reply_payload);
// Splits payload||sig. Throws ProtocolError if too short. If `guardian_identity`
// is given, the signature must verify against it.
std::vector<std::uint8_t> open_signed_reply(MsgType reply_type, std::span<const std::uint8_t> request_payload,
                                            std::span<const std::uint8_t> signed_payload,
                                            const Bytes32* guardian_identity);

// Bytes the owner's veto key signs to cancel one pending request.
std::vector<std::uint8_t> veto_message(const PendingId& id);

std::vector<std::uint8_t> encode(const ChallengeRequest& m);
std::vector<std::uint8_t> encode(const ChallengeResponse& m);
std::vector<std::uint8_t> encode(const ShardRecoveryRequest& m);
std::vector<std::uint8_t> encode(const ShardRecoveryResponse& m);
std::vector<std::uint8_t> encode(const ClaimRequest& m);
std::vector<std::uint8_t> encode(const CancelRequest& m);
std::vector<std::uint8_t> encode(const CancelResponse& m);
std::vector<std::uint8_t> encode(const ParamsRequest& m);
std::vector<std::uint8_t> encode(const ParamsResponse& m);

ChallengeRequest decode_challenge_request(std::span<const std::uint8_t> payload);
ChallengeResponse decode_challenge_response(std::span<const std::uint8_t> payload);
ShardRecoveryRequest decode_shard_recovery_request(std::span<const std::uint8_t> payload);
ShardRecoveryResponse decode_shard_recovery_response(std::span<const std::uint8_t> payload);
ClaimRequest decode_claim_request(std::span<const std::uint8_t> payload);
CancelRequest decode_cancel_request(std::span<const std::uint8_t> payload);
CancelResponse decode_cancel_response(std::span<const std::uint8_t> payload);
ParamsRequest decode_params_request(std::span<const std::uint8_t> payload);
ParamsResponse decode_params_response(std::span<const std::uint8_t> payload);

}  // namespace zkg::proto
