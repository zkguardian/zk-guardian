#include "zkg/protocol.hpp"

#include <sodium.h>

#include <cstring>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>

namespace zkg::proto {

namespace {

class Writer {
public:
    void u8(std::uint8_t v) { buf_.push_back(v); }
    void u16(std::uint16_t v) {
        buf_.push_back(static_cast<std::uint8_t>(v >> 8));
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    }
    void u32(std::uint32_t v) {
        for (int s = 24; s >= 0; s -= 8) buf_.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
    }
    void u64(std::uint64_t v) {
        for (int s = 56; s >= 0; s -= 8) buf_.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
    }
    void i64(std::int64_t v) { u64(static_cast<std::uint64_t>(v)); }
    void bytes(std::span<const std::uint8_t> b) { buf_.insert(buf_.end(), b.begin(), b.end()); }
    void str(const std::string& s) {
        if (s.size() > 255) throw ProtocolError("string field longer than 255 bytes");
        u8(static_cast<std::uint8_t>(s.size()));
        buf_.insert(buf_.end(), s.begin(), s.end());
    }
    void blob16(std::span<const std::uint8_t> b) {
        if (b.size() > 0xFFFFU) throw ProtocolError("blob longer than 65535 bytes");
        u16(static_cast<std::uint16_t>(b.size()));
        bytes(b);
    }
    std::vector<std::uint8_t> take() { return std::move(buf_); }

private:
    std::vector<std::uint8_t> buf_;
};

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> data) : data_(data) {}

    std::uint8_t u8() { need(1); return data_[pos_++]; }
    std::uint16_t u16() {
        need(2);
        const auto v = static_cast<std::uint16_t>((data_[pos_] << 8) | data_[pos_ + 1]);
        pos_ += 2;
        return v;
    }
    std::uint32_t u32() {
        need(4);
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v = (v << 8) | data_[pos_++];
        return v;
    }
    std::uint64_t u64() {
        need(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | data_[pos_++];
        return v;
    }
    std::int64_t i64() { return static_cast<std::int64_t>(u64()); }
    template <std::size_t N>
    void fixed(std::array<std::uint8_t, N>& out) {
        need(N);
        std::copy_n(data_.begin() + static_cast<std::ptrdiff_t>(pos_), N, out.begin());
        pos_ += N;
    }
    std::string str() {
        const std::size_t n = u8();
        need(n);
        std::string s(reinterpret_cast<const char*>(data_.data() + pos_), n);
        pos_ += n;
        return s;
    }
    std::vector<std::uint8_t> blob16(std::size_t max_len) {
        const std::size_t n = u16();
        if (n > max_len) throw ProtocolError("blob exceeds allowed length");
        need(n);
        std::vector<std::uint8_t> v(data_.begin() + static_cast<std::ptrdiff_t>(pos_),
                                    data_.begin() + static_cast<std::ptrdiff_t>(pos_ + n));
        pos_ += n;
        return v;
    }
    void finish() const {
        if (pos_ != data_.size()) throw ProtocolError("trailing bytes in payload");
    }

private:
    void need(std::size_t n) const {
        if (data_.size() - pos_ < n) throw ProtocolError("payload truncated");
    }
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

bool valid_type(std::uint8_t t) { return t >= 0x01 && t <= 0x09; }

}  // namespace

const char* to_string(ErrorCode e) noexcept {
    switch (e) {
        case ErrorCode::Ok: return "Ok";
        case ErrorCode::BadRequest: return "BadRequest";
        case ErrorCode::UnknownAccount: return "UnknownAccount";
        case ErrorCode::WrongGuardian: return "WrongGuardian";
        case ErrorCode::CommitmentMismatch: return "CommitmentMismatch";
        case ErrorCode::UnknownChallenge: return "UnknownChallenge";
        case ErrorCode::ProofMalformed: return "ProofMalformed";
        case ErrorCode::ProofInvalid: return "ProofInvalid";
        case ErrorCode::StaleTimestamp: return "StaleTimestamp";
        case ErrorCode::NonceMismatch: return "NonceMismatch";
        case ErrorCode::NullifierReplayed: return "NullifierReplayed";
        case ErrorCode::InternalError: return "InternalError";
        case ErrorCode::Pending: return "Pending";
        case ErrorCode::TimeLocked: return "TimeLocked";
        case ErrorCode::Cancelled: return "Cancelled";
        case ErrorCode::TooManyPending: return "TooManyPending";
        case ErrorCode::Denied: return "Denied";
        case ErrorCode::RateLimited: return "RateLimited";
    }
    return "Unknown";
}

ErrorCode from_verify_status(zk::VerifyStatus s) noexcept {
    switch (s) {
        case zk::VerifyStatus::Ok: return ErrorCode::Ok;
        case zk::VerifyStatus::MalformedProof: return ErrorCode::ProofMalformed;
        case zk::VerifyStatus::InvalidProof: return ErrorCode::ProofInvalid;
        case zk::VerifyStatus::StaleTimestamp: return ErrorCode::StaleTimestamp;
        case zk::VerifyStatus::NonceMismatch: return ErrorCode::NonceMismatch;
        case zk::VerifyStatus::NullifierReplayed: return ErrorCode::NullifierReplayed;
    }
    return ErrorCode::InternalError;
}

std::vector<std::uint8_t> encode_frame(const Frame& frame) {
    const std::size_t length = 1 + frame.payload.size();
    if (length > kMaxFrameSize) throw ProtocolError("frame exceeds 64 KiB limit");
    Writer w;
    w.u32(static_cast<std::uint32_t>(length));
    w.u8(static_cast<std::uint8_t>(frame.type));
    w.bytes(frame.payload);
    return w.take();
}

std::uint32_t parse_frame_length(std::span<const std::uint8_t, kHeaderSize> header) {
    const std::uint32_t length = (static_cast<std::uint32_t>(header[0]) << 24) |
                                 (static_cast<std::uint32_t>(header[1]) << 16) |
                                 (static_cast<std::uint32_t>(header[2]) << 8) |
                                 static_cast<std::uint32_t>(header[3]);
    if (length == 0) throw ProtocolError("empty frame");
    if (length > kMaxFrameSize) throw ProtocolError("frame exceeds 64 KiB limit");
    return length;
}

Frame decode_frame_body(std::span<const std::uint8_t> body) {
    if (body.empty()) throw ProtocolError("empty frame");
    if (!valid_type(body[0])) throw ProtocolError("unknown message type");
    Frame f;
    f.type = static_cast<MsgType>(body[0]);
    f.payload.assign(body.begin() + 1, body.end());
    return f;
}

Frame decode_frame(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kHeaderSize) throw ProtocolError("frame header truncated");
    const auto length = parse_frame_length(bytes.first<kHeaderSize>());
    if (bytes.size() - kHeaderSize != length) throw ProtocolError("frame length mismatch");
    return decode_frame_body(bytes.subspan(kHeaderSize));
}

// --- encoders --------------------------------------------------------------

std::vector<std::uint8_t> encode(const ChallengeRequest& m) {
    Writer w;
    w.str(m.account_id);
    return w.take();
}

std::vector<std::uint8_t> encode(const ChallengeResponse& m) {
    Writer w;
    w.bytes(m.nonce);
    w.i64(m.timestamp_unix);
    return w.take();
}

std::vector<std::uint8_t> encode(const ShardRecoveryRequest& m) {
    if (m.proof.proof_bytes.size() > kMaxProofBytes) throw ProtocolError("proof too large");
    Writer w;
    w.str(m.account_id);
    w.str(m.guardian_id);
    w.bytes(m.requester_kx_public_key);
    w.bytes(m.proof.identity_commitment);
    w.bytes(m.proof.nullifier);
    w.bytes(m.proof.challenge_nonce);
    w.i64(m.proof.timestamp_unix);
    w.blob16(m.proof.proof_bytes);
    return w.take();
}

std::vector<std::uint8_t> encode(const ShardRecoveryResponse& m) {
    Writer w;
    w.u8(static_cast<std::uint8_t>(m.error));
    if (m.error == ErrorCode::Ok) {
        w.bytes(m.guardian_kx_public_key);
        w.str(m.sealed.meta.account_id);
        w.str(m.sealed.meta.guardian_id);
        w.u8(m.sealed.meta.share_index);
        w.u64(m.sealed.meta.epoch);
        w.bytes(m.sealed.nonce);
        w.blob16(m.sealed.ciphertext);
    } else if (m.error == ErrorCode::Pending || m.error == ErrorCode::TimeLocked) {
        w.bytes(m.pending_id);
        w.i64(m.release_at_unix);
    }
    return w.take();
}

std::vector<std::uint8_t> encode(const ClaimRequest& m) {
    Writer w;
    w.bytes(m.pending_id);
    return w.take();
}

std::vector<std::uint8_t> encode(const CancelRequest& m) {
    Writer w;
    w.bytes(m.pending_id);
    w.bytes(m.signature);
    return w.take();
}

std::vector<std::uint8_t> encode(const CancelResponse& m) {
    Writer w;
    w.u8(m.cancelled ? 1 : 0);
    return w.take();
}

std::vector<std::uint8_t> encode(const ParamsRequest& m) {
    Writer w;
    w.str(m.account_id);
    return w.take();
}

std::vector<std::uint8_t> encode(const ParamsResponse& m) {
    Writer w;
    w.u8(1);
    w.bytes(m.kdf_salt);
    w.u32(m.ops_limit);
    w.u32(m.mem_limit_kib);
    w.bytes(m.user_salt);
    return w.take();
}

std::vector<std::uint8_t> veto_message(const PendingId& id) {
    static constexpr std::string_view kTag = "zk-guardian:veto:v1:";
    std::vector<std::uint8_t> msg(kTag.begin(), kTag.end());
    msg.insert(msg.end(), id.begin(), id.end());
    return msg;
}

// --- decoders --------------------------------------------------------------

ChallengeRequest decode_challenge_request(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    ChallengeRequest m;
    m.account_id = r.str();
    r.finish();
    if (m.account_id.empty()) throw ProtocolError("empty account_id");
    return m;
}

ChallengeResponse decode_challenge_response(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    ChallengeResponse m;
    r.fixed(m.nonce);
    m.timestamp_unix = r.i64();
    r.finish();
    return m;
}

ShardRecoveryRequest decode_shard_recovery_request(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    ShardRecoveryRequest m;
    m.account_id = r.str();
    m.guardian_id = r.str();
    r.fixed(m.requester_kx_public_key);
    r.fixed(m.proof.identity_commitment);
    r.fixed(m.proof.nullifier);
    r.fixed(m.proof.challenge_nonce);
    m.proof.timestamp_unix = r.i64();
    m.proof.proof_bytes = r.blob16(kMaxProofBytes);
    r.finish();
    if (m.account_id.empty() || m.guardian_id.empty()) throw ProtocolError("empty id field");
    return m;
}

ShardRecoveryResponse decode_shard_recovery_response(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    ShardRecoveryResponse m;
    const std::uint8_t code = r.u8();
    if (code > static_cast<std::uint8_t>(ErrorCode::RateLimited)) {
        throw ProtocolError("unknown error code");
    }
    m.error = static_cast<ErrorCode>(code);
    if (m.error == ErrorCode::Ok) {
        r.fixed(m.guardian_kx_public_key);
        m.sealed.meta.account_id = r.str();
        m.sealed.meta.guardian_id = r.str();
        m.sealed.meta.share_index = r.u8();
        m.sealed.meta.epoch = r.u64();
        r.fixed(m.sealed.nonce);
        m.sealed.ciphertext = r.blob16(1024);
    } else if (m.error == ErrorCode::Pending || m.error == ErrorCode::TimeLocked) {
        r.fixed(m.pending_id);
        m.release_at_unix = r.i64();
    }
    r.finish();
    return m;
}

ClaimRequest decode_claim_request(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    ClaimRequest m;
    r.fixed(m.pending_id);
    r.finish();
    return m;
}

CancelRequest decode_cancel_request(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    CancelRequest m;
    r.fixed(m.pending_id);
    r.fixed(m.signature);
    r.finish();
    return m;
}

ParamsRequest decode_params_request(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    ParamsRequest m;
    m.account_id = r.str();
    r.finish();
    return m;
}

ParamsResponse decode_params_response(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    if (r.u8() != 1) throw ProtocolError("unknown params version");
    ParamsResponse m;
    r.fixed(m.kdf_salt);
    m.ops_limit = r.u32();
    m.mem_limit_kib = r.u32();
    r.fixed(m.user_salt);
    r.finish();
    return m;
}

CancelResponse decode_cancel_response(std::span<const std::uint8_t> payload) {
    Reader r(payload);
    const std::uint8_t v = r.u8();
    r.finish();
    if (v > 1) throw ProtocolError("bad cancel flag");
    return CancelResponse{v == 1};
}

std::vector<std::uint8_t> reply_signing_message(MsgType reply_type, std::span<const std::uint8_t> request_payload,
                                                std::span<const std::uint8_t> reply_payload) {
    static constexpr char kTag[] = "zk-guardian:reply:v1";
    std::array<std::uint8_t, 32> req_hash{};
    crypto_generichash(req_hash.data(), req_hash.size(), request_payload.data(), request_payload.size(), nullptr, 0);
    constexpr std::size_t kTagLen = sizeof kTag - 1;
    std::vector<std::uint8_t> m(kTagLen + 1 + req_hash.size() + reply_payload.size());
    std::memcpy(m.data(), kTag, kTagLen);
    m[kTagLen] = static_cast<std::uint8_t>(reply_type);
    std::memcpy(m.data() + kTagLen + 1, req_hash.data(), req_hash.size());
    if (!reply_payload.empty()) std::memcpy(m.data() + kTagLen + 1 + req_hash.size(), reply_payload.data(), reply_payload.size());
    return m;
}

std::vector<std::uint8_t> open_signed_reply(MsgType reply_type, std::span<const std::uint8_t> request_payload,
                                            std::span<const std::uint8_t> signed_payload,
                                            const Bytes32* guardian_identity) {
    if (signed_payload.size() < kReplySigSize) throw ProtocolError("reply is missing its signature");
    const auto inner = signed_payload.first(signed_payload.size() - kReplySigSize);
    const auto sig = signed_payload.last(kReplySigSize);
    if (guardian_identity != nullptr) {
        const auto m = reply_signing_message(reply_type, request_payload, inner);
        if (crypto_sign_verify_detached(sig.data(), m.data(), m.size(), guardian_identity->data()) != 0) {
            throw ProtocolError("reply signature does not match the pinned guardian key");
        }
    }
    return {inner.begin(), inner.end()};
}

}  // namespace zkg::proto
