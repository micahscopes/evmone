// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#include "frame_proofs.hpp"
#include "../utils/rlp.hpp"
#include "rlp_decode.hpp"
#include <evmone_precompiles/keccak.h>
#include <evmone_precompiles/secp256k1.hpp>
#include <bit>

namespace evmone::state
{
using namespace evmc::literals;
using evmc::bytes;
using evmc::bytes_view;

static std::optional<WideProofs> prepare(bytes_view transaction, bool allow_keys)
{
    if (transaction.empty() || transaction.front() != 6)
        return {};
    transaction.remove_prefix(1);
    bytes_view envelope, frames;
    std::vector<intx::uint256> keys;
    uint64_t chain = 0;
    WideProofs result;
    if (!rlp::take_list_payload(transaction, envelope) || !transaction.empty() ||
        !rlp::decode(envelope, chain) || !rlp::decode(envelope, keys) ||
        (!allow_keys && !keys.empty()) ||
        !rlp::decode_multi(envelope, result.nonce, result.sender) ||
        !rlp::take_list_payload(envelope, frames))
        return {};
    const auto suffix = envelope;
    std::pair<intx::uint256, intx::uint256> fees;
    std::vector<evmc::bytes32> blobs;
    if (!rlp::decode_multi(envelope, fees, blobs) || !envelope.empty())
        return {};

    bytes committed;
    result.inputs.reserve(64);
    size_t proof_count = 0;
    while (!frames.empty())
    {
        bytes_view fields;
        auto& info = result.frames.emplace_back();
        auto& data = result.inputs.emplace_back();
        uint8_t mode = 0;
        bytes target;
        std::pair<uint64_t, uint64_t> limits;
        intx::uint256 value;
        if (result.frames.size() > 64 || !rlp::take_list_payload(frames, fields) ||
            !rlp::decode_multi(fields, mode, info.flags, target, limits, value, data) ||
            !fields.empty() || mode > 3 || info.flags > 7 ||
            (!target.empty() && target.size() != 20))
            return {};
        info.target = result.sender;
        if (!target.empty())
            std::copy(target.begin(), target.end(), info.target.bytes);
        info.mode = static_cast<FrameMode>(mode);
        info.execution_gas_limit = limits.first;
        info.state_gas_limit = limits.second;
        info.value = intx::be::store<evmc::bytes32>(value);
        auto content = rlp::encode(mode) + rlp::encode(info.flags) + rlp::encode(target) +
                       rlp::encode(limits) + rlp::encode(value);
        if (info.mode == FrameMode::proof)
        {
            if (++proof_count != result.frames.size() || info.flags != 0 || limits.second != 0 ||
                value != 0 || data.size() < 2 || data[0] < 32 || data[0] > 64 || data[1] < 32 ||
                data[1] > 64)
                return {};
            const auto n = 2u + data[0] + data[1];
            if (data.size() < n)
                return {};
            info.proof_data_size = data.size();
            content += rlp::encode_tuple(bytes_view{data}.substr(0, n), data.size() - n);
        }
        else
        {
            info.data = data;
            content += rlp::encode(data);
        }
        committed += rlp::internal::wrap_list(content);
    }
    if (proof_count == result.frames.size())
        return {};
    auto payload = rlp::encode(chain) + rlp::encode(keys) + rlp::encode(result.nonce) +
                   rlp::encode(bytes_view{result.sender.bytes, 20}) +
                   rlp::internal::wrap_list(committed);
    payload += suffix;
    result.preimage = bytes{6} + rlp::internal::wrap_list(payload);
    std::array<uint64_t, 5> lanes;
    frame_keccak_40(lanes.data(), result.preimage.data(), result.preimage.size());
    result.digest = std::bit_cast<std::array<uint8_t, 40>>(lanes);

    return result;
}

std::optional<std::array<uint8_t, 40>> wide_signing_hash(bytes_view transaction)
{
    if (const auto prepared = prepare(transaction, true))
        return prepared->digest;
    return {};
}

std::optional<WideProofs> resolve_wide_proofs(bytes_view transaction, const VerifySphincs& verify)
{
    auto prepared = prepare(transaction, false);
    if (!prepared)
        return {};
    auto& result = *prepared;
    for (size_t i = 0; i < result.frames.size() && result.frames[i].mode == FrameMode::proof; ++i)
    {
        const auto& frame = result.frames[i];
        const bytes_view data = result.inputs[i];
        const auto k = data[0];
        const auto m = data[1];
        const auto key = data.substr(2, k);
        const auto sig = data.substr(2u + k + m);
        if (!((frame.target == 0x81a1_address && k == 32 && m == 32 && sig.size() == 65 &&
                  frame.execution_gas_limit >= 3100) ||
                (frame.target == 0x81a3_address && k == 40 && m == 40 && sig.size() == 6772 &&
                    frame.execution_gas_limit >= 23600)))
            return {};
        bytes claim{data.substr(0, 2u + k + m)};
        auto* message = claim.data() + 2 + k;
        if (std::all_of(message, message + m, [](auto b) { return b == 0; }))
            std::copy_n(result.digest.data(), m, message);
        if (k == 32)
        {
            if (sig[0] > 1)
                return {};
            const auto recovered =
                crypto::secp256k1::ecrecover(std::span<const uint8_t, 32>{message, 32},
                    std::span<const uint8_t, 32>{sig.data() + 1, 32},
                    std::span<const uint8_t, 32>{sig.data() + 33, 32}, sig[0] != 0,
                    crypto::secp256k1::RecoveryMode::strict);
            if (!recovered ||
                !std::all_of(key.begin(), key.begin() + 12, [](auto b) { return b == 0; }) ||
                !std::equal(key.begin() + 12, key.end(), recovered->bytes))
                return {};
        }
        else if (!verify || !verify(key, {message, m}, sig))
            return {};
        if (!result.claims.insert(frame.target, claim))
            return {};
    }
    return prepared;
}
}  // namespace evmone::state
