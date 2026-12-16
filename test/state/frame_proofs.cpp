// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#include "frame_proofs.hpp"
#include "../utils/rlp.hpp"
#include "blob_params.hpp"
#include "block.hpp"
#include "rlp_decode.hpp"
#include <evmone_precompiles/keccak.h>
#include <evmone_precompiles/secp256k1.hpp>
#include <bit>

namespace evmone::state
{
using namespace evmc::literals;
using evmc::bytes;
using evmc::bytes_view;

std::optional<FrameFees> FrameBudget::fees(const BlockInfo& block) const
{
    using intx::uint256;
    if (blob_count != 0 && !block.blob_base_fee)
        return {};
    const auto gas = std::max(execution_limit, calldata_floor) + state_limit;
    const auto required =
        intx::umul(gas, uint256{block.base_fee}) +
        intx::umul(uint256{blob_count} * GAS_PER_BLOB, block.blob_base_fee.value_or(0));
    if (gas == 0 || required > max_fee)
        return {};
    // The tip product can exceed 256 bits even for an otherwise valid transaction.
    const auto headroom = max_fee - static_cast<uint256>(required);
    const auto tip =
        intx::umul(gas, priority_fee_per_gas) >= headroom ? headroom : gas * priority_fee_per_gas;
    return FrameFees{static_cast<uint256>(required) + tip, block.base_fee + tip / gas};
}

std::optional<FrameSettlement> FrameBudget::settle(const BlockInfo& block,
    intx::uint256 execution_used, intx::uint256 state_used, intx::uint256 refund_counter) const
{
    using intx::uint256;
    const auto payment = fees(block);
    if (!payment || intrinsic > execution_limit || execution_used > execution_limit - intrinsic ||
        state_used > state_limit)
        return {};
    const auto execution = intrinsic + execution_used;
    const auto refund = std::min(refund_counter, (execution + state_used) / 5);
    // Storage refunds reduce the payer's bill only. The floor never discounts state gas.
    const auto net = execution > refund ? execution - refund : uint256{0};
    const auto gas = std::max(net, calldata_floor) + state_used;
    const auto burned =
        gas * block.base_fee + uint256{blob_count} * GAS_PER_BLOB * block.blob_base_fee.value_or(0);
    const auto remaining = payment->escrow - burned;
    const auto tip =
        intx::umul(gas, priority_fee_per_gas) >= remaining ? remaining : gas * priority_fee_per_gas;
    return FrameSettlement{
        gas, std::max(execution, calldata_floor), state_used, burned, tip, remaining - tip};
}

static std::optional<WideProofs> prepare(
    bytes_view transaction, bool allow_keys, ClaimEncoding encoding)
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

    auto& budget = result.budget;
    budget.intrinsic = 12000;
    budget.calldata_floor = 12000 + intx::uint256{frames.size()} * 64;
    budget.max_fee = fees.first;
    budget.priority_fee_per_gas = fees.second;
    budget.blob_count = blobs.size();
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
        auto ordinary = data.size();
        if (info.mode == FrameMode::proof)
        {
            if (++proof_count != result.frames.size() || info.flags != 0 || limits.second != 0 ||
                value != 0)
                return {};
            ordinary = 64;
            if (encoding == ClaimEncoding::variable)
            {
                if (data.size() < 2 || data[0] < 32 || data[0] > 64 || data[1] < 32 || data[1] > 64)
                    return {};
                ordinary = 2u + data[0] + data[1];
            }
            if (data.size() < ordinary)
                return {};
            info.proof_data_size = data.size();
            content +=
                rlp::encode_tuple(bytes_view{data}.substr(0, ordinary), data.size() - ordinary);
        }
        else
        {
            info.data = data;
            content += rlp::encode(data);
        }
        // Witness bytes always cost four tokens, including zero bytes.
        const auto zeros = std::ranges::count(bytes_view{data}.substr(0, ordinary), uint8_t{0});
        budget.execution_limit += limits.first;
        budget.intrinsic += intx::uint256{475} +
                            (intx::uint256{data.size()} * 16 - static_cast<size_t>(zeros) * 12);
        if (value != 0 && info.target != result.sender)
            budget.intrinsic += 6000;
        budget.state_limit += limits.second;
        committed += rlp::internal::wrap_list(content);
    }
    budget.execution_limit += budget.intrinsic;
    if (proof_count == result.frames.size())
        return {};
    if (encoding == ClaimEncoding::fixed)
        return result;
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

std::optional<FrameBudget> frame_budget(bytes_view transaction, ClaimEncoding encoding)
{
    if (const auto prepared = prepare(transaction, false, encoding))
        return prepared->budget;
    return {};
}

std::optional<std::array<uint8_t, 40>> wide_signing_hash(bytes_view transaction)
{
    if (const auto prepared = prepare(transaction, true, ClaimEncoding::variable))
        return prepared->digest;
    return {};
}

std::optional<WideProofs> resolve_wide_proofs(bytes_view transaction, const VerifySphincs& verify)
{
    auto prepared = prepare(transaction, false, ClaimEncoding::variable);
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
