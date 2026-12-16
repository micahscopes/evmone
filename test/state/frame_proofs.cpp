// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#include "frame_proofs.hpp"
#include "../utils/rlp.hpp"
#include "blob_params.hpp"
#include "block.hpp"
#include "hash_utils.hpp"
#include "rlp_decode.hpp"
#include "transaction.hpp"
#include <evmone/constants.hpp>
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

static std::optional<FrameProofs> prepare(
    bytes_view transaction, bool allow_keys, ClaimEncoding encoding)
{
    if (transaction.empty() || transaction.front() != 6)
        return {};
    transaction.remove_prefix(1);
    bytes_view envelope, frames;
    std::vector<intx::uint256> keys;
    uint64_t chain = 0;
    FrameProofs result;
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

    if (!allow_keys &&
        (result.nonce == MAX_NONCE || blobs.size() > MAX_TX_BLOB_COUNT ||
            std::ranges::any_of(blobs, [](const auto& hash) { return hash.bytes[0] != 1; })))
        return {};

    auto& budget = result.budget;
    budget.intrinsic = 12000;
    budget.calldata_floor = 12000 + intx::uint256{frames.size()} * 64;
    budget.max_fee = fees.first;
    budget.priority_fee_per_gas = fees.second;
    budget.blob_count = blobs.size();
    result.chain_id = chain;
    result.blob_hashes = std::move(blobs);
    bytes committed;
    result.inputs.reserve(64);
    size_t proof_count = 0;
    bool batch = false;
    bool expiry_seen = false;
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
        const bool continues = (info.flags & 4) != 0;
        if ((info.mode != FrameMode::sender && value != 0) ||
            ((info.flags & 2) != 0 && info.target != result.sender) ||
            ((batch || continues) && ((info.flags & 3) != 0 || info.mode == FrameMode::verify)))
            return {};
        batch = continues;
        if (!target.empty() && info.mode == FrameMode::verify &&
            info.target == 0x81413f0cf12e9b6a49b1d0439e081c577d57ffff_address)
        {
            if (expiry_seen || info.flags != 0 || limits.second != 0 || data.size() != 8)
                return {};
            expiry_seen = true;
        }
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
            const auto key = encoding == ClaimEncoding::fixed ? bytes_view{data}.substr(0, 32) :
                                                                bytes_view{data}.substr(2, data[0]);
            if (std::ranges::all_of(key, [](auto x) { return x == 0; }))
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
    if (result.frames.empty() || batch ||
        budget.execution_limit + budget.state_limit > std::numeric_limits<uint64_t>::max())
        return {};
    budget.execution_limit += budget.intrinsic;
    if (!allow_keys && std::max(budget.execution_limit, budget.calldata_floor) > MAX_TX_GAS_LIMIT)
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

std::optional<FrameValidation> validate_frame_transaction(
    bytes_view transaction, ClaimEncoding encoding, bool verify_only_approval)
{
    const auto prepared = prepare(transaction, false, encoding);
    if (!prepared)
        return {};
    bytes witnesses;
    for (size_t i = 0; i < prepared->frames.size(); ++i)
    {
        const auto& frame = prepared->frames[i];
        if (verify_only_approval && (frame.flags & 3) != 0 && frame.mode != FrameMode::verify)
            return {};
        if (frame.mode == FrameMode::proof)
        {
            const bytes_view data = prepared->inputs[i];
            const auto offset = encoding == ClaimEncoding::fixed ? 64u : 2u + data[0] + data[1];
            const auto digest = keccak256(data.substr(offset));
            witnesses.append(digest.bytes, 32);
        }
    }
    const auto witness = keccak256(witnesses);
    const auto payload =
        rlp::encode_tuple(bytes_view{prepared->digest.data(), 32}, bytes_view{witness.bytes, 32});
    return FrameValidation{prepared->sender, prepared->budget, keccak256(bytes{6} + payload)};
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

std::optional<FrameProofs> resolve_frame_proofs(FrameProfile profile, bytes_view transaction,
    const VerifySphincs& verify, const FrameAdmission& admit, const VerifyContract& contract)
{
    const bool fixed = profile == FrameProfile::bogota;
    const auto encoding = fixed ? ClaimEncoding::fixed : ClaimEncoding::variable;
    auto prepared = prepare(transaction, false, encoding);
    if (!prepared || (admit && !admit(*prepared)))
        return {};
    auto& result = *prepared;
    result.claims = VerifiedClaims{encoding};
    const auto prefix = fixed ? 0u : 2u;
    for (size_t i = 0; i < result.frames.size() && result.frames[i].mode == FrameMode::proof; ++i)
    {
        const auto& frame = result.frames[i];
        const bytes_view data = result.inputs[i];
        const auto k = fixed ? 32u : data[0];
        const auto m = fixed ? 32u : data[1];
        const auto key = data.substr(prefix, k);
        const auto sig = data.substr(prefix + k + m);
        bytes claim{data.substr(0, prefix + k + m)};
        auto* message = claim.data() + prefix + k;
        if ((m == 32 || (profile == FrameProfile::wide && m == 40)) &&
            std::all_of(message, message + m, [](auto b) { return b == 0; }))
            std::copy_n(result.digest.data(), m, message);
        if (frame.target == 0x81a1_address)
        {
            if (k != 32 || m != 32 || frame.execution_gas_limit < 3100 || sig.size() != 65 ||
                sig[0] > 1)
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
        else if (frame.target == 0x81a3_address)
        {
            if (fixed)
            {
                // Bogota commits to the hash of a 36-byte public key and
                // right-pads the signing message to the same width.
                if (!verify || sig.size() != 36 + 5646 || frame.execution_gas_limit < 21300)
                    return {};
                const auto pk = sig.substr(0, 36);
                const auto hash = keccak256(pk);
                bytes padded{message, 32};
                padded.append(4, 0);
                if (!std::equal(key.begin(), key.end(), hash.bytes) ||
                    !verify(pk, padded, sig.substr(36)))
                    return {};
            }
            else if (profile != FrameProfile::wide || k != 40 || m != 40 || sig.size() != 6772 ||
                     frame.execution_gas_limit < 23600 || !verify ||
                     !verify(key, {message, m}, sig))
                return {};
        }
        else if (!contract || !contract(frame, bytes{claim}.append(sig)))
            return {};
        if (!result.claims.insert(frame.target, claim))
            return {};
    }
    return prepared;
}
}  // namespace evmone::state
