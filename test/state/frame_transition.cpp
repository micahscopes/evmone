// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0
#include "frame_transition.hpp"
#include "host.hpp"
#include "precompiles.hpp"
#include <evmone/constants.hpp>
#include <evmone/delegation.hpp>
#include <evmone/instructions_traits.hpp>
#include <evmone/vm_context.hpp>

namespace evmone::state
{
namespace
{
constexpr auto rev = Revision::AMSTERDAM;
constexpr auto entry = 0xaa_address;

FrameReceipt run_frame(
    State& world, Host& host, VMContext& context, const FrameContext& tx, int64_t& refund)
{
    const auto& frame = tx.frames[tx.frame_index];
    const auto target = frame.target;
    const auto limit = frame.execution_gas_limit;
    const FrameReceipt halt{0, limit, 0};
    evmc::Host& access = host;
    const auto charge = [&](address addr) {
        return access.access_account(addr) == EVMC_ACCESS_WARM ?
                   instr::WARM_ACCESS :
                   instr::COLD_ACCOUNT_ACCESS_AMSTERDAM;
    };
    evmc_message msg{};
    msg.gas = static_cast<int64_t>(limit) - charge(target);
    msg.state_gas = static_cast<int64_t>(frame.state_gas_limit);
    msg.recipient = target;
    msg.code_address = target;
    msg.sender = frame.mode == FrameMode::sender ? tx.sender : entry;
    msg.value = frame.value;
    msg.input_data = frame.data.data();
    msg.input_size = frame.data.size();
    if (msg.gas < 0)
        return halt;

    if (intx::be::load<uint256>(frame.value) > world.get(msg.sender).balance)
        return {0, limit - static_cast<uint64_t>(msg.gas), 0};
    if (is_protocol_verifier(target))
        return halt;

    if (frame.mode == FrameMode::verify)
    {
        msg.flags = EVMC_STATIC;
        if (!is_precompile(rev, target) && world.get_code(target).empty())
        {
            // Default verification proves the target address over the signing hash.
            bytes claim;
            if (tx.claims.encoding() == ClaimEncoding::variable)
                claim = {32, 32};
            claim.append(12, 0);
            claim.append(target.bytes, 20);
            claim.append(tx.signing_hash.bytes, 32);
            if (!frame.data.empty() || !tx.claims.contains(0x81a1_address, claim) ||
                world.approve_frame(
                    tx.sender, target, frame.flags & 3, tx.max_cost, msg.state_gas) != EVMC_SUCCESS)
                return halt;
            return {1, limit - static_cast<uint64_t>(msg.gas),
                frame.state_gas_limit - static_cast<uint64_t>(msg.state_gas)};
        }
    }
    if (!is_zero(frame.value) && !host.account_exists(target))
    {
        if (msg.state_gas < NEW_ACCOUNT_STATE_GAS)
            return halt;
        msg.state_gas -= NEW_ACCOUNT_STATE_GAS;
    }
    if (const auto delegate = get_delegate_address(host, target))
    {
        msg.flags |= EVMC_DELEGATED;
        msg.code_address = *delegate;
        msg.gas -= charge(*delegate);
        if (msg.gas < 0)
            return halt;
    }
    context.frame = &tx;
    const auto result = host.call(msg);
    context.frame = nullptr;
    const auto used = limit - static_cast<uint64_t>(result.gas_left);
    if (result.status_code != EVMC_SUCCESS)
        return {0, used, 0};
    refund += result.gas_refund;
    return {1, used, frame.state_gas_limit - static_cast<uint64_t>(result.state_gas.left)};
}
}  // namespace

std::optional<FrameOutcome> transition_frame_transaction(FrameProfile profile,
    const StateView& initial, const BlockInfo& block, const BlockHashes& hashes,
    FrameCapacity capacity, VM& vm, VMContext& context, bytes_view raw, const VerifySphincs& verify,
    bool verify_only_approval)
{
    if (context.frame != nullptr)
        return {};
    State world{initial};
    std::optional<FrameFees> fees;
    const auto admit = [&](const FrameProofs& envelope) {
        if (envelope.chain_id != block.chain_id)
            return false;
        for (const auto& f : envelope.frames)
            if (verify_only_approval && (f.flags & 3) != 0 && f.mode != FrameMode::verify)
                return false;
        const auto& limits = envelope.budget;
        if (std::max(limits.execution_limit, limits.calldata_floor) > capacity.execution ||
            limits.state_limit > std::min(capacity.state, uint64_t{INT64_MAX}) ||
            limits.blob_count * GAS_PER_BLOB > capacity.blob)
            return false;
        fees = limits.fees(block);
        return fees && world.get(envelope.sender).nonce == envelope.nonce;
    };
    const auto contract = [&](const FrameInfo& frame, bytes_view input) {
        // Proof calls have independent access sets. Nothing they warm or
        // touch is inherited by another verifier or the transaction body.
        State isolated{initial};
        const auto code = isolated.get_code(frame.target);
        constexpr auto cold = instr::COLD_ACCOUNT_ACCESS_AMSTERDAM;
        if (is_precompile(rev, frame.target) || code.empty() || is_code_delegated(code) ||
            frame.execution_gas_limit < cold)
            return false;
        const Transaction proof_tx{};
        Host host{rev, vm, context, isolated, block, hashes, proof_tx};
        const VerifiedClaims empty{ClaimEncoding::fixed};
        const FrameContext pure{.claims = empty,
            .frames = {},
            .signing_hash_extension = {},
            .proof_precompile = is_precompile};
        evmc_message msg{};
        msg.flags = EVMC_STATIC;
        msg.sender = entry;
        msg.recipient = msg.code_address = frame.target;
        msg.input_data = input.data();
        msg.input_size = input.size();
        msg.gas = static_cast<int64_t>(frame.execution_gas_limit) - cold;
        context.frame = &pure;
        const auto result = host.call(msg);
        context.frame = nullptr;
        return result.status_code == EVMC_SUCCESS;
    };
    auto decoded = resolve_frame_proofs(profile, raw, verify, admit, contract);
    if (!decoded)
        return {};
    const auto& budget = decoded->budget;
    const auto sender = decoded->sender;
    auto& frames = decoded->frames;
    world.track_frames(frames);

    Transaction tx{};
    tx.max_gas_price = fees->gas_price;
    tx.max_priority_gas_price = fees->gas_price - block.base_fee;
    tx.blob_hashes = std::move(decoded->blob_hashes);
    FrameContext scope{.claims = decoded->claims,
        .nonce = intx::be::store<bytes32>(uint256{decoded->nonce}),
        .sender = sender,
        .max_priority_fee_per_gas = intx::be::store<bytes32>(budget.priority_fee_per_gas),
        .max_fee = intx::be::store<bytes32>(budget.max_fee),
        .blob_count = budget.blob_count,
        .signing_hash = intx::be::store<bytes32>(
            intx::be::load<uint256>(std::span<const uint8_t, 40>{decoded->digest}.first<32>())),
        .frames = frames,
        .signing_hash_extension = profile != FrameProfile::wide ?
                                      std::nullopt :
                                      std::optional{intx::be::load<uint64_t>(
                                          std::span<const uint8_t, 40>{decoded->digest}.last<8>())},
        .verify_only_approval = verify_only_approval,
        .approval_host = &world,
        .max_cost = intx::be::store<bytes32>(fees->escrow)};
    world.get(sender).access_status = EVMC_ACCESS_WARM;
    world.get(block.coinbase).access_status = EVMC_ACCESS_WARM;
    FrameOutcome out{};
    out.logs.resize(frames.size());
    struct Batch
    {
        size_t start;
        size_t checkpoint;
        int64_t refund;
    };
    std::optional<Batch> batch;
    int64_t refund = 0;
    bool skip = false;
    for (size_t i = 0; i < frames.size(); ++i)
    {
        auto& f = frames[i];
        const bool continues = (f.flags & 4) != 0;
        if (skip)
        {
            f.receipt = FrameReceipt{2, 0, 0};
            skip = continues;
            continue;
        }
        if (f.mode == FrameMode::proof)
        {
            f.receipt = FrameReceipt{1, f.execution_gas_limit, 0};
            continue;
        }
        if (f.mode == FrameMode::sender && !world.sender_approved())
            return {};
        scope.frame_index = i;
        tx.sender = f.mode == FrameMode::sender ? sender : entry;
        world.clear_frame_transient_storage();
        const auto start = world.checkpoint();
        if (continues && !batch)
            batch = Batch{i, start, refund};
        Host host{rev, vm, context, world, block, hashes, tx};
        f.receipt = run_frame(world, host, context, scope, refund);
        if (f.receipt->status == 0)
        {
            if (f.mode == FrameMode::verify)
                return {};
            world.rollback(batch ? batch->checkpoint : start);
            if (batch)
            {
                refund = batch->refund;
                for (auto j = batch->start; j <= i; ++j)
                {
                    frames[j].receipt->state_gas_used = 0;
                    out.logs[j].clear();
                }
                skip = continues;
                batch.reset();
            }
        }
        else
            out.logs[i] = host.take_logs();
        if (!continues)
            batch.reset();
    }
    if (!world.payer() || refund < 0)
        return {};
    uint256 execution = 0;
    uint256 state = 0;
    for (const auto& f : frames)
    {
        out.receipts.push_back(*f.receipt);
        execution += f.receipt->execution_gas_used;
        state += f.receipt->state_gas_used;
    }
    const auto settled = budget.settle(block, execution, state, static_cast<uint64_t>(refund));
    if (!settled || !world.settle_frame(block.coinbase, *settled))
        return {};
    out.payer = *world.payer();
    out.settlement = *settled;
    out.diff = world.build_diff(rev);
    return out;
}
}  // namespace evmone::state
