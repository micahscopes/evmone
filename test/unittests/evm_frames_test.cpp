// evmone: Fast Ethereum Virtual Machine implementation
// SPDX-License-Identifier: Apache-2.0

#include "evm_fixture.hpp"
#include <evmone/constants.hpp>
#include <evmone/frames.hpp>
#include <test/state/block.hpp>
#include <test/state/frame_proofs.hpp>
#include <test/state/frame_transition.hpp>
#include <test/state/host.hpp>
#include <test/state/state.hpp>
#include <test/utils/mpt_hash.hpp>
#include <test/utils/rlp.hpp>
#include <test/utils/statetest.hpp>
#include <test/utils/test_state.hpp>
#include <cstdlib>
#include <fstream>

using namespace evmc::literals;
using namespace evmone;
using namespace evmone::test;

TEST_P(evm, frame_claim_encodings)
{
    rev = Revision::AMSTERDAM;
    const std::array frames{FrameInfo{}};
    const auto verifier = 0x81a1_address;
    const auto signing_hash = 0x5a_bytes32;
    VerifiedClaims fixed{ClaimEncoding::fixed};
    const auto fixed_claim = intx::be::store<evmc_bytes32>(intx::uint256{0x12});
    bytes claim{fixed_claim.bytes, sizeof(fixed_claim)};
    claim.append(signing_hash.bytes, sizeof(signing_hash));
    ASSERT_TRUE(fixed.insert(verifier, claim));

    const auto legacy =
        bytecode{8} + OP_TXPARAM + bytecode{0x12} + bytecode{verifier} + OP_HASCLAIM + ret_top();
    execute(legacy);
    EXPECT_STATUS(EVMC_UNDEFINED_INSTRUCTION);

    msg.gas = 1000;
    const FrameContext fixed_frame{.claims = fixed, .signing_hash = signing_hash, .frames = frames};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, legacy, fixed_frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);

    VerifiedClaims variable{ClaimEncoding::variable};
    EXPECT_FALSE(variable.insert(verifier, claim));
    claim.insert(0, {32, 32});
    auto zero_key = claim;
    zero_key[33] = 0;  // The nonzero message must not count toward the key.
    EXPECT_FALSE(variable.insert(verifier, zero_key));
    ASSERT_TRUE(variable.insert(verifier, claim));
    const FrameContext variable_frame{
        .claims = variable, .signing_hash = signing_hash, .frames = frames};
    msg.input_data = claim.data();
    msg.input_size = claim.size();

    const auto lookup =
        calldatacopy(0, 0, 66) + bytecode{66} + bytecode{0} + bytecode{verifier} + OP_HASCLAIM;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, lookup + ret_top(), variable_frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);

    const auto miss = bytecode{66} + bytecode{0} + bytecode{verifier} + OP_HASCLAIM;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, miss, variable_frame);
    EXPECT_EQ(result.gas_left, 1000 - (9 + 3 + 9 + 9));

    const auto oversized =
        bytecode{131} + push(~intx::uint256{0}) + bytecode{verifier} + OP_HASCLAIM;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, oversized, variable_frame);
    EXPECT_EQ(result.gas_left, 1000 - (9 + 3));

    for (const auto selector : {0x05, 0x10, 0x108})
    {
        result = execute_frame(vm, *vm_ctx, host, rev, msg,
            bytecode{static_cast<uint64_t>(selector)} + OP_TXPARAM, variable_frame);
        EXPECT_STATUS(EVMC_FAILURE);
    }

    execute(legacy);
    EXPECT_STATUS(EVMC_UNDEFINED_INSTRUCTION);
}

TEST_P(evm, frame_wide_signing_hash)
{
    rev = Revision::AMSTERDAM;
    const std::array frames{FrameInfo{}};
    msg.gas = 1000;
    const auto hash = 0x3cde9d5eea3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fd_bytes32;
    constexpr auto extension = uint64_t{0xfcc48bb28249abbe};

    // Resolved leanSPHINCS claim from ethereum/EIPs#12932 at
    // ee55b43689c992616afdf5c4f83bf369ebd63d88.
    const auto claim = evmc::from_hex(
        "28287738fcd7f59fb18e3bbc9fd651c118d08f24fa60061fe4e5792cf79cf3fd4b17397b1206a7a180c2"
        "3cde9d5eea3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fdfcc48bb28249abbe")
                           .value();
    VerifiedClaims variable{ClaimEncoding::variable};
    ASSERT_TRUE(variable.insert(0x81a3_address, claim));

    // solc 0.8.33, optimized Yul. Copy the two lengths and key, write the overlapping
    // TXPARAM(8) and TXPARAM(16) words at 42 and 50, then return HASCLAIM(0x81a3, 0, 82).
    const auto code = bytecode{"602a5f80376008b0602a526010b060325260525f6181a3b45f5260205ff3"};
    msg.input_data = claim.data();
    msg.input_size = 42;
    FrameContext frame{.claims = variable, .signing_hash = hash, .frames = frames};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_FAILURE);

    frame.signing_hash_extension = extension;
    // 44 for stack operations and stores, 9 for copying, 9 for memory growth,
    // 4 for the two selectors and 12 for the 82-byte lookup.
    msg.gas = 78;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);
    EXPECT_EQ(result.gas_left, 0);

    msg.gas = 77;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_OUT_OF_GAS);

    msg.gas = 78;
    frame.signing_hash_extension = extension ^ 1;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(0);

    const VerifiedClaims fixed{ClaimEncoding::fixed};
    const FrameContext invalid{
        .claims = fixed, .frames = frames, .signing_hash_extension = extension};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, {}, invalid);
    EXPECT_STATUS(EVMC_ARGUMENT_OUT_OF_RANGE);
}

TEST_P(evm, frame_data_and_receipts)
{
    rev = Revision::AMSTERDAM;
    msg.gas = 1000;
    const VerifiedClaims claims{ClaimEncoding::fixed};
    const auto input = evmc::from_hex("010203").value();
    const std::array frames{
        FrameInfo{
            .mode = FrameMode::proof, .proof_data_size = 130, .receipt = FrameReceipt{1, 42, 0}},
        FrameInfo{.mode = FrameMode::verify, .data = input},
    };
    const FrameContext frame{.claims = claims, .frames = frames, .frame_index = 1};
    const auto run = [&](const bytecode& code) {
        result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    };

    run(bytecode{4} + bytecode{0} + OP_FRAMEPARAM + ret_top());
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(130);
    run(bytecode{0x0a} + bytecode{0} + OP_FRAMEPARAM + ret_top());
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(42);
    run(bytecode{0x0a} + bytecode{1} + OP_FRAMEPARAM);
    EXPECT_STATUS(EVMC_FAILURE);

    run(bytecode{1} + bytecode{1} + OP_FRAMEDATALOAD + ret_top());
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(intx::uint256{0x0203} << 240);
    run(bytecode{1} + bytecode{32} + bytecode{1} + bytecode{0} + OP_FRAMEDATACOPY + ret(0, 32));
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(intx::uint256{0x0203} << 240);

    run(bytecode{0} + bytecode{0} + OP_FRAMEDATALOAD);
    EXPECT_STATUS(EVMC_FAILURE);
    run(bytecode{0} + bytecode{0} + bytecode{0} + bytecode{0} + OP_FRAMEDATACOPY);
    EXPECT_STATUS(EVMC_FAILURE);
    run(push(intx::uint256{1} << 64) + bytecode{0} + OP_FRAMEDATALOAD);
    EXPECT_STATUS(EVMC_FAILURE);
}

TEST_P(evm, frame_compiled_claim_queries)
{
    rev = Revision::AMSTERDAM;
    const std::array frames{FrameInfo{}};
    msg.gas = 1000;
    // Sonatina fae1e95a, variable_claim_query.sntn at -O2. The verifier word precedes the claim.
    const auto sonatina = bytecode{
        "60606040523660208110156015575f5f5260205ff35b6020900380602060603760605f35b45f52"
        "60205ff3"};
    // FEVM native/conformance/claims, Classic and Core Solidity fallback runtimes.
    const auto classic = bytecode{
        "608060405260203610156010575f5ffd5b36601f190160828111156021575f5ffd5b6082602060"
        "80378060805f35b45f5260205ff3"};
    const auto core_query = bytecode{
        "60a060405261012060405261012060405260405160a0810180821115603257634e487b7160e01b"
        "5f52604160045260245ffd5b60405260203610156042575b5f5ffd5b6020360360828111603e57"
        "80602083375f35919091b45f5260205ff3"};
    // Both resolved claims from the mixed-signature fixture (ethereum/EIPs#12932).
    const auto first = evmc::from_hex(
        "20200000000000000000000000007e5f4552091a69125d5dfcb7b8c2659029395bdf3cde9d5eea"
        "3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fd")
                           .value();
    const auto second = evmc::from_hex(
        "28287738fcd7f59fb18e3bbc9fd651c118d08f24fa60061fe4e5792cf79cf3fd4b17397b1206a7"
        "a180c23cde9d5eea3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fdfcc48bb2"
        "8249abbe")
                            .value();
    VerifiedClaims claims{ClaimEncoding::variable};
    ASSERT_TRUE(claims.insert(0x81a1_address, first));
    ASSERT_TRUE(claims.insert(0x81a3_address, second));
    const FrameContext frame{.claims = claims, .frames = frames};

    const auto check = [&](const bytecode& code, uint8_t id, const bytes& claim) {
        bytes input(32, 0);
        input[30] = 0x81;
        input[31] = id;
        input.append(claim);
        msg.input_data = input.data();
        msg.input_size = input.size();
        result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
        EXPECT_STATUS(EVMC_SUCCESS);
        EXPECT_OUTPUT_INT(1);

        input.back() ^= 1;
        result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
        EXPECT_STATUS(EVMC_SUCCESS);
        EXPECT_OUTPUT_INT(0);

        input.back() ^= 1;
        input[11] = 1;  // A verifier word with bit 160 set must not alias the address.
        result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
        EXPECT_STATUS(EVMC_SUCCESS);
        EXPECT_OUTPUT_INT(0);
    };
    for (const auto* code : {&sonatina, &classic, &core_query})
    {
        check(*code, 0xa1, first);
        check(*code, 0xa3, second);
    }

    // Fe MixedClaim.run() reconstructs the first claim using TXPARAM(8).
    const auto account = bytecode{
        "6060604052600436106025575f3560e01c63c04062268114601e576025565b5034156029575b5f5f"
        "fd5b60206060536020606153737e5f4552091a69125d5dfcb7b8c2659029395bdf6062526008b060"
        "8252604260606181a1b41560635760016065565b5f5b5f5260205ff3"};
    const auto selector = evmc::from_hex("c0406226").value();
    msg.input_data = selector.data();
    msg.input_size = selector.size();
    auto context = frame;
    context.signing_hash =
        0x3cde9d5eea3a052b4ad849a32c94c9f169778df2d0a101e232716b49d662d2fd_bytes32;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, account, context);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);
    context.signing_hash.bytes[31] ^= 1;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, account, context);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(0);
}

TEST_P(evm, frame_create_deposit)
{
    rev = Revision::AMSTERDAM;
    const auto sender = 0x1111_address;
    const auto code = bytecode{"6360015ff35f526004601c5ff0155f5260205ff3"};
    const auto run = [&](bool framed, int64_t budget) {
        TestState initial;
        initial[sender].nonce = 1;
        state::State world{initial};
        state::BlockInfo block{};
        TestBlockHashes hashes;
        state::Transaction tx{};
        tx.sender = sender;
        state::Host real_host{rev, vm, *vm_ctx, world, block, hashes, tx};
        const std::array frames{FrameInfo{.target = sender}};
        const VerifiedClaims claims{ClaimEncoding::fixed};
        const FrameContext frame{.claims = claims, .sender = sender, .frames = frames};
        msg = {};
        msg.recipient = sender;
        msg.code_address = sender;
        msg.gas = 1000000;
        msg.state_gas = budget;
        result = framed ? execute_frame(vm, *vm_ctx, real_host, rev, msg, code, frame) :
                          evmone::execute(vm, *vm_ctx, real_host, rev, msg, code);
    };
    // CREATE returns a one-byte runtime. Report whether the child failed.
    constexpr auto exact = NEW_ACCOUNT_STATE_GAS + COST_PER_STATE_BYTE;
    run(true, exact - 1);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(1);
    EXPECT_EQ(result.state_gas.left, exact - 1);
    run(true, exact);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(0);
    EXPECT_EQ(result.state_gas.left, 0);
    run(false, exact - 1);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(0);
    EXPECT_EQ(result.state_gas.spilled, 1);
}

TEST_P(evm, frame_state_budget)
{
    rev = Revision::AMSTERDAM;
    const std::array frames{FrameInfo{}};
    const VerifiedClaims claims{ClaimEncoding::fixed};
    const FrameContext context{.claims = claims, .frames = frames};
    msg.gas = 1000000;
    msg.state_gas = STORAGE_SET_STATE_GAS - 1;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, sstore(0, 1), context);
    EXPECT_STATUS(EVMC_OUT_OF_GAS);

    msg.state_gas = STORAGE_SET_STATE_GAS;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, sstore(1, 1), context);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_EQ(result.state_gas.left, 0);
    EXPECT_EQ(result.state_gas.spilled, 0);
}

TEST_P(evm, frame_approval_scope)
{
    const VerifiedClaims claims{ClaimEncoding::variable};
    std::array frames{FrameInfo{.mode = FrameMode::verify, .flags = 3},
        FrameInfo{.mode = FrameMode::sender, .flags = 1}};
    FrameContext frame{.claims = claims, .frames = frames, .signing_hash_extension = 1};
    msg.gas = 1000;
    const auto run = [&](Revision revision) {
        return execute_frame(vm, *vm_ctx, host, revision, msg, {}, frame).status_code;
    };
    EXPECT_EQ(run(Revision::OSAKA), EVMC_ARGUMENT_OUT_OF_RANGE);
    EXPECT_EQ(run(Revision::AMSTERDAM), EVMC_SUCCESS);
    frame.verify_only_approval = true;
    // Even an invalid later frame prevents execution of the first.
    EXPECT_EQ(run(Revision::AMSTERDAM), EVMC_ARGUMENT_OUT_OF_RANGE);
    frames[1].flags = 0;
    EXPECT_EQ(run(Revision::AMSTERDAM), EVMC_SUCCESS);
    frames[1].flags = 4;
    EXPECT_EQ(run(Revision::AMSTERDAM), EVMC_ARGUMENT_OUT_OF_RANGE);
    frames[1] = FrameInfo{.mode = FrameMode::proof};
    EXPECT_EQ(run(Revision::AMSTERDAM), EVMC_ARGUMENT_OUT_OF_RANGE);
}

TEST_P(evm, frame_approve_journals_payment)
{
    rev = Revision::AMSTERDAM;
    const auto sender = 0x1111_address;
    TestState initial;
    initial[sender].balance = 100;
    state::State world{initial};
    const VerifiedClaims claims{ClaimEncoding::fixed};
    const std::array frames{FrameInfo{.target = sender, .mode = FrameMode::verify, .flags = 3}};
    FrameContext frame{.claims = claims,
        .sender = sender,
        .frames = frames,
        .approval_host = &world,
        .max_cost = 0x65_bytes32};
    // Return one word and stop before INVALID.
    const auto code = bytecode{"602a5f52600360205faafe"};
    execute(code);
    EXPECT_STATUS(EVMC_UNDEFINED_INSTRUCTION);
    msg.gas = 1000;
    msg.recipient = sender;
    const auto checkpoint = world.checkpoint();
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_REVERT);
    EXPECT_GT(result.gas_left, 0);
    EXPECT_EQ(result.output_size, 0);
    EXPECT_FALSE(world.sender_approved());
    EXPECT_FALSE(world.payer());
    EXPECT_EQ(world.get(sender).nonce, 0);
    EXPECT_EQ(world.get(sender).balance, 100);

    frame.max_cost = 0x40_bytes32;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_OUTPUT_INT(42);
    EXPECT_TRUE(world.sender_approved());
    EXPECT_EQ(world.payer(), sender);
    EXPECT_EQ(world.get(sender).nonce, 1);
    EXPECT_EQ(world.get(sender).balance, 36);

    result = execute_frame(vm, *vm_ctx, host, rev, msg, code, frame);
    EXPECT_STATUS(EVMC_REVERT);
    EXPECT_EQ(world.get(sender).nonce, 1);
    EXPECT_EQ(world.get(sender).balance, 36);
    world.rollback(checkpoint);
    EXPECT_FALSE(world.sender_approved());
    EXPECT_FALSE(world.payer());
    EXPECT_EQ(world.get(sender).nonce, 0);
    EXPECT_EQ(world.get(sender).balance, 100);
}

TEST_P(evm, frame_approve_sponsored_sender)
{
    rev = Revision::AMSTERDAM;
    const auto sender = 0x1111_address;
    const auto sponsor = 0x2222_address;
    TestState initial;
    initial[sponsor].balance = 100;
    state::State world{initial};
    const VerifiedClaims claims{ClaimEncoding::fixed};
    const std::array frames{FrameInfo{.target = sender, .mode = FrameMode::verify, .flags = 2},
        FrameInfo{.target = sponsor, .mode = FrameMode::verify, .flags = 1}};
    FrameContext frame{.claims = claims,
        .sender = sender,
        .frames = frames,
        .verify_only_approval = true,
        .approval_host = &world,
        .max_cost = 0x40_bytes32};
    msg.gas = 100;
    msg.recipient = sender;
    const auto pay = bytecode{"60015f5faa"};
    result = execute_frame(vm, *vm_ctx, host, rev, msg, pay, frame);
    EXPECT_STATUS(EVMC_REVERT);
    result = execute_frame(vm, *vm_ctx, host, rev, msg, bytecode{"60025f5faa"}, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_EQ(result.gas_left, 93);
    frame.frame_index = 1;
    msg.recipient = sponsor;
    msg.state_gas = NEW_ACCOUNT_STATE_GAS - 1;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, pay, frame);
    EXPECT_STATUS(EVMC_OUT_OF_GAS);
    EXPECT_FALSE(world.payer());
    EXPECT_TRUE(world.get(sender).nonexistent);
    EXPECT_EQ(world.get(sponsor).balance, 100);
    msg.state_gas = NEW_ACCOUNT_STATE_GAS;
    result = execute_frame(vm, *vm_ctx, host, rev, msg, pay, frame);
    EXPECT_STATUS(EVMC_SUCCESS);
    EXPECT_EQ(result.state_gas.left, 0);
    EXPECT_EQ(world.payer(), sponsor);
    EXPECT_EQ(world.get(sender).nonce, 1);
    EXPECT_EQ(world.get(sponsor).balance, 36);
}

// Input generated by hevm tools/frame-sphincs-vectors at 5a0d60bb from
// ethereum/lean-sphincs 27c690a. Run the same runtime and ABI calls on each VM.
TEST_P(evm, frame_sphincs)
{
    const auto path = std::getenv("EVMONE_SPHINCS_VECTORS");
    if (path == nullptr)
        GTEST_SKIP() << "Set EVMONE_SPHINCS_VECTORS to the pinned verifier corpus";
    std::ifstream corpus{path};
    std::string runtime;
    ASSERT_TRUE(corpus >> runtime);
    const bytecode code{evmc::from_hex(runtime).value()};
    rev = Revision::CANCUN;
    size_t valid = 0;
    size_t invalid = 0;
    std::string label;
    while (corpus >> label)
    {
        SCOPED_TRACE(label);
        unsigned expected = 0;
        std::string calldata;
        ASSERT_TRUE(corpus >> expected >> calldata);
        ASSERT_LE(expected, 1u);
        auto input = evmc::from_hex(calldata).value();
        ASSERT_EQ(input.size(), 6980u);
        execute(30000000, code, input);
        EXPECT_STATUS(EVMC_SUCCESS);
        EXPECT_OUTPUT_INT(expected);
        if (expected == 0)
        {
            ++invalid;
            continue;
        }
        ++valid;

        const auto flip = [&](size_t pos, size_t bit) {
            SCOPED_TRACE(pos);
            SCOPED_TRACE(bit);
            const auto mask = static_cast<uint8_t>(1u << bit);
            input[pos] ^= mask;
            execute(30000000, code, input);
            EXPECT_STATUS(EVMC_SUCCESS);
            EXPECT_OUTPUT_INT(0);
            input[pos] ^= mask;
        };
        for (size_t i = 0; i < 1024; ++i)
            flip(4 + i / 8, i % 8);
        for (size_t i = 0; i < 6772; ++i)
            flip(196 + i, i % 8);
        for (const auto counter : {3760u, 4664u, 5568u})
            for (size_t i = 0; i < 32; ++i)
                flip(196 + counter + i / 8, i % 8);
    }
    ASSERT_TRUE(corpus.eof());
    EXPECT_EQ(valid, 10u);
    EXPECT_EQ(invalid, 27u);
}

TEST(frame_static, execution_specs)
{
    const auto path = std::getenv("EVMONE_TRANSACTION_VECTORS");
    if (!path)
        GTEST_SKIP()
            << "Set EVMONE_TRANSACTION_VECTORS to the hevm frame-transaction-vectors output";
    std::ifstream fixtures{path};
    std::string id, raw, expected, sender, intrinsic, hash;
    size_t count = 0, accepted = 0;
    while (fixtures >> id >> raw >> expected >> sender >> intrinsic >> hash)
    {
        SCOPED_TRACE(id);
        ++count;
        const auto tx = evmc::from_hex(raw).value();
        const auto result = state::validate_frame_transaction(tx, ClaimEncoding::fixed);
        EXPECT_EQ(result.has_value(), expected == "valid");
        if (!result)
            continue;
        ++accepted;
        EXPECT_EQ(evmc::hex(bytes_view{result->sender.bytes, 20}), sender);
        EXPECT_EQ(evmc::hex(bytes_view{result->transaction_hash.bytes, 32}), hash);
        EXPECT_EQ(result->budget.intrinsic, intx::from_string<intx::uint256>("0x" + intrinsic));
    }
    EXPECT_EQ(count, 78u);
    EXPECT_EQ(accepted, 22u);
}

TEST(frame_budget, execution_specs)
{
    const auto path = std::getenv("EVMONE_FEE_VECTORS");
    if (path == nullptr)
        GTEST_SKIP() << "Set EVMONE_FEE_VECTORS to the hevm frame-fee-vectors output";
    std::ifstream fixtures{path};
    std::string file, action, raw, base, blob, cost, price, used, reward, before, after;
    size_t count = 0;
    while (fixtures >> file >> action >> raw >> base >> blob)
    {
        const auto tx = evmc::from_hex(raw).value();
        const auto budget = state::frame_budget(tx, ClaimEncoding::fixed);
        ASSERT_TRUE(budget);
        SCOPED_TRACE(file);
        ++count;
        if (file == "tip_products_beyond_256_bits.json")
            EXPECT_FALSE(state::frame_budget(tx, ClaimEncoding::variable));
        state::BlockInfo block{};
        block.base_fee = std::stoull(base, nullptr, 16);
        block.blob_base_fee = std::stoull(blob, nullptr, 16);
        const auto fees = budget->fees(block);
        if (action == "short")
        {
            EXPECT_FALSE(fees);
            continue;
        }
        ASSERT_TRUE(fees);
        if (action == "funded")
            continue;  // Execution fails later in this case.
        ASSERT_EQ(action, "settle");
        ASSERT_TRUE(fixtures >> cost >> price >> used >> reward >> before >> after);
        if (cost != "-")
            EXPECT_EQ(fees->escrow, intx::from_string<intx::uint256>("0x" + cost));
        if (price != "-")
            EXPECT_EQ(fees->gas_price, intx::from_string<intx::uint256>("0x" + price));
        const auto value = [](const std::string& s) {
            return intx::from_string<intx::uint256>("0x" + s);
        };
        intx::uint256 execution = 0;
        intx::uint256 state_used = 0;
        for (int i = 0; i < 3; ++i)
        {
            std::string e, s;
            ASSERT_TRUE(fixtures >> e >> s);
            execution += value(e);
            state_used += value(s);
        }
        const auto settlement = budget->settle(block, execution, state_used, 0);
        ASSERT_TRUE(settlement);
        EXPECT_EQ(settlement->gas_used, value(used));
        EXPECT_EQ(settlement->priority_fee, value(reward));
        // Use the fixture balances and receipt charges, with explicit payment approval.
        const auto sender = 0x1111_address;
        TestState initial;
        initial[sender].balance = value(before);
        state::State world{initial};
        int64_t gas = 0;
        ASSERT_EQ(world.approve_frame(
                      sender, sender, 3, intx::be::store<evmc::bytes32>(fees->escrow), gas),
            EVMC_SUCCESS);
        ASSERT_TRUE(world.settle_frame(block.coinbase, *settlement));
        EXPECT_EQ(world.get(sender).balance, value(after));
        EXPECT_EQ(world.get(block.coinbase).balance, value(reward));
        EXPECT_FALSE(world.settle_frame(block.coinbase, *settlement));
        EXPECT_EQ(
            settlement->burned + settlement->priority_fee + settlement->payer_refund, fees->escrow);
    }
    EXPECT_EQ(count, 28u);
}

TEST(frame_budget, journal)
{
    const auto sender = 0x1111_address;
    const auto payer = 0x2222_address;
    const auto coinbase = 0x3333_address;
    TestState initial;
    initial[sender].nonce = 1;
    initial[payer].balance = 100;
    initial[coinbase].balance = ~intx::uint256{0};
    state::State world{initial};
    const state::FrameSettlement split{10, 10, 0, 20, 30, 14};
    const auto start = world.checkpoint();
    EXPECT_FALSE(world.settle_frame(coinbase, split));
    int64_t gas = 0;
    EXPECT_EQ(world.approve_frame(sender, payer, 3, 0x40_bytes32, gas), EVMC_REVERT);
    EXPECT_EQ(world.approve_frame(sender, sender, 0, 0x40_bytes32, gas), EVMC_REVERT);
    ASSERT_EQ(world.approve_frame(sender, sender, 2, 0x40_bytes32, gas), EVMC_SUCCESS);
    ASSERT_EQ(world.approve_frame(sender, payer, 1, 0x40_bytes32, gas), EVMC_SUCCESS);
    const auto paid = world.checkpoint();
    auto wrong = split;
    ++wrong.payer_refund;
    EXPECT_FALSE(world.settle_frame(payer, wrong));
    EXPECT_FALSE(world.settle_frame(coinbase, split));
    EXPECT_EQ(world.get(payer).balance, 36);
    ASSERT_TRUE(world.settle_frame(payer, split));
    EXPECT_EQ(world.get(payer).balance, 80);
    EXPECT_FALSE(world.settle_frame(payer, split));
    world.rollback(paid);
    ASSERT_TRUE(world.settle_frame(0x4444_address, split));
    EXPECT_EQ(world.get(0x4444_address).balance, 30);
    world.rollback(start);
    EXPECT_TRUE(world.get(0x4444_address).nonexistent);
    EXPECT_EQ(world.get(payer).balance, 100);
    EXPECT_EQ(world.get(sender).nonce, 1);
    EXPECT_FALSE(world.payer());
}

TEST(frame_budget, settlement)
{
    using intx::uint256;
    state::BlockInfo block{};
    block.base_fee = 2;
    state::FrameBudget budget{100, 10, 100, 1000, 3, 0, 5};
    const auto result = budget.settle(block, 75, 20, 90).value();
    EXPECT_EQ(result.gas_used, uint256{80});
    EXPECT_EQ(result.block_execution_gas, uint256{80});
    EXPECT_EQ(result.priority_fee, uint256{240});
    EXPECT_EQ(result.payer_refund, uint256{600});
    EXPECT_EQ(budget.settle(block, 0, 100, 99).value().gas_used, uint256{110});
    EXPECT_FALSE(budget.settle(block, 96, 0, 0));
    EXPECT_FALSE(budget.settle(block, 0, 101, 0));
}

TEST(frame_budget, escrow)
{
    using intx::uint256;
    state::BlockInfo block{};
    block.base_fee = 2;
    state::FrameBudget budget{100, 90, 5, 1000, 3, 0};
    EXPECT_EQ(budget.fees(block).value().escrow, uint256{525});
    budget.priority_fee_per_gas = ~uint256{0};
    EXPECT_EQ(budget.fees(block).value().escrow, uint256{1000});
    budget.max_fee = 209;
    EXPECT_FALSE(budget.fees(block));
    budget.max_fee = 210;
    EXPECT_EQ(budget.fees(block).value().escrow, uint256{210});
    budget.blob_count = 1;
    EXPECT_FALSE(budget.fees(block));
    block.blob_base_fee = 1;
    EXPECT_FALSE(budget.fees(block));
    budget.max_fee = 1000000;
    budget.priority_fee_per_gas = 0;
    EXPECT_EQ(budget.fees(block).value().escrow, uint256{131282});
}

TEST(frame_signing, wide_vectors)
{
    const auto path = std::getenv("EVMONE_WIDE_VECTORS");
    if (path == nullptr)
        GTEST_SKIP() << "Set EVMONE_WIDE_VECTORS to the hevm frame-wide-vectors output";
    std::ifstream fixtures{path};
    std::string name, raw, expected;
    size_t count = 0;
    while (fixtures >> name >> raw >> expected)
    {
        const auto digest = evmone::state::wide_signing_hash(evmc::from_hex(raw).value());
        ASSERT_TRUE(digest) << name;
        EXPECT_EQ(evmc::hex(bytes_view{digest->data(), digest->size()}), expected) << name;
        ++count;
    }
    EXPECT_EQ(count, 18u);
}

TEST_P(evm, frame_schedule)
{
    const auto sender = 0x1111_address;
    const auto writer = 0x2222_address;
    const auto failing = 0x3333_address;
    const auto skipped = 0x4444_address;
    const auto frame = [](uint64_t mode, uint64_t flags, address target) {
        return rlp::internal::wrap_list(rlp::encode(mode) + rlp::encode(flags) +
                                        rlp::encode(bytes_view{target.bytes, 20}) +
                                        rlp::encode_tuple(uint64_t{50000}, uint64_t{0}) +
                                        rlp::encode(uint64_t{0}) + rlp::encode(bytes_view{}));
    };
    const auto envelope = [&](const bytes& frames) {
        return bytes{6} +
               rlp::internal::wrap_list(
                   rlp::encode(uint64_t{1}) + bytes{0xc0, 0x80} +
                   rlp::encode(bytes_view{sender.bytes, 20}) + rlp::internal::wrap_list(frames) +
                   rlp::encode_tuple(uint64_t{1000000}, uint64_t{1}) + bytes{0xc0});
    };
    TestState initial;
    initial[sender].balance = 1000000;
    initial[sender].code = bytecode{"60035f5faa"};
    initial[writer].code = bytecode{"5f5fa000"};  // LOG0
    initial[failing].code = bytecode{"5f5ffd"};
    initial[skipped].code = bytecode{"fe"};
    state::BlockInfo block{};
    block.gas_limit = 1000000;
    TestBlockHashes hashes;
    const auto run = [&](const bytes& frames, bool restricted = false) {
        return state::transition_frame_transaction(state::FrameProfile::wide, initial, block,
            hashes, {1000000, 0, 0}, vm, *vm_ctx, envelope(frames), {}, restricted);
    };
    const auto approve = frame(1, 3, sender);
    const auto normal = frame(2, 0, writer);
    EXPECT_FALSE(run(normal + approve));
    EXPECT_FALSE(run(frame(0, 3, sender), true));
    ASSERT_TRUE(run(frame(0, 3, sender)));
    const auto result_tx = run(
        approve + frame(0, 4, writer) + frame(0, 4, failing) + frame(0, 0, skipped) + normal, true);
    ASSERT_TRUE(result_tx);
    ASSERT_EQ(result_tx->receipts.size(), 5u);
    EXPECT_EQ(result_tx->receipts[1].status, 1);
    EXPECT_EQ(result_tx->receipts[2].status, 0);
    EXPECT_EQ(result_tx->receipts[3].status, 2);
    EXPECT_EQ(result_tx->receipts[3].execution_gas_used, 0);
    EXPECT_EQ(result_tx->receipts[4].status, 1);
    EXPECT_EQ(result_tx->receipts[1].execution_gas_used, result_tx->receipts[4].execution_gas_used);
    EXPECT_TRUE(result_tx->logs[1].empty());
    EXPECT_EQ(result_tx->logs[4].size(), 1u);
    // A later VERIFY failure invalidates even an already approved transaction.
    EXPECT_FALSE(run(approve + normal + frame(1, 0, failing)));
    EXPECT_EQ(initial[sender].balance, 1000000);
    EXPECT_EQ(initial[sender].nonce, 0);
}

TEST_P(evm, frame_mixed)
{
    const auto path = std::getenv("EVMONE_MIXED_VECTOR");
    if (path == nullptr)
        GTEST_SKIP() << "Set EVMONE_MIXED_VECTOR to the hevm frame-mixed-vector output";
    const auto corpus = std::getenv("EVMONE_SPHINCS_VECTORS");
    ASSERT_NE(corpus, nullptr);
    std::ifstream fixtures{path};
    std::array<bytes, 10> fields;
    for (auto& item : fields)
    {
        std::string data;
        ASSERT_TRUE(fixtures >> data);
        item = evmc::from_hex(data).value();
    }
    const auto& [raw, preimage, digest, first, second, sonatina, fe, classic, core, account] =
        fields;
    std::ifstream source{corpus};
    std::string runtime;
    ASSERT_TRUE(source >> runtime);
    const bytecode verifier{evmc::from_hex(runtime).value()};
    rev = Revision::AMSTERDAM;
    size_t verifier_calls = 0;
    const auto verify = [&](bytes_view key, bytes_view message, bytes_view signature) {
        ++verifier_calls;
        bytes cd{0xf2, 0xfd, 0x7e, 0x98};
        const auto append = [&](bytes_view data) {
            cd += data;
            cd.append((32 - data.size() % 32) % 32, 0);
        };
        append(key.substr(0, 20));
        append(key.substr(20));
        append(message);
        cd.append(31, 0);
        cd.push_back(160);
        cd.append(30, 0);
        cd.push_back(0x1a);
        cd.push_back(0x74);
        append(signature);
        execute(30000000, verifier, cd);
        return result.status_code == EVMC_SUCCESS && output.size() == 32 &&
               intx::be::load<uint256>(std::span{output.data(), output.size()}) == 1;
    };
    EXPECT_FALSE(state::resolve_frame_proofs(state::FrameProfile::bogota, raw, verify));
    EXPECT_FALSE(state::resolve_frame_proofs(state::FrameProfile::variable, raw, verify));
    EXPECT_EQ(verifier_calls, 0u);
    const auto resolved = state::resolve_frame_proofs(state::FrameProfile::wide, raw, verify);
    ASSERT_TRUE(resolved);
    ASSERT_EQ(resolved->preimage, preimage);
    ASSERT_EQ(bytes_view(resolved->digest.data(), 40), digest);
    ASSERT_TRUE(resolved->claims.contains(0x81a1_address, first));
    ASSERT_TRUE(resolved->claims.contains(0x81a3_address, second));
    ASSERT_EQ(resolved->frames.size(), 4u);
    for (const auto index : {0u, 1u})
    {
        auto modified = raw;
        const auto& input = resolved->inputs[index];
        const auto pos = modified.find(input);
        ASSERT_NE(pos, bytes::npos);
        modified[pos + input.size() - 1] ^= 1;
        EXPECT_FALSE(state::resolve_frame_proofs(state::FrameProfile::wide, modified, verify));
    }
    TestState initial;
    const auto sender = resolved->sender;
    initial[sender].code = account;
    initial[sender].balance = 1000000000000000000ULL;
    initial[sender].nonce = resolved->nonce;
    initial[0x123456_address].code = sonatina;
    initial[0x123457_address].code = fe;
    initial[0x123458_address].code = classic;
    initial[0x123459_address].code = core;
    state::BlockInfo block{};
    block.gas_limit = 100000000;
    block.coinbase = 0xbeef_address;
    TestBlockHashes hashes;
    constexpr auto floor = 12000 + 64 * 0x1bb9;
    const state::FrameCapacity capacity{floor, 0, 0};
    const auto transition = [&](const TestState& pre, state::FrameCapacity left) {
        return state::transition_frame_transaction(
            state::FrameProfile::wide, pre, block, hashes, left, vm, *vm_ctx, raw, verify);
    };
    const auto prior_calls = verifier_calls;
    EXPECT_FALSE(transition(initial, {floor - 1, 0, 0}));
    ++initial[sender].nonce;
    EXPECT_FALSE(transition(initial, capacity));
    --initial[sender].nonce;
    EXPECT_EQ(verifier_calls, prior_calls);
    initial[sender].code = bytecode{"60035f5faa"};  // Direct payment approval.
    const auto simple = transition(initial, capacity);
    ASSERT_TRUE(simple);
    initial[sender].code = bytecode{"5f5ffd"};
    EXPECT_FALSE(transition(initial, capacity));
    initial[sender].code = bytecode{"00"};
    EXPECT_FALSE(transition(initial, capacity));
    initial[sender].code = account;
    const auto outcome = transition(initial, capacity);
    ASSERT_TRUE(outcome);
    ASSERT_EQ(outcome->receipts.size(), 4u);
    for (const auto& receipt : outcome->receipts)
        EXPECT_EQ(receipt.status, 1);
    EXPECT_EQ(outcome->receipts[0].execution_gas_used, 3100);
    EXPECT_EQ(outcome->receipts[1].execution_gas_used, 23600);
    EXPECT_GT(outcome->receipts[2].execution_gas_used, simple->receipts[2].execution_gas_used);
    EXPECT_EQ(outcome->receipts[3].execution_gas_used, 3000);
    EXPECT_EQ(outcome->payer, sender);
    EXPECT_EQ(outcome->settlement.gas_used, uint256{floor});
    const uint256 escrow = floor * 1000000000ULL;
    EXPECT_EQ(initial[sender].nonce, resolved->nonce);
    initial.apply(outcome->diff);
    EXPECT_EQ(initial[sender].nonce, resolved->nonce + 1);
    EXPECT_EQ(initial[sender].balance, uint256{1000000000000000000ULL} - escrow);
    EXPECT_EQ(initial[block.coinbase].balance, escrow);
}

TEST_P(evm, frame_fee_states)
{
    const auto all = std::getenv("EVMONE_BOGOTA_STATES");
    const auto path = all ? all : std::getenv("EVMONE_FRAME_STATES");
    if (!path)
        GTEST_SKIP();
    std::ifstream input{path};
    const auto fixtures = json::json::parse(input);
    ASSERT_EQ(fixtures.size(), all ? 1621 : 28);
    rev = Revision::AMSTERDAM;
    state::VerifySphincs verify;
    if (all)
    {
        const auto runtime_path = std::getenv("EVMONE_COMPACT_VERIFIER");
        ASSERT_NE(runtime_path, nullptr);
        std::ifstream source{runtime_path};
        std::string runtime;
        ASSERT_TRUE(source >> runtime);
        verify = [this, verifier = bytecode{evmc::from_hex(runtime).value()}](
                     bytes_view key, bytes_view message, bytes_view signature) {
            if (key.size() != 36 || message.size() != 36 || signature.size() != 5646)
                return false;
            bytes cd{0xf2, 0xfd, 0x7e, 0x98};
            const auto append = [&](bytes_view data) {
                cd += data;
                cd.append((32 - data.size() % 32) % 32, 0);
            };
            append(key.substr(0, 18));
            append(key.substr(18));
            append(message);
            cd.append(31, 0);
            cd.push_back(160);
            cd.append(30, 0);
            cd.push_back(0x16);
            cd.push_back(0x0e);
            append(signature);
            execute(30000000, verifier, cd);
            return result.status_code == EVMC_SUCCESS && output.size() == 32 &&
                   intx::be::load<intx::uint256>(std::span{output.data(), output.size()}) == 1;
        };
    }
    size_t count = 0;
    const TestBlockHashes hashes;
    for (const auto& [name, fixture] : fixtures.items())
    {
        SCOPED_TRACE(name);
        const auto& post = fixture.at("post").at("Bogota").at(0);
        const auto raw = from_json<evmc::bytes>(post.at("txbytes"));
        if (raw.empty() || raw.front() != 6)
            continue;
        ++count;
        auto initial = from_json<TestState>(fixture.at("pre"));
        const auto& config = fixture.at("config");
        const auto params = from_json<state::BlobParams>(config.at("blobSchedule").at("Bogota"));
        auto block = from_json_with_rev(fixture.at("env"), Revision::AMSTERDAM, params);
        block.chain_id = from_json<uint64_t>(config.at("chainid"));
        const auto limit = static_cast<uint64_t>(block.gas_limit);
        const auto result = state::transition_frame_transaction(state::FrameProfile::bogota,
            initial, block, hashes, {limit, limit, params.max * uint64_t{state::GAS_PER_BLOB}}, vm,
            *vm_ctx, raw, verify);
        EXPECT_EQ(result.has_value(), !post.contains("expectException"));
        if (result.has_value() == post.contains("expectException"))
            continue;
        if (result)
        {
            initial.apply(result->diff);
            const auto& receipt = post.at("receipt");
            const auto validated =
                state::validate_frame_transaction(raw, ClaimEncoding::fixed, false);
            ASSERT_TRUE(validated);
            EXPECT_EQ(validated->transaction_hash,
                from_json<evmc::bytes32>(receipt.at("transactionHash")));
            EXPECT_EQ(result->payer, from_json<evmc::address>(receipt.at("payer")));
            EXPECT_EQ(
                result->settlement.gas_used, from_json<uint64_t>(receipt.at("cumulativeGasUsed")));
            const auto& frames = receipt.at("frameReceipts");
            ASSERT_EQ(result->receipts.size(), frames.size());
            for (size_t i = 0; i < frames.size(); ++i)
            {
                SCOPED_TRACE(i);
                const auto& actual = result->receipts[i];
                EXPECT_EQ(actual.status, from_json<uint64_t>(frames[i].at("status")));
                EXPECT_EQ(actual.execution_gas_used, from_json<uint64_t>(frames[i].at("gasUsed")));
                EXPECT_EQ(actual.state_gas_used, from_json<uint64_t>(frames[i].at("stateGasUsed")));
                const auto& logs = frames[i].at("logs");
                EXPECT_EQ(result->logs[i].size(), logs.size());
                for (size_t j = 0; j < std::min(logs.size(), result->logs[i].size()); ++j)
                {
                    const auto& log = result->logs[i][j];
                    EXPECT_EQ(log.addr, from_json<evmc::address>(logs[j].at("address")));
                    EXPECT_EQ(log.data, from_json<evmc::bytes>(logs[j].at("data")));
                    const auto& topics = logs[j].at("topics");
                    EXPECT_EQ(log.topics.size(), topics.size());
                    for (size_t k = 0; k < std::min(topics.size(), log.topics.size()); ++k)
                        EXPECT_EQ(log.topics[k], from_json<evmc::bytes32>(topics[k]));
                }
            }
        }
        EXPECT_EQ(state::mpt_hash(initial), from_json<evmc::bytes32>(post.at("hash")));
    }
    EXPECT_EQ(count, all ? 1477 : 28);
}
