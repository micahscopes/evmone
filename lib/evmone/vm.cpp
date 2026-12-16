// evmone: Fast Ethereum Virtual Machine implementation
// Copyright 2018 The evmone Authors.
// SPDX-License-Identifier: Apache-2.0

/// @file
/// EVMC instance (class VM) and entry point of evmone is defined here.

#include "vm.hpp"
#include "advanced_execution.hpp"
#include "baseline.hpp"
#include "vm_context.hpp"
#include <evmone/evmone.h>
#include <evmone/frames.hpp>
#include <cassert>
#include <iostream>

namespace evmone
{
namespace
{
void destroy(evmc_vm* vm) noexcept
{
    assert(vm != nullptr);
    VMDeleter{}(static_cast<VM*>(vm));
}

evmc_set_option_result set_option(evmc_vm* c_vm, char const* c_name, char const* c_value) noexcept
{
    const auto name = (c_name != nullptr) ? std::string_view{c_name} : std::string_view{};
    const auto value = (c_value != nullptr) ? std::string_view{c_value} : std::string_view{};
    auto& vm = *static_cast<VM*>(c_vm);

    if (name == "advanced")
    {
        c_vm->execute = evmone::advanced::execute;
        return EVMC_SET_OPTION_SUCCESS;
    }
    else if (name == "cgoto")
    {
#if EVMONE_CGOTO_SUPPORTED
        if (value == "no")
        {
            vm.cgoto = false;
            return EVMC_SET_OPTION_SUCCESS;
        }
        return EVMC_SET_OPTION_INVALID_VALUE;
#else
        return EVMC_SET_OPTION_INVALID_NAME;
#endif
    }
    else if (name == "trace")
    {
        vm.add_tracer(create_instruction_tracer(std::clog));
        return EVMC_SET_OPTION_SUCCESS;
    }
    else if (name == "histogram")
    {
        vm.add_tracer(create_histogram_tracer(std::clog));
        return EVMC_SET_OPTION_SUCCESS;
    }
    else if (name == "opcode.count")
    {
        vm.add_tracer(create_instruction_counter(value));
        return EVMC_SET_OPTION_SUCCESS;
    }
    return EVMC_SET_OPTION_INVALID_NAME;
}

}  // namespace


VM::VM() noexcept
  : evmc_vm{
        EVMC_ABI_VERSION,
        "evmone",
        PROJECT_VERSION,
        evmone::destroy,
        evmone::baseline::execute,
        evmone::set_option,
    }
{}

evmc::Result execute_frame(VM& vm, VMContext& vm_ctx, evmc::Host& host, Revision rev,
    const evmc_message& msg, evmc::bytes_view code, const FrameContext& frame) noexcept
{
    if (frame.frame_index >= frame.frames.size() ||
        frame.frames[frame.frame_index].mode == FrameMode::proof ||
        (frame.signing_hash_extension && frame.claims.encoding() != ClaimEncoding::variable))
        return evmc::Result{EVMC_ARGUMENT_OUT_OF_RANGE};

    const auto previous = std::exchange(vm_ctx.frame, &frame);
    auto result = execute(vm, vm_ctx, host, rev, msg, code);
    vm_ctx.frame = previous;
    return result;
}

VMPtr create_vm() noexcept
{
    return VMPtr{new VM};
}

void VMDeleter::operator()(VM* vm) const noexcept
{
    delete vm;
}
}  // namespace evmone

extern "C" {
EVMC_EXPORT evmc_vm* evmc_create_evmone() noexcept
{
    return evmone::create_vm().release();
}
}
