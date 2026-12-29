// Original concrete native pressure workspace worker owner, source only.
// No UI, thread launch, real sample call, SDK/rights or product qualification.
#pragma once
#if !defined(_WIN32) || !defined(_WIN64) || \
    (!defined(_M_X64) && !defined(_M_ARM64)) || \
    (defined(_M_X64) && defined(_M_ARM64)) || defined(_M_ARM64EC)
#error "Native pressure workspace worker requires separately qualified Windows x64/ARM64"
#endif
#include "pressure_workspace_worker_v1_detail.hpp"

namespace flitz::research::private_v1_pressure_worker {
// External lifetime synchronization is mandatory. The caller retains the
// complete fixed owner and its worker until all ownership is known retired.
// No native operation is performed by construction, destructor or forced exit.
// A held/unknown result forbids successors and destruction by the caller.
class NativePressureWorkspaceWorkerV1 final {
  public:
    explicit NativePressureWorkspaceWorkerV1(Config config) noexcept:core_(sampler_,config) {
        static_assert(sizeof(NativePressureWorkspaceWorkerV1)+sizeof(Command)*2U+
            sizeof(Reply)*2U+sizeof(controller::Reply)+65536U<=adapter_outer);
    }
    NativePressureWorkspaceWorkerV1(const NativePressureWorkspaceWorkerV1&)=delete;
    NativePressureWorkspaceWorkerV1& operator=(const NativePressureWorkspaceWorkerV1&)=delete;
    NativePressureWorkspaceWorkerV1(NativePressureWorkspaceWorkerV1&&)=delete;
    NativePressureWorkspaceWorkerV1& operator=(NativePressureWorkspaceWorkerV1&&)=delete;
    ~NativePressureWorkspaceWorkerV1() noexcept=default;
    [[nodiscard]] Status dispatch(const Command& command,Reply& reply,const std::atomic_bool& stop) noexcept {
        const auto whole=detail::object_bytes(*this);
        if(detail::overlaps(whole,detail::object_bytes(command))||
           detail::overlaps(whole,detail::object_bytes(reply))||
           detail::overlaps(whole,detail::object_bytes(stop)))return Status::alias;
        return core_.dispatch(command,reply,stop);
    }
  private:
    native::Win32PressureSessionV1 sampler_{};
    detail::WorkerCore<native::Win32PressureSessionV1> core_;
};
} // namespace flitz::research::private_v1_pressure_worker
