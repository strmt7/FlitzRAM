// Original explicit Windows x64 app-owned volatile workspace launcher.
// No installer, driver, native system-memory replacement or Store entitlement.
#if !defined(_WIN32) || !defined(_WIN64) || !defined(_M_X64) || defined(_M_ARM64EC)
#error "This separate native app prototype requires qualified Windows x64"
#endif
#include "owned_workspace_app_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <new>
#include <string_view>

namespace app=flitz::research::private_v1_owned_app;
namespace native=app::ob::n;
namespace {
struct Stdio {
    [[nodiscard]] app::ReadByte read() noexcept {
        const auto value=std::fgetc(stdin);
        if(value==EOF)return {std::ferror(stdin)!=0?app::ReadKind::error:app::ReadKind::eof,0U};
        return {app::ReadKind::byte,static_cast<unsigned char>(value)};
    }
    [[nodiscard]] std::size_t write(std::string_view v) noexcept {
        return std::fwrite(v.data(),1U,v.size(),stdout);
    }
    [[nodiscard]] bool flush() noexcept {return std::fflush(stdout)==0;}
};
struct Holder final {
    native::Win32PressureSessionV1 sampler{};
    app::ConsoleSession<native::Win32PressureSessionV1> console;
    Stdio io{};
    std::atomic_bool stop{false};
    Holder() noexcept:console(sampler){}
};
}
int main(int argc,char** argv) {
    if(argc!=2||argv==nullptr||argv[1]==nullptr||!app::explicit_mode(argc,argv[1])){
        (void)std::fputs("RAM_APP_REFUSED explicit --owned-workspace required; no data retained\n",stderr);
        return 64;
    }
    // Process-local developer console transport. Set exact binary modes
    // and no app stdout buffering before any owner or app output. Failure
    // is a distinct typed native entry refusal (65); no fallback or retry.
    const auto input_fd=::_fileno(stdin);
    const auto output_fd=::_fileno(stdout);
    if(input_fd<0||output_fd<0||input_fd==output_fd)return 65;
    if(::_setmode(input_fd,_O_BINARY)==-1)return 65;
    if(::_setmode(output_fd,_O_BINARY)==-1)return 65;
    if(std::setvbuf(stdout,nullptr,_IONBF,0U)!=0)return 65;
    // Process-lifetime storage. Explicit destruction is allowed only after
    // the complete known CLOSE result. On HOLD retain raw ownership and
    // all data until terminal process; OS reclamation is UNASSESSED.
    alignas(Holder) static std::array<std::byte,sizeof(Holder)> storage{};
    auto* const owner=::new(static_cast<void*>(storage.data())) Holder{};
    const auto result=owner->console.run(owner->io,owner->stop);
    if(result.completed&&result.confirmed_close)owner->~Holder();
    return static_cast<int>(result.code);
}
