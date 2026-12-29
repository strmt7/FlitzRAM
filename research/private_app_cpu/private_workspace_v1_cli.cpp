// Original explicit internal volatile workspace console transport.
// This is an opt-in developer route only, named quota but no pressure/provider.
#include "private_workspace_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <string_view>

namespace flitz::research::private_v1_workspace {
namespace {
enum class Line : std::uint8_t { complete, eof, input_error, extent };
Line read_line(std::array<char,line_limit>& buffer,std::size_t& extent) noexcept {
    extent=0U;
    for(;;) {
        const int c=std::fgetc(stdin);
        if(c==EOF) return std::ferror(stdin)!=0?Line::input_error:Line::eof;
        if(c=='\n') return Line::complete;
        // Observe at most one extra non-LF byte. Never drain an unbounded line.
        if(extent==buffer.size()) return Line::extent;
        buffer[extent++]=static_cast<char>(static_cast<unsigned char>(c));
    }
}
bool fixed_text(const char* text) noexcept {return std::fputs(text,stdout)>=0;}
bool preview(const Reply& r) noexcept {
    if(r.preview_size==0U) return true;
    if(r.status!=Status::restored||r.preview_size>r.preview.size()) return false;
    constexpr char digits[]="0123456789abcdef";
    std::array<char,512U> buffer{};
    if(!fixed_text("RAM_WORKSPACE_PREVIEW hex=")) return false;
    std::size_t cursor=0U;
    while(cursor<r.preview_size) {
        const auto count=(r.preview_size-cursor<buffer.size()/2U)?r.preview_size-cursor:buffer.size()/2U;
        for(std::size_t i=0U;i<count;++i) {
            const auto v=std::to_integer<unsigned>(r.preview[cursor+i]);
            buffer[2U*i]=digits[v>>4U];buffer[2U*i+1U]=digits[v&15U];
        }
        if(std::fwrite(buffer.data(),1U,2U*count,stdout)!=2U*count) return false;
        cursor+=count;
    }
    return fixed_text("\n");
}
bool emit(const Reply& r,std::size_t ordinal) noexcept {
    if(!preview(r)) return false;
    if(r.status==Status::observed) {
        for(std::size_t i=0U;i<r.rows.size();++i) {
            const auto& row=r.rows[i];
            if(std::fprintf(stdout,"RAM_WORKSPACE_SLOT slot=%zu occupied=%u revision=%llu logical=%zu wire=%zu codec=%u\n",
                i,static_cast<unsigned>(row.occupied),static_cast<unsigned long long>(row.revision),
                row.logical,row.wire,static_cast<unsigned>(row.codec_id))<0) return false;
        }
    }
    const auto name=status_name(r.status);
    // The result row is the terminal per-command marker, emitted only after
    // any explicit preview/slot lines. OS stream writes are not atomic.
    return std::fprintf(stdout,
        "RAM_WORKSPACE_RESULT ordinal=%zu status=%s child=%u generation=%llu occupied=%zu logical=%zu named_retained=%zu preview=%zu\n",
        ordinal,name.data(),static_cast<unsigned>(r.child),static_cast<unsigned long long>(r.generation),
        r.occupied,r.logical,r.named_retained,r.preview_size)>=0&&std::fflush(stdout)==0;
}
int transport_hold(const char* reason) noexcept {
    return std::fprintf(stdout,"RAM_WORKSPACE_HOLD reason=%s complete=NO\n",reason)>=0&&
        std::fflush(stdout)==0?78:79;
}
} // namespace
int run_stdio() noexcept {
    // All user data is volatile and lost when this process exits. No file,
    // argv data, implicit save, worker, remote service, pressure sample or
    // signal-handler override is involved. No accepted closure without CLOSE.
    if(!fixed_text("RAM_WORKSPACE_INTERNAL_VOLATILE slots=8 slot_limit=16384 direct_named_only=YES "
                   "named_cap=34078720 pressure=NO files=NO device=NO explicit_close=REQUIRED\n")||
       std::fflush(stdout)!=0) return 79;
    Session session;
    std::array<char,line_limit> line{};
    Reply reply{};
    std::atomic_bool stop{false};
    for(std::size_t ordinal=1U;ordinal<=command_limit;++ordinal) {
        std::size_t extent=0U;
        const auto received=read_line(line,extent);
        if(received!=Line::complete) {
            if(received==Line::extent) return transport_hold("LINE_LIMIT");
            if(received==Line::input_error) return transport_hold("INPUT_ERROR");
            return transport_hold("EOF_BEFORE_CONFIRMED_CLOSE");
        }
        const auto request=parse(std::string_view{line.data(),extent});
        const auto result=session.dispatch(request,reply,stop);
        // No accepted result for unexpected contending/alias callback; this
        // standalone stream owner has valid separate objects by construction.
        if(result==Status::alias||result==Status::busy||result!=reply.status)
            return transport_hold("OWNER");
        if(!emit(reply,ordinal)) return 79;
        if(result==Status::quarantined) return transport_hold("QUARANTINED");
        if(result==Status::closed) {
            return fixed_text("RAM_WORKSPACE_COMPLETE confirmed_close=YES persistent=NO pressure=NO\n")&&
                std::fflush(stdout)==0?0:79;
        }
    }
    return transport_hold("COMMAND_LIMIT");
}
} // namespace flitz::research::private_v1_workspace
