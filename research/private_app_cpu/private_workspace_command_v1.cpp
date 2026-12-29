// Original extracted pure private V1 workspace parser, portable and no I/O.
#include "private_workspace_command_v1.hpp"
#include <algorithm>
#include <limits>

namespace flitz::research::private_v1_workspace {
namespace {
bool decimal(std::string_view s,std::uint64_t limit,std::uint64_t& value) noexcept {
    if (s.empty()||s.size()>20U||(s.size()>1U&&s.front()=='0')) return false;
    std::uint64_t n=0U;
    for (const char c:s) {
        if (c<'0'||c>'9') return false;
        const auto digit=static_cast<std::uint64_t>(c-'0');
        if (digit>limit||n>(limit-digit)/10U) return false;
        n=n*10U+digit;
    }
    value=n;
    return true;
}
bool dimension(std::string_view s,std::size_t limit,std::size_t& out) noexcept {
    std::uint64_t value=0U;
    if (!decimal(s,limit,value)) return false;
    out=static_cast<std::size_t>(value);
    return true;
}
int nibble(char c) noexcept {
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    return -1;
}
bool range_shape(std::size_t off,std::size_t size) noexcept {
    return size!=0U&&off<max_each&&size<=max_each-off;
}
bool all_zero(const std::array<Byte,max_each>& data,std::size_t start) noexcept {
    if(start>data.size()) return false;
    return std::all_of(data.begin()+static_cast<std::ptrdiff_t>(start),data.end(),
                       [](Byte b) noexcept {return b==Byte{};});
}
bool shape(const Command& c) noexcept {
    const auto no_ranges=[&]() noexcept {
        return c.count==0U&&std::all_of(c.ranges.begin(),c.ranges.end(),
            [](store::ReadRange r) noexcept {return r==store::ReadRange{};});
    };
    switch(c.op) {
    case Op::create: case Op::status:
        return !c.confirmed&&c.generation==0U&&c.index==0U&&c.offset==0U&&c.size==0U&&
            no_ranges()&&all_zero(c.data,0U);
    case Op::put: case Op::replace:
        return !c.confirmed&&c.index<slots&&c.offset==0U&&c.size!=0U&&c.size<=max_each&&
            no_ranges()&&all_zero(c.data,c.size);
    case Op::read:
        return !c.confirmed&&c.index<slots&&range_shape(c.offset,c.size)&&no_ranges()&&all_zero(c.data,0U);
    case Op::batch: {
        if(c.confirmed||c.index!=0U||c.offset!=0U||c.size!=0U||c.count==0U||c.count>slots||
           !all_zero(c.data,0U)) return false;
        std::size_t quantity=0U;
        for(std::size_t i=0U;i<c.ranges.size();++i) {
            const auto r=c.ranges[i];
            if(i>=c.count) {if(r!=store::ReadRange{}) return false;continue;}
            if(r.index>=slots||!range_shape(r.offset,r.size)||(i!=0U&&r.index<=c.ranges[i-1U].index)||
               r.size>max_preview-quantity) return false;
            quantity+=r.size;
        }
        return quantity!=0U;
    }
    case Op::erase:
        return c.confirmed&&c.index<slots&&c.offset==0U&&c.size==0U&&no_ranges()&&all_zero(c.data,0U);
    case Op::close:
        return c.confirmed&&c.index==0U&&c.offset==0U&&c.size==0U&&no_ranges()&&all_zero(c.data,0U);
    case Op::invalid: return false;
    }
    return false;
}
} // namespace
bool canonical_command(const Command& command) noexcept {return shape(command);}
Command parse(std::string_view line) noexcept {
    if(line.empty()||line.size()>line_limit||line.front()==' '||line.back()==' ') return {};
    for(char c:line) if(c<' '||c>'~') return {};
    std::array<std::string_view,token_limit> tokens{};
    std::size_t count=0U,start=0U;
    for(std::size_t i=0U;i<=line.size();++i) {
        if(i!=line.size()&&line[i]!=' ') continue;
        if(i==start||count==tokens.size()) return {};
        tokens[count++]=line.substr(start,i-start);start=i+1U;
    }
    Command c{};
    const auto op=tokens[0];
    if(op=="NEW"||op=="STATUS") {
        if(count!=1U) return {};
        c.op=op=="NEW"?Op::create:Op::status;
        return c;
    }
    if(count<2U||!decimal(tokens[1],(std::numeric_limits<std::uint64_t>::max)(),c.generation)) return {};
    if(op=="CLOSE") {
        if(count!=3U||tokens[2]!="CONFIRM_VOLATILE") return {};
        c.op=Op::close;c.confirmed=true;return c;
    }
    if(op=="BATCH") {
        if(count<5U||(count-2U)%3U!=0U||(count-2U)/3U>slots) return {};
        c.op=Op::batch;c.count=(count-2U)/3U;
        for(std::size_t i=0U;i<c.count;++i) {
            auto& r=c.ranges[i];
            if(!dimension(tokens[2U+3U*i],slots-1U,r.index)||
               !dimension(tokens[3U+3U*i],max_each-1U,r.offset)||
               !dimension(tokens[4U+3U*i],max_each,r.size)) return {};
        }
        return shape(c)?c:Command{};
    }
    if(count<3U||!dimension(tokens[2],slots-1U,c.index)) return {};
    if(op=="ERASE") {
        if(count!=4U||tokens[3]!="CONFIRM") return {};
        c.op=Op::erase;c.confirmed=true;return c;
    }
    if(op=="READ") {
        if(count!=5U||!dimension(tokens[3],max_each-1U,c.offset)||
           !dimension(tokens[4],max_each,c.size)||!range_shape(c.offset,c.size)) return {};
        c.op=Op::read;return c;
    }
    if(op=="PUT"||op=="REPLACE") {
        if(count!=4U||tokens[3].size()<2U||tokens[3].size()>2U*max_each||
           tokens[3].size()%2U!=0U) return {};
        c.op=op=="PUT"?Op::put:Op::replace;c.size=tokens[3].size()/2U;
        for(std::size_t i=0U;i<c.size;++i) {
            const int a=nibble(tokens[3][2U*i]),b=nibble(tokens[3][2U*i+1U]);
            if(a<0||b<0) return {};
            c.data[i]=static_cast<Byte>(static_cast<unsigned>(a*16+b));
        }
        return c;
    }
    return {};
}
} // namespace flitz::research::private_v1_workspace
