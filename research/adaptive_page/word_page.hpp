#pragma once
// Private portable integer projection of the adopted L16P v1 adaptive encoder.
// Not a replacement owner, decoder, device kernel, imported format, allocation,
// or OS memory integration. One serial worker owns each distinct word row.
#include <cstddef>
#include <cstdint>
#include <limits>
#include <type_traits>

namespace flitzram::experimental::word_page {
using U=std::uint32_t;
static_assert(std::numeric_limits<U>::digits==32);
inline constexpr U page=4096, payload=4080, words=1020, header=16, frame_bytes=4112;
inline constexpr U none=0xffffffffU;
struct Page { U word[1024]; };
struct Work { U transformed[1024], front[words], side[words], recent[512], prob[176]; };
struct Frame { U word[1028]; };
static_assert(sizeof(Page)==4096&&sizeof(Work)==15008&&sizeof(Frame)==4112);
static_assert(std::is_standard_layout_v<Page>&&std::is_standard_layout_v<Work>&&std::is_standard_layout_v<Frame>);
enum class Status : U { stored, quota, tier, internal };
struct Result {
    Status status{Status::internal};
    U kind{}, transform{}, winner{none}, incoming{}, used{}, wire{}, front{}, side{};
};
constexpr U min_u(U a,U b) noexcept {return a<b?a:b;}
constexpr U ceil8(U bits) noexcept{return (bits+7U)/8U;}
constexpr U round16(U n) noexcept{return (n+15U)&~15U;}
constexpr U get_byte(const U* a,U at) noexcept {return (a[at/4U]>>(8U*(at&3U)))&255U;}
constexpr void or_byte(U* a,U at,U v) noexcept {a[at/4U]|=(v&255U)<<(8U*(at&3U));}
constexpr U swap_octets(U m) noexcept {
    return ((m&255U)<<24U)|((m&0xff00U)<<8U)|((m>>8U)&0xff00U)|(m>>24U);
}
struct Shape {U tag,stride,order,lanes;};
inline constexpr Shape shapes[5]{{0,1,0,0},{13,4,1,0},{3,4,0,1},{22,4,1,1},{32,4,2,1}};
inline constexpr U rank_count[4]{0,1,3,10};
inline constexpr U action_context[24]{24,8,8,8,24,0,0,0,24,0,0,0,24,24,24,24,0,24,24,24,2,1,1,0};
inline constexpr U length_width[4]{7,6,6,6}, short_width[4]{0,2,3,4};
inline constexpr U rank_value[4]{0,2,6,7}, rank_width[4]{1,2,3,3};
inline constexpr U permutation[24][4]{
 {0,1,2,3},{0,1,3,2},{0,2,1,3},{0,2,3,1},{0,3,1,2},{0,3,2,1},
 {1,0,2,3},{1,0,3,2},{1,2,0,3},{1,2,3,0},{1,3,0,2},{1,3,2,0},
 {2,0,1,3},{2,0,3,1},{2,1,0,3},{2,1,3,0},{2,3,0,1},{2,3,1,0},
 {3,0,1,2},{3,0,2,1},{3,1,0,2},{3,1,2,0},{3,2,0,1},{3,2,1,0}};
inline constexpr U magnitude_tree[8][4]{
 {4,1,4,113},{2,2,3,128},{1,8,9,128},{3,10,11,128},
 {6,5,6,102},{5,12,13,128},{7,14,7,85},{8,15,16,128}};
struct Sink {
    U* out;
    U cap,bits{};
    bool good;
    explicit Sink(U* target,U capacity) noexcept:out(target),cap(capacity),good(capacity<=payload){}
    void put(U value,U width) noexcept {
        if(!good)return;
        if(width>16U||value>=(1U<<width)||bits>8U*cap||width>8U*cap-bits){good=false;return;}
        if(!value){bits+=width;return;}
        const U at=bits/8U,u=bits&7U,n=(u+width+7U)/8U,first=at/4U;
        const U window=width==1U?0U:value<<(24U-u-width);
        U low=0,high=0;
        for(U j=0;j<n;++j) {
            const U byte=at+j,word=byte/4U,shift=8U*(byte&3U);
            const U mask=width==1U?1U<<(7U-u):(window>>(16U-8U*j))&255U;
            if(word==first)low|=mask<<shift;
            else high|=mask<<shift; // at most one adjacent word, proved by n<=3
        }
        if(low)out[first]|=low;
        if(high)out[first+1U]|=high;
        bits+=width;
    }
    // Return number of actual logical calls consumed, including first rejected owed bit.
    U repeated(U bit,U count) noexcept {
        if(!good||!count)return 0;
        if(bit>1U||bits>8U*cap){good=false;return 1;}
        const U wrote=min_u(count,8U*cap-bits);
        if(bit) {
            U at=bits,left=wrote;
            while(left) {
                const U offset=at&31U,n=min_u(left,32U-offset),right=32U-offset-n;
                const U mask=(0xffffffffU>>offset)&(0xffffffffU<<right);
                out[at/32U]|=swap_octets(mask);at+=n;left-=n;
            }
        }
        bits+=wrote;
        if(wrote!=count){good=false;return wrote+1U;}
        return wrote;
    }
};
struct Side {
    static constexpr U quarter=1U<<22U,half=1U<<23U,top=1U<<24U;
    Sink& sink;
    U lo{},hi{top-1U},owed{},shifts{};
    bool core{true};
    explicit Side(Sink& s) noexcept:sink(s){}
    bool good() const noexcept{return core&&sink.good;}
    void emit(U bit) noexcept {
        sink.put(bit,1);
        if(owed&&sink.good)owed-=sink.repeated(1U-bit,owed);
    }
    void push(U v,U p) noexcept {
        if(!good()||v>1U||p<16U||p>240U){core=false;return;}
        const U width=hi-lo+1U;
        if(width<quarter||width>top){core=false;return;}
        const U cut=lo+((width*p)>>8U);
        if(v==0U)hi=cut-1U;else lo=cut;
        U normal=0;
        while(good()) {
            if(hi<half)emit(0);
            else if(lo>=half){emit(1);lo-=half;hi-=half;}
            else if(lo>=quarter&&hi<3U*quarter){++owed;lo-=quarter;hi-=quarter;}
            else break;
            if(++normal>6U){core=false;return;}
            lo*=2U;hi=2U*hi+1U;++shifts;
        }
    }
    bool finish() noexcept {
        if(!good())return false;
        ++owed;emit(lo<quarter?0U:1U);sink.put(0,16);sink.put(0,6);
        return good()&&sink.bits==shifts+24U;
    }
};
constexpr U group(U v) noexcept{return v==0U?0U:v<8U?1U:v<64U?2U:3U;}
constexpr U classify(U v) noexcept {
    return v==0U?0U:v<=32U?1U:((v>=48U&&v<=57U)||(v>=65U&&v<=90U)||(v>=97U&&v<=122U))?2U:3U;
}
constexpr U update(U p,U bit) noexcept {
    if(!bit)return min_u(240U,p+((256U-p+31U)>>5U));
    const U next=p-((p+31U)>>5U);return next<16U?16U:next;
}
inline void forward(const Page& input,Shape shape,Work& w) noexcept {
    for(U k=0;k<1024U;++k) {
        U word=0;
        for(U j=0;j<4U;++j) {
            const U d=4U*k+j,i=shape.lanes?4U*(d%1024U)+d/1024U:d;
            U v=get_byte(input.word,i);
            if(shape.order&&i>=shape.stride) {
                const U prior=get_byte(input.word,i-shape.stride);
                const U residual=shape.order==2U&&i>=2U*shape.stride?
                    (v+512U-2U*prior+get_byte(input.word,i-2U*shape.stride))&255U:(v+256U-prior)&255U;
                v=residual<128U?2U*residual:511U-2U*residual;
            }
            word|=v<<(8U*j);
        }
        w.transformed[k]=word;
    }
}
inline void literal(Side& side,U* p,U now,U prev,bool diff,bool causal) noexcept {
    U mag=0;for(U x=now;x;x>>=1U)++mag;
    const U c=group(prev),base=8U*(c+(diff?4U:0U));U node=0;
    while(node<8U&&side.good()) {
        const U key=base+node,bit=mag>=magnitude_tree[node][0]?1U:0U,old=p[key];
        side.push(bit,old);p[key]=update(old,bit);node=magnitude_tree[node][1U+bit];
    }
    if(side.good()&&mag>1U) {
        const U n=mag-1U;U at=64U+(causal?28U*c:0U)+n*(n-1U)/2U;
        for(U j=n;j&&side.good();--j,++at) {
            const U bit=(now>>(j-1U))&1U,old=p[at];side.push(bit,old);p[at]=update(old,bit);
        }
    }
}
struct Body {U used{},front{},side{};};
struct Trial {
    Work& w;
    Shape shape;
    bool causal;
    U cut;
    Sink front,back;
    Side side;
    U at{},lit_start{},pending{},prior{4};
    Trial(Work& work,Shape selected,bool mode,U cutoff) noexcept:
        w(work),shape(selected),causal(mode),cut(cutoff),front(w.front,payload),back(w.side,payload),side(back) {
        for(U i=0;i<words;++i){w.front[i]=0;w.side[i]=0;}
        for(U i=0;i<512U;++i)w.recent[i]=0xffffffffU;
        for(U i=0;i<64U;++i)w.prob[i]=magnitude_tree[i&7U][3];
        for(U i=64U;i<176U;++i)w.prob[i]=128;
    }
    U byte(U pos)const noexcept{return get_byte(w.transformed,pos);}
    U bucket(U pos)const noexcept{return (251U*byte(pos)^31U*byte(pos+1U)^byte(pos+2U))&511U;}
    bool room()const noexcept{return front.good&&side.good()&&round16(4U+ceil8(front.bits)+ceil8(side.shifts+24U))<cut;}
    void action(U tag,U act) noexcept {
        if(tag==24U){front.put(act,2);return;}
        for(U rank=0;rank<4U;++rank)if(permutation[tag][rank]==act){front.put(rank_value[rank],rank_width[rank]);return;}
        front.good=false;
    }
    void length(U act,U n) noexcept {
        const U v=n-(act==0U?1U:4U),small=short_width[action_context[20U+act]],width=length_width[act];
        if(!small)front.put(v,width);
        else if(v<(1U<<small)){front.put(0,1);front.put(v,small);}
        else {front.put(1,1);front.put(v,width);}
    }
    bool token(U act,U pos,U n,U source) noexcept {
        const U prev=pos?byte(pos-1U):0U,tag=action_context[4U*prior+classify(prev)];
        action(tag,act);length(act,n);
        if(act==0U) {
            for(U j=pos;j<pos+n;++j){
                if(!room())return false;
                literal(side,w.prob,byte(j),j?byte(j-1U):0U,shape.order!=0U,causal);
            }
        }else if(act==1U)front.put(source,12);
        else if(act==2U)front.put(byte(pos),8);
        prior=act;return room();
    }
    bool flush() noexcept {
        if(!pending)return true;
        const bool ok=token(0,lit_start,pending,0);pending=0;return ok;
    }
    void consume(U n) noexcept {
        for(U i=at;i<at+n&&i+2U<page;++i){
            const U key=bucket(i);w.recent[key]=(w.recent[key]<<16U)|i;
        }
        at+=n;
    }
    Body run() noexcept {
        while(at<page) {
            const U limit=min_u(67U,page-at),v=byte(at);
            U rep=1,from=0;
            while(rep<limit&&byte(at+rep)==v)++rep;
            U best=rep>=4U?rep:0U,cost=best?2U:0U;bool copy=false;
            if(limit>=4U) {
                const U recent=w.recent[bucket(at)];
                for(U j=0;j<2U;++j) {
                    const U prev=(recent>>(16U*j))&65535U;
                    if(prev==65535U)continue;
                    if(prev>=at)return {};
                    const U max=min_u(limit,at-prev);if(max<4U)continue;
                    U n=0;while(n<max&&byte(at+n)==byte(prev+n))++n;
                    if(n>=4U&&n-3U>(best?best-cost:0U)){best=n;cost=3U;from=prev;copy=true;}
                }
            }
            if(!best) {
                if(!pending)lit_start=at;
                ++pending;consume(1);
                if(pending==128U&&!flush())return {};
            }else{
                if(!flush()||!token(copy?1U:v?2U:3U,at,best,from))return {};
                consume(best);
            }
        }
        if(!flush()||!side.finish())return {};
        const U used=4U+ceil8(front.bits)+ceil8(back.bits);
        if(!front.bits||used>payload||round16(used)>=cut)return {};
        return {used,front.bits,back.bits};
    }
};
inline U pair_price(const Page& input) noexcept {
    U used=0;
    for(U at=0;at<page;){
        U n=1;const U v=get_byte(input.word,at);
        while(n<255U&&at+n<page&&get_byte(input.word,at+n)==v)++n;
        used+=2U;at+=n;
        // Exact 4080 may win only if no input remains.
        if(used==payload&&at<page)return page;
    }
    return used;
}
inline bool stage_pairs(const Page& input,Work& w,U used) noexcept {
    for(U i=0;i<words;++i)w.front[i]=0;
    U out=0;
    for(U at=0;at<page;){
        U n=1;const U v=get_byte(input.word,at);
        while(n<255U&&at+n<page&&get_byte(input.word,at+n)==v)++n;
        if(out>used||used-out<2U)return false;
        or_byte(w.front,out,n);or_byte(w.front,out+1U,v);out+=2U;at+=n;
    }
    return out==used;
}
constexpr void put16(Frame& output,U at,U v) noexcept {
    or_byte(output.word,at,v);or_byte(output.word,at+1U,v>>8U);
}
// The caller's exclusive logical wire room is AFTER all separately accounted
// object/exterior charges. Actual future allocation capacity/metadata/device
// reservation is not established by this function. Input, workspace, output
// are distinct live typed objects, input immutable; no escaped views or concurrency.
// Refusal may mutate disposable Work, but never the Frame.
inline Result evaluate(const Page& input,U tier,U room,Work& w,Frame& output) noexcept {
    if(tier>=4U)return {Status::tier};
    if(room<=header+16U)return {Status::quota};
    const U upper=round16(min_u(page,room-header));
    U used=page,kind=0,tag=0,winner=none,incoming=0,prepared=none;
    const U pairs=pair_price(input);
    if(round16(pairs)<page){used=pairs;kind=1;}
    Body picked{};
    for(U i=0;i<rank_count[tier];++i){
        const U cutoff=min_u(round16(used),upper);
        if(cutoff<=48U)break;
        const U shape=i/2U;
        if(prepared!=shape){forward(input,shapes[shape],w);prepared=shape;}
        Trial t(w,shapes[shape],(i&1U)!=0U,cutoff);
        const auto offered=t.run();
        if(offered.used&&round16(offered.used)<cutoff){
            winner=i;incoming=cutoff;picked=offered;used=offered.used;kind=18U+(i&1U);tag=shapes[shape].tag;
        }
    }
    const U stripe=round16(used),total=header+stripe;
    if(total>=room)return {Status::quota};
    if(winner!=none&&winner!=rank_count[tier]-1U){
        const U shape=winner/2U;
        if(prepared!=shape)forward(input,shapes[shape],w);
        Trial replay(w,shapes[shape],(winner&1U)!=0U,incoming);
        const auto again=replay.run();
        if(again.used!=picked.used||again.front!=picked.front||again.side!=picked.side)return {Status::internal};
    }
    U front_count=0,side_count=0;
    if(kind==1U&&!stage_pairs(input,w,used))return {Status::internal};
    if(kind>=18U){
        front_count=ceil8(picked.front);side_count=ceil8(picked.side);
        if(front_count>payload||side_count>payload||4U+front_count+side_count!=used)return {Status::internal};
    }
    // Only successful candidates modify this exclusive fixed output row. It is
    // not an actual retained owner; host independently verifies and commits.
    for(U i=0;i<1028U;++i)output.word[i]=0;
    or_byte(output.word,0,0x4c);or_byte(output.word,1,0x31);or_byte(output.word,2,0x36);or_byte(output.word,3,0x50);
    or_byte(output.word,4,1);or_byte(output.word,5,kind);or_byte(output.word,6,tag);or_byte(output.word,7,kind>=18U?1U:0U);
    put16(output,8,used);put16(output,10,page);put16(output,12,stripe);
    if(kind==0U){for(U i=0;i<1024U;++i)output.word[4U+i]=input.word[i];}
    else if(kind==1U){for(U i=0;i<used;++i)or_byte(output.word,16U+i,get_byte(w.front,i));}
    else{
        put16(output,16,picked.front);put16(output,18,picked.side);
        for(U i=0;i<front_count;++i)or_byte(output.word,20U+i,get_byte(w.front,i));
        for(U i=0;i<side_count;++i)or_byte(output.word,20U+front_count+i,get_byte(w.side,i));
    }
    return {Status::stored,kind,tag,winner,incoming,used,total,picked.front,picked.side};
}
}
