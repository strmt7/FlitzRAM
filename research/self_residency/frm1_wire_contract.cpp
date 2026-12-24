// FRM1 row-wire contract. Synthetic app-owned bytes only.
// No Windows APIs, benchmarking, filesystem input, or external codec.
#include "arena.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <span>
#include <stdexcept>
#include <vector>

namespace {
using frm::Octet;
using Page = std::array<Octet, frm::unit_bytes>;
using Trial = std::array<Octet, 2 * frm::unit_bytes>;
using Wire = std::array<Octet, frm::directory + 16 + frm::unit_bytes>;

constexpr auto row_index = std::size_t{17};
constexpr auto payload = frm::directory + 16;
constexpr Octet trial_canary = 0xd6;
constexpr Octet output_canary = 0xe3;
static_assert(frm::unit_bytes == 4096 && frm::directory == 65536 && frm::stride == 16);

// Independent known answers: offset 0x00010010, slot 17, generation 1.
constexpr std::array<Octet, 16> compact_header{
    0x10, 0x00, 0x01, 0x00,  0x11, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00,  0x24, 0x00, 0x24, 0x00
};
constexpr std::array<Octet, 16> raw_header{
    0x10, 0x00, 0x01, 0x00,  0x11, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00,  0x00, 0x10, 0xf2, 0x0f
};
// 256 bytes of 0x11 => 255 + 1; 3,840 bytes of 0x22 => 15*255 + 15.
constexpr std::array<Octet, 36> compact_record{
    255, 0x11,   1, 0x11, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22,
    255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22,
    255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22,  15, 0x22
};

struct Failed { const char* name; };

void check(bool ok, const char* name) {
    if (!ok) throw Failed{name};
}

template<class Action>
void refuses(frm::Fault wanted, Action action, const char* name) {
    try {
        action();
    } catch (frm::Fault got) {
        check(got == wanted, name);
        return;
    }
    throw Failed{name};
}

Page compact_fixture() {
    Page out{};
    out.fill(0x22);
    std::fill_n(out.begin(), 256, static_cast<Octet>(0x11));
    return out;
}

Page boundary_fixture(std::size_t runs) {
    check(runs >= 2039 && runs <= 2041, "test-bounds");
    Page out{};
    const auto first = out.size() - 2 * (runs - 1);
    for (std::size_t i = first; i < out.size(); ++i) {
        out[i] = static_cast<Octet>((1 + (i - first) / 2) & 1);
    }
    return out;
}

frm::Bytes row(frm::Bytes storage) {
    return storage.subspan(row_index * frm::stride, frm::stride);
}

void verify_encoded(const Page& page, const frm::View expected, Trial& scratch) {
    scratch.fill(trial_canary);
    const auto used = frm::run_pairs(frm::View(page), frm::Bytes(scratch));
    check(used == expected.size(), "encoded-length");
    const auto view = frm::View(scratch);
    check(std::ranges::equal(view.first(used), expected), "encoded-golden");
    check(std::ranges::all_of(view.subspan(used), [](Octet x) { return x == trial_canary; }),
          "trial-canary");
    check(frm::run_pairs(frm::View(page)) == used, "count-only-equivalence");

    scratch.fill(trial_canary);
    constexpr std::size_t prefix_limit = 4080;
    const auto target = frm::Bytes(scratch).first(prefix_limit);
    const auto written = used < prefix_limit ? used : prefix_limit;
    check(frm::detail::scan_pairs(frm::View(page), target) == used, "build-trial-count");
    check(std::ranges::equal(frm::View(scratch).first(written), expected.first(written)),
          "build-prefix-golden");
    check(std::ranges::all_of(frm::View(scratch).subspan(written),
          [](Octet x) { return x == trial_canary; }), "build-prefix-canary");
}

void check_header_encoder() {
    std::array<Octet, 16> encoded{};
    const auto dst = frm::Bytes(encoded);
    frm::store(dst.first(4), payload);
    frm::store(dst.subspan(4, 4), row_index);
    frm::store(dst.subspan(8, 4), 1);
    frm::store(dst.subspan(12, 2), 36);
    frm::store(dst.last(2), 36);
    check(encoded == compact_header, "compact-header-endian");
    frm::store(dst.subspan(12, 2), 4096);
    frm::store(dst.last(2), 4082);
    check(encoded == raw_header, "raw-header-endian");
}

void check_boundary(std::size_t runs, Trial& actual, Trial& expected) {
    const auto page = boundary_fixture(runs);
    expected.fill(0);
    expected[0] = static_cast<Octet>(page.size() - 2 * (runs - 1));
    for (std::size_t i = 1; i < runs; ++i) {
        expected[2 * i] = 2;
        expected[2 * i + 1] = static_cast<Octet>(i & 1);
    }
    const auto n = 2 * runs;
    verify_encoded(page, frm::View(expected).first(n), actual);
    const auto packed = runs <= 2040;
    check(frm::rounded(n) == (packed ? 4080u : 4096u), "boundary-placement");
    check(frm::selected_size(n) == (packed ? n : 4096u), "boundary-kind");
}

void check_dense_trial(Trial& actual, Trial& expected) {
    Page page{};
    for (std::size_t i = 0; i < page.size(); ++i) {
        const auto value = static_cast<Octet>(i & 255U);
        page[i] = value;
        expected[2 * i] = 1;
        expected[2 * i + 1] = value;
    }
    verify_encoded(page, frm::View(expected), actual);
    check(frm::selected_size(expected.size()) == page.size(), "dense-raw-kind");
}

void contract() {
    Wire wire{};
    Trial scratch{}, expected{};
    const auto storage = frm::Bytes(wire);
    auto output = Page{};
    const auto compact = compact_fixture();
    const auto raw = boundary_fixture(2041);

    check_header_encoder();
    verify_encoded(compact, frm::View(compact_record), scratch);
    check(frm::selected_size(compact_record.size()) == 36 &&
          frm::rounded(compact_record.size()) == 48, "compact-placement");
    check_boundary(2039, scratch, expected);
    check_boundary(2040, scratch, expected);
    check_boundary(2041, scratch, expected);
    check_dense_trial(scratch, expected);

    // The decode inputs are fixed golden bytes, not this invocation's encoder output.
    std::ranges::copy(compact_header, row(storage).begin());
    std::ranges::copy(compact_record, storage.subspan(payload, 36).begin());
    const auto compact_wire = frm::View(wire).first(payload + 48);
    const auto ce = frm::entry(compact_wire, row_index);
    check(ce.offset == payload && ce.used == 36 && ce.trial == 36, "compact-entry");
    frm::restore(compact_wire, row_index, frm::Bytes(output));
    check(output == compact, "compact-decode");

    std::ranges::copy(raw_header, row(storage).begin());
    std::ranges::copy(raw, storage.subspan(payload, raw.size()).begin());
    const auto raw_wire = frm::View(wire);
    const auto re = frm::entry(raw_wire, row_index);
    check(re.offset == payload && re.used == raw.size() && re.trial == 4082, "raw-entry");
    frm::restore(raw_wire, row_index, frm::Bytes(output));
    check(output == raw, "raw-decode");

    output.fill(output_canary);
    scratch.fill(trial_canary);
    refuses(frm::Fault::geometry,
            [&] { (void)frm::run_pairs(frm::View(compact), frm::Bytes(scratch).first(1)); },
            "reject-wrong-trial-extent");
    check(std::ranges::all_of(scratch, [](Octet x) { return x == trial_canary; }),
          "reject-scratch-unchanged");
    refuses(frm::Fault::geometry,
            [&] { frm::restore(raw_wire, row_index, frm::Bytes(output).first(4095)); },
            "reject-short-output");
    check(std::ranges::all_of(output, [](Octet x) { return x == output_canary; }),
          "reject-output-unchanged");

    row(storage)[8] = 0;  // generation 0 is outside this immutable research profile
    refuses(frm::Fault::entry,
            [&] { frm::restore(raw_wire, row_index, frm::Bytes(output)); },
            "reject-wrong-generation");
    check(std::ranges::all_of(output, [](Octet x) { return x == output_canary; }),
          "reject-stale-row-unchanged");

    std::ranges::copy(compact_header, row(storage).begin());
    std::ranges::copy(compact_record, storage.subspan(payload, 36).begin());
    storage[payload] = 0;  // zero-count default must fail rather than invent bytes
    refuses(frm::Fault::decode,
            [&] { frm::restore(compact_wire, row_index, frm::Bytes(output)); },
            "reject-empty-first-run");
    check(std::ranges::all_of(output, [](Octet x) { return x == output_canary; }),
          "reject-first-run-unchanged");
}

void split_contract() {
    Wire wire{};
    const auto storage = frm::Bytes(wire);
    std::ranges::copy(compact_header, row(storage).begin());
    std::ranges::copy(compact_record, storage.subspan(payload, 36).begin());
    const auto input = frm::View(wire).first(payload + 48);
    Page output{};

    // 128 + 128 decodes to the same 256 bytes as the writer's 255 + 1.
    storage[payload] = 128;
    storage[payload + 2] = 128;
    frm::restore(input, row_index, frm::Bytes(output));
    check(output == compact_fixture(), "alternate-split-decode");

    // Eighteen pairs fill this single-value page, but its canonical cost is 17.
    // Report the trial fault only after the accepted counts filled the destination.
    for (std::size_t at = 1; at < compact_record.size(); at += 2)
        storage[payload + at] = 0x11;
    output.fill(output_canary);
    refuses(frm::Fault::decode,
            [&] { frm::restore(input, row_index, frm::Bytes(output)); },
            "reject-redundant-split");
    check(std::ranges::all_of(output, [](Octet x) { return x == 0x11; }),
          "reject-redundant-split-full-output");
}
// These exact candidate-only active-span controls are maintained alongside
// the old row contract. The original marker below still describes only the
// original row vectors; every additional control must pass before printing.
namespace alias_controls {
using frm::Octet;using frm::Bytes;using frm::View;using frm::Fault;
using Storage=std::vector<Octet>;
constexpr std::size_t unit=frm::unit_bytes,source_bytes=frm::source_bytes;
constexpr std::size_t directory=frm::directory,prefix=frm::detail::max_selected_trial;
constexpr std::size_t scratch_bytes=2U*unit,solid_wire=directory+48U*frm::slots;
constexpr Octet canary=0xa7;
static_assert(unit==4096&&source_bytes==16777216&&directory==65536&&prefix==4080&&solid_wire==262144);
static_assert(static_cast<int>(Fault::geometry)==3&&static_cast<int>(Fault::decode)==7&&
              static_cast<int>(Fault::output)==14&&static_cast<int>(Fault::overlap)==15);
void need(bool x,const char* why){if(!x)throw std::logic_error(why);}
template<class Action>
void refuses(Fault expected,Action action){
    try{action();}catch(Fault actual){need(actual==expected,"fault priority");return;}
    throw std::logic_error("missing refusal");
}
bool same(View a,View b) noexcept {
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin(),b.end());
}
bool all(View region,Octet value=canary) noexcept {
    return std::all_of(region.begin(),region.end(),[value](auto x){return x==value;});
}
void scan_alias(){
    Storage body(3U*unit+3U,canary);
    auto bytes=Bytes{body};const auto initial=body;
    const std::array<std::array<std::size_t,2>,3> locations{{
        {{1,1}},{{1,unit}},{{scratch_bytes,1}}
    }};
    for(const auto& loc:locations){
        auto input=bytes.subspan(loc[0],unit);auto scratch=bytes.subspan(loc[1],scratch_bytes);
        refuses(Fault::overlap,[&]{(void)frm::run_pairs(input,scratch);});
        need(body==initial,"full scratch alias unchanged");
    }
    const std::array<std::array<std::size_t,2>,3> small{{
        {{1,1}},{{1,unit}},{{prefix,1}}
    }};
    for(const auto& loc:small){
        auto input=bytes.subspan(loc[0],unit);auto scratch=bytes.subspan(loc[1],prefix);
        refuses(Fault::overlap,[&]{(void)frm::detail::scan_pairs(input,scratch);});
        need(body==initial,"active prefix alias unchanged");
    }
    refuses(Fault::geometry,[&]{(void)frm::run_pairs(bytes.subspan(1,unit),bytes.subspan(1,1));});
    need(body==initial,"public scan geometry unchanged");
    refuses(Fault::geometry,[&]{(void)frm::detail::scan_pairs(bytes.subspan(1,unit-1U),bytes.subspan(1,prefix));});
    need(body==initial,"detail scan geometry unchanged");
    std::array<Octet,34> pair{};
    for(std::size_t k=0;k<17;++k){pair[2U*k]=static_cast<Octet>(k<16?255U:16U);pair[2U*k+1U]=0x19;}
    const std::array<std::array<std::size_t,2>,2> adjacent{{{{1,unit+1U}},{{scratch_bytes+1U,1}}}};
    for(const auto& loc:adjacent){
        std::fill(body.begin(),body.end(),canary);
        auto input=bytes.subspan(loc[0],unit);auto scratch=bytes.subspan(loc[1],scratch_bytes);
        std::fill(input.begin(),input.end(),Octet{0x19});
        need(frm::run_pairs(input)==34U&&frm::run_pairs(input,scratch)==34U&&
             same(View{scratch}.first(34),pair)&&all(View{scratch}.subspan(34))&&
             all(input,0x19)&&body.front()==canary&&body.back()==canary&&body[body.size()-2U]==canary,
             "adjacent scan + count-only");
    }
}
void le(Bytes out,std::size_t value){
    for(auto& q:out){q=static_cast<Octet>(value&255U);value>>=8U;}
    need(value==0,"independent LE field");
}
Storage solid_reference(Storage& plain){
    plain.assign(source_bytes,0);Storage wire(solid_wire,0);
    for(std::size_t slot=0;slot<frm::slots;++slot){
        const auto offset=directory+48U*slot;
        const auto row=Bytes{wire}.subspan(16U*slot,16U);
        le(row.first(4),offset);le(row.subspan(4,4),slot);le(row.subspan(8,4),1);
        le(row.subspan(12,2),34);le(row.subspan(14,2),34);
        const auto inc=1U+2U*(slot/256U);
        std::size_t position=0;
        for(std::size_t run=0;run<17;++run){
            const auto count=run<16?255U:16U;
            const auto value=static_cast<Octet>((slot+run*inc)&255U);
            std::fill_n(plain.data()+slot*unit+position,count,value);position+=count;
            wire[offset+2U*run]=static_cast<Octet>(count);wire[offset+2U*run+1U]=value;
        }
        need(position==unit,"independent solid unit");
    }
    return wire;
}
void build_alias(const Storage& plain,const Storage& expected){
    constexpr std::size_t raw_begin=1U,raw_end=raw_begin+source_bytes;
    constexpr auto arena_end=raw_end+solid_wire;
    Storage body(source_bytes+solid_wire+scratch_bytes+3U,canary);
    auto bytes=Bytes{body};
    // Pairwise raw/arena, raw/active-prefix, arena/active-prefix; one edge
    // byte and one contained active span for each, all valid extents.
    const std::array<std::array<std::size_t,3>,6> cases{{
        {{raw_begin,raw_end-1U,arena_end}},
        {{raw_begin,raw_begin,arena_end}},
        {{raw_begin,raw_end-1U+scratch_bytes,raw_end-1U}},
        {{raw_begin,raw_end,raw_begin}},
        {{raw_begin,raw_end,arena_end-1U}},
        {{raw_begin,raw_end,raw_end}}
    }};
    for(const auto& c:cases){
        auto raw=bytes.subspan(c[0],source_bytes);auto arena=bytes.subspan(c[1],solid_wire);
        auto scratch=bytes.subspan(c[2],scratch_bytes);
        refuses(Fault::overlap,[&]{(void)frm::build(raw,arena,scratch);});
        need(all(body),"build complete alias unchanged");
    }
    auto raw=bytes.subspan(raw_begin,source_bytes);auto arena=bytes.subspan(raw_begin,solid_wire);
    auto scratch=bytes.subspan(arena_end,scratch_bytes);
    refuses(Fault::geometry,[&]{(void)frm::build(raw.first(source_bytes-1U),arena,scratch);});
    need(all(body),"build source extent priority");
    refuses(Fault::geometry,[&]{(void)frm::build(raw,arena,scratch.first(scratch_bytes-1U));});
    need(all(body),"build scratch extent priority");
    // Active scratch is exactly adjacent to one other role in each case.
    // The full scratch's unused tail aliases the start of raw or arena,
    // a historically harmless relationship for this original active helper.
    const std::array<std::array<std::size_t,3>,2> adjacent{{
        {{1U+prefix,1U+prefix+source_bytes,1U}},
        {{1U,1U+source_bytes+prefix,1U+source_bytes}}
    }};
    const frm::Price billed{34U*frm::slots,34U*frm::slots,14U*frm::slots,solid_wire};
    for(const auto& c:adjacent){
        std::fill(body.begin(),body.end(),canary);
        auto input=bytes.subspan(c[0],source_bytes);auto output=bytes.subspan(c[1],solid_wire);
        auto trial=bytes.subspan(c[2],scratch_bytes);
        frm::generate(frm::Fixture::solid,input);
        need(same(input,plain)&&frm::price(input)==billed,"independent full prepared input");
        need(frm::build(input,output,trial)==billed&&same(input,plain)&&same(output,expected),
             "complete tail-only alias build");
        need(same(View{trial}.first(34),View{expected}.subspan(solid_wire-48U,34U))&&
             all(View{trial}.subspan(34,prefix-34U))&&body.front()==canary,
             "active scratch exact and leading guard");
        const auto end=(std::max)(c[0]+source_bytes,(std::max)(c[1]+solid_wire,c[2]+prefix));
        need(all(View{body}.subspan(end)),"following guard");
    }
}
Storage raw_reference(Storage& page){
    Storage wire(directory+unit,0);page.resize(unit);
    for(std::size_t i=0;i<unit;++i)page[i]=static_cast<Octet>(i&255U);
    auto row=Bytes{wire}.first(16);
    le(row.first(4),directory);le(row.subspan(4,4),0);le(row.subspan(8,4),1);
    le(row.subspan(12,2),unit);le(row.subspan(14,2),scratch_bytes);
    std::copy(page.begin(),page.end(),wire.begin()+static_cast<std::ptrdiff_t>(directory));
    return wire;
}
void restore_alias(View wire,View page,bool packed){
    constexpr std::size_t arena_at=unit+1U;
    Storage body(arena_at+wire.size()+unit+2U,canary);
    auto bytes=Bytes{body};auto arena=bytes.subspan(arena_at,wire.size());
    const auto refresh=[&]{std::fill(body.begin(),body.end(),canary);std::copy(wire.begin(),wire.end(),arena.begin());};
    refresh();const auto initial=body;
    const std::array<std::size_t,4> locations{arena_at,arena_at+directory,arena_at-unit+1U,
                                            arena_at+wire.size()-1U};
    for(auto first:locations){
        refuses(Fault::overlap,[&]{frm::restore(arena,0,bytes.subspan(first,unit));});
        need(body==initial,"restore whole arena alias unchanged");
    }
    if(packed){
        refuses(Fault::overlap,[&]{frm::restore(arena,0,bytes.subspan(arena_at+directory+48U,unit));});
        need(body==initial,"neighbor output alias unchanged");
    }
    refuses(Fault::geometry,[&]{frm::restore(arena,0,bytes.subspan(arena_at,unit-1U));});
    need(body==initial,"restore extent priority");
    refuses(Fault::entry,[&]{frm::restore(arena,frm::slots,bytes.subspan(arena_at,unit));});
    need(body==initial,"restore index priority");
    arena[8]=0;const auto invalid=body;
    refuses(Fault::entry,[&]{frm::restore(arena,0,bytes.subspan(arena_at,unit));});
    need(body==invalid,"restore entry priority");
    const std::array<std::size_t,2> adjacent{arena_at-unit,arena_at+wire.size()};
    for(auto first:adjacent){
        refresh();auto output=bytes.subspan(first,unit);
        frm::restore(arena,0,output);
        need(same(output,page)&&same(arena,wire),"adjacent full restore and immutable full arena");
        for(std::size_t i=0;i<body.size();++i){
            if(i>=arena_at&&i-arena_at<wire.size())continue;
            if(i>=first&&i-first<unit)continue;
            need(body[i]==canary,"restore outer guard");
        }
    }
}
void run() {
    scan_alias();
    Storage full_plain;const auto full_solid=solid_reference(full_plain);
    build_alias(full_plain,full_solid);
    restore_alias(full_solid,View{full_plain}.first(unit),true);
    Storage raw_page;const auto raw_wire=raw_reference(raw_page);
    restore_alias(raw_wire,raw_page,false);
}
} // namespace alias_controls

} // namespace

int main(int argc, char**) {
    if (argc != 1) return 2;
    try {
        contract();
        split_contract(); // Additional invariant; the frozen stdout describes the original wire vectors.
        alias_controls::run(); // Full active-span controls; the frozen row marker is unchanged.
    } catch (const Failed& f) {
        std::fprintf(stderr, "FRM1 wire contract failed: %s\n", f.name);
        return 3;
    } catch (...) {
        return 4;
    }
    return std::puts("FRM1_WIRE1_OK rows=2 packed=36 boundary=4080/4082 rejects=4") < 0 ||
           std::fflush(stdout) != 0 ? 5 : 0;
}
