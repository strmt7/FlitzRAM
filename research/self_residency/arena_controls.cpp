// FRM1: private, synthetic, self-only. No timing scores or system-store claims.
#include "arena.hpp"
#include "probe.hpp"

#include <cstdio>
#include <cstring>

namespace {
using namespace frm;

struct Witness {
    std::size_t slot;
    std::size_t offset;
    const char* source;
    const char* record;
};

struct Expected {
    Fixture fixture;
    const char* label;
    Price price;
    const char* raw_sha;
    const char* packed_sha;
    Witness witnesses[5];
};

// Independent scalar commitments. No frame or input payload is retained here.
constexpr Expected cases[] = {
    {Fixture::solid, "short", {139264, 139264, 57344, 262144},
     "84eccdb299dc88980d8013036f944aa0150bcd91b01441e8c02543e069c25617",
     "4b33feea6dc552845f70300a170bed96ee4753db381ccd14e19c8bc28f0c3247", {
         {0, 65536, "16b2b220b754653b80b4c41fabd733afee570b95c5aad66f5899114412374981",
          "be51b29815b1c876669b29407c687cb1d268a6f2580238c4a02f476902a25824"},
         {1, 65584, "c7a6bf525499eb276cf78151583f820b4785abac55e74845f2a79c9634af2eba",
          "3459b8e6de1334aae429c727d070450b7e43df36aad8653d91d3231d736521fe"},
         {15, 66256, "bd583d222964f3e4e2f544008d2f1c529c51f09669b07f66897555fcd9f56e37",
          "c38ab22fc88c03be14f18fd2939d8207912b616338f5675114978ebe1a03a2e0"},
         {256, 77824, "2a91f92d92dd814caef1aa550ec123ce8cdd785284d5f0d8368220915cb70a14",
          "9514415e9e9f7922ef80e449c6e14ae8886d8dacf9f30a31d2e8523bd8c9f347"},
         {4095, 262096, "64c54e828a0e416547a18d17474efff97eddea9f3dafa98ee28e5a5127391c1f",
          "ef8ef91f61671078d9e827beff697ed0054ae6dcb1009d176e39cced2002daa8"}
     }},
    {Fixture::m14, "m14", {29377536, 14697472, 7168, 14770176},
     "3b71d754db69ae875dbd17dabb43332f6f160ef028efd7935c8afb0d1814ea50",
     "4c5a8a103f5f128efae1f6d5f422a3b27d713eea143e0452e8f2aa09c7d81f2d", {
         {0, 65536, "16b2b220b754653b80b4c41fabd733afee570b95c5aad66f5899114412374981",
          "be51b29815b1c876669b29407c687cb1d268a6f2580238c4a02f476902a25824"},
         {1, 65584, "c7a6bf525499eb276cf78151583f820b4785abac55e74845f2a79c9634af2eba",
          "3459b8e6de1334aae429c727d070450b7e43df36aad8653d91d3231d736521fe"},
         {15, 118880, "24f01051b9c89384bde47394c26b05c49cc16ff01bfb4a2436d083b3f4199f54",
          "24f01051b9c89384bde47394c26b05c49cc16ff01bfb4a2436d083b3f4199f54"},
         {256, 984576, "2a91f92d92dd814caef1aa550ec123ce8cdd785284d5f0d8368220915cb70a14",
          "9514415e9e9f7922ef80e449c6e14ae8886d8dacf9f30a31d2e8523bd8c9f347"},
         {4095, 14766080, "17fb393f5b87541bf22c7ca3c7aff6c2f7cdbbf2b1ed21c5ea36bd4263431f54",
          "17fb393f5b87541bf22c7ca3c7aff6c2f7cdbbf2b1ed21c5ea36bd4263431f54"}
     }},
    {Fixture::m15, "m15", {31465984, 15737344, 3584, 15806464},
     "9a14c41b2eebc23d809104dbd5090a90f3a712a6c366fd0effadda050925b58b",
     "a17de2074064f204d4f324e9d0183b24bc54de7e1246ea457a895957d067f31e", {
         {0, 65536, "16b2b220b754653b80b4c41fabd733afee570b95c5aad66f5899114412374981",
          "be51b29815b1c876669b29407c687cb1d268a6f2580238c4a02f476902a25824"},
         {1, 65584, "22250e12fcdfd3b338e9fcad5848a7225a8d39646f3d071ab9dac6dfd4fe0b8d",
          "22250e12fcdfd3b338e9fcad5848a7225a8d39646f3d071ab9dac6dfd4fe0b8d"},
         {15, 122928, "24f01051b9c89384bde47394c26b05c49cc16ff01bfb4a2436d083b3f4199f54",
          "24f01051b9c89384bde47394c26b05c49cc16ff01bfb4a2436d083b3f4199f54"},
         {256, 1049344, "2a91f92d92dd814caef1aa550ec123ce8cdd785284d5f0d8368220915cb70a14",
          "9514415e9e9f7922ef80e449c6e14ae8886d8dacf9f30a31d2e8523bd8c9f347"},
         {4095, 15802368, "17fb393f5b87541bf22c7ca3c7aff6c2f7cdbbf2b1ed21c5ea36bd4263431f54",
          "17fb393f5b87541bf22c7ca3c7aff6c2f7cdbbf2b1ed21c5ea36bd4263431f54"}
     }},
    {Fixture::narrow, "near", {16711680, 16711680, 0, 16777216},
     "0babe0a0e7580f30ff04abb3537493988e8be54634848a660678608c48d01895",
     "830f327732d3e3d920414a4193058c0dd6b07b75711fc9dcc258a446a728cfdf", {
         {0, 65536, "2015c484a08aaf6f8f6a534f2e1e7cfb08b12a5f4dd38285f445e2fd4aed79d6",
          "53d0479e65e38fbe423212d29c936a52879b762de2b69e24de7363b56db4eade"},
         {1, 69616, "4b70fbc91277238c7b2a63e042b5f7b894076b963b4d24a4a3b927ed15781a93",
          "ead6f4a90d752ad187e4b9a605d4c4875e913058752a44bf415cf5e64f6263a4"},
         {15, 126736, "763c52aed491706a9d0eb2e9508236086d5516002fb231cffe1222e0da130ef9",
          "63fc0ef86ab4efc11bde1287f42bc603bf736f9aeee394d10e296e65c80e264f"},
         {256, 1110016, "7ae1336b54a56ae502e4a5b140aaeca6aee6fc1e238e5eb38580616b952e6b22",
          "d63715c54fc8306d1bba945ea7f5086e96dfac1c5b506a4dca60833bb90c41c3"},
         {4095, 16773136, "b80eb90ebb049284477040693ed33f27ea3877579e4155aea56b265a8376e63f",
          "26b604678184c2f1bfb2fa95a321fb34a04d57ba35709ffc462be6670e39dcb0"}
     }},
    {Fixture::ramp, "ramp", {33554432, 16777216, 0, 16842752},
     "a516dedca640e807abe6e1a66f43e710b9cb3d07723669fb78be6a4a897118e0",
     "2104ea2a11a754ea2e2fa128cb3abb99a692e6492f0f3e0370012168ef2124e2", {
         {0, 65536, "c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193",
          "c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193"},
         {1, 69632, "22250e12fcdfd3b338e9fcad5848a7225a8d39646f3d071ab9dac6dfd4fe0b8d",
          "22250e12fcdfd3b338e9fcad5848a7225a8d39646f3d071ab9dac6dfd4fe0b8d"},
         {15, 126976, "24f01051b9c89384bde47394c26b05c49cc16ff01bfb4a2436d083b3f4199f54",
          "24f01051b9c89384bde47394c26b05c49cc16ff01bfb4a2436d083b3f4199f54"},
         {256, 1114112, "6c1eb2a3c4696aba55b734662bf880a5702b288a82ca0f8b9f72eeb8f2cffd07",
          "6c1eb2a3c4696aba55b734662bf880a5702b288a82ca0f8b9f72eeb8f2cffd07"},
         {4095, 16838656, "17fb393f5b87541bf22c7ca3c7aff6c2f7cdbbf2b1ed21c5ea36bd4263431f54",
          "17fb393f5b87541bf22c7ca3c7aff6c2f7cdbbf2b1ed21c5ea36bd4263431f54"}
     }}
};

// Independent byte position formula. In narrow, the pairs start at run 16.
void verify_slot(Fixture fixture, std::size_t i, View unit) {
    ensure(i < 4096 && unit.size() == 4096, Fault::geometry);
    const auto n = fixture == Fixture::solid ? 16U :
                   fixture == Fixture::m14 ? 2U : fixture == Fixture::m15 ? 1U : 0U;
    for (std::size_t j = 0; j < unit.size(); ++j) {
        const auto k = i % 16 < n ? j / 255 :
                       fixture == Fixture::narrow ? (j < 48 ? j / 3 : 16 + (j - 48) / 2) : j;
        const auto value = static_cast<Octet>((i % 256 + (1 + 2 * (i / 256)) * k) % 256);
        ensure(unit[j] == value, Fault::identity);
    }
}

void validate_pair(const Expected& test, Bytes raw, Bytes packed, Bytes workspace) {
    auto decoded = workspace.subspan(8192, 4096);
    std::size_t next = 65536;
    for (std::size_t i = 0; i < 4096; ++i) {
        auto unit = raw.subspan(i * 4096, 4096);
        verify_slot(test.fixture, i, unit);
        const auto m = entry(packed, i);
        const bool small = test.fixture == Fixture::solid ||
                           (test.fixture == Fixture::m14 && i % 16 < 2) ||
                           (test.fixture == Fixture::m15 && i % 16 == 0);
        const auto trial = small ? 34U : test.fixture == Fixture::narrow ? 4080U : 8192U;
        const auto selected = trial < 4096 ? trial : 4096U;
        ensure(m.offset == next && m.used == selected && m.trial == trial, Fault::geometry);
        next += small ? 48U : selected;
        for (auto b : packed.subspan(m.offset + m.used, next - m.offset - m.used))
            ensure(b == 0, Fault::padding);
        restore(packed, i, decoded);
        ensure(std::memcmp(unit.data(), decoded.data(), 4096) == 0, Fault::identity);
    }
    ensure(next == packed.size(), Fault::geometry);
    for (const auto& w : test.witnesses) {
        const auto m = entry(packed, w.slot);
        ensure(m.offset == w.offset, Fault::geometry);
        verify_sha(raw.subspan(w.slot * 4096, 4096), w.source);
        verify_sha(packed.subspan(m.offset, m.used), w.record);
    }
    verify_sha(raw, test.raw_sha);
    verify_sha(packed, test.packed_sha);
}

void retrieve(Fixture fixture, bool keep_packed, View live, Bytes scratch) {
    // Multiplication by an odd number modulo 2^12 permutes every slot.
    for (std::size_t j = 0; j < 4096; ++j) {
        const auto i = (4051 * j + 17) % 4096;
        if (keep_packed) restore(live, i, scratch);
        else std::memcpy(scratch.data(), live.data() + i * 4096, 4096);
        verify_slot(fixture, i, scratch);
    }
}

void observe(const Expected& test, bool keep_packed) {
    ensure(selected_size(4080) == 4080 && selected_size(4082) == 4096 &&
           selected_size(4096) == 4096 && selected_size(8192) == 4096, Fault::geometry);
    Region raw, packed, scratch;
    Timeline timeline{};
    timeline.prepare();
    timeline.sample('B');

    raw.acquire(16777216);
    generate(test.fixture, raw.bytes());
    verify_sha(raw.bytes(), test.raw_sha);
    const auto planned = price(raw.bytes());
    ensure(planned == test.price, Fault::geometry);
    packed.acquire(planned.total);
    scratch.acquire(12288);
    ensure(build(raw.bytes(), packed.bytes(), scratch.bytes().first(8192)) == planned,
           Fault::geometry);
    validate_pair(test, raw.bytes(), packed.bytes(), scratch.bytes());
    raw.touch();
    packed.touch();
    scratch.touch();
    timeline.sample('X');

    auto& live = keep_packed ? packed : raw;
    auto& other = keep_packed ? raw : packed;
    const auto retained = keep_packed ? planned.total : std::size_t{16777216};
    other.release();
    scratch.release();
    ensure(!other.active() && !scratch.active() && live.size() == retained, Fault::release);
    live.touch();
    timeline.sample('S');

    scratch.acquire(4096);
    retrieve(test.fixture, keep_packed, live.bytes(), scratch.bytes());
    verify_sha(live.bytes(), keep_packed ? test.packed_sha : test.raw_sha);
    timeline.sample('R');
    scratch.release();
    live.release();
    ensure(!raw.active() && !packed.active() && !scratch.active(), Fault::release);
    timeline.sample('T');

    // No formatting, diagnostics or stored results until the last sample.
    ensure(std::printf("FRM1 fixture=%s retained=%s raw_sha=%s packed_sha=%s\n",
                       test.label, keep_packed ? "packed" : "raw", test.raw_sha,
                       test.packed_sha) > 0, Fault::output);
    ensure(std::printf("trial=%zu selected=%zu record_pad=%zu index=65536 raw=16777216 "
                       "packed=%zu held=%zu overlap_with_scratch=%zu build_scratch=12288 "
                       "read_scratch=4096 spare=0 owners=%zu timeline=%zu\n",
                       planned.trial, planned.payload, planned.padding, planned.total,
                       retained, 16777216 + planned.total + 12288, 3 * sizeof(Region),
                       sizeof(Timeline)) > 0, Fault::output);
    timeline.print();
    ensure(std::puts("FRM1_CONTROL_OK") >= 0 && std::fflush(stdout) == 0, Fault::output);
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 3) {
            const bool packed = std::strcmp(argv[2], "packed") == 0;
            if (packed || std::strcmp(argv[2], "raw") == 0) {
                for (const auto& test : cases) {
                    if (std::strcmp(argv[1], test.label) == 0) {
                        observe(test, packed);
                        return 0;
                    }
                }
            }
        }
        return 2;
    } catch (frm::Fault code) {
        return static_cast<int>(code);
    } catch (...) {
        return 127;
    }
}
