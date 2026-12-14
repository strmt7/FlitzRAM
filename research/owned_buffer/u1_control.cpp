// Private FR-U1/C1: no-argument correctness control. Never a latency or memory sample.
#include "u1_owners.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <type_traits>

namespace {
using namespace flitzram::research;
using namespace fr_u1;

struct Mismatch {};
void check(bool ok) {
    if (!ok) throw Mismatch{};
}
template<class Error, class Fn>
void rejects(Error expected, Fn action) {
    try { action(); }
    catch (Error found) { check(found == expected); return; }
    throw Mismatch{};
}

void le(Directory& d, std::size_t offset, unsigned count, std::size_t value) {
    for (unsigned i = 0; i < count; ++i) {
        d.at(offset + i) = static_cast<unsigned char>(value & 255u);
        value >>= 8;
    }
    check(value == 0);
}

Directory directory(std::size_t n) {
    Directory d{};
    le(d, 0, 4, 1);
    le(d, 4, 4, 3);
    le(d, 8, 4, n);
    le(d, 12, 4, 272);
    const unsigned char labels[] = {'L','u','N','d','Z','s'};
    std::copy_n(labels, 6, d.begin() + 18);
    std::fill(d.begin() + 528, d.end(), static_cast<unsigned char>(255));
    for (std::size_t rank = 0; rank < n; ++rank) {
        const auto key = ((rank + 1) * 272 - 1) / n;
        le(d, 528 + 2 * key, 2, rank);
    }
    return d;
}

Bytes sample(std::size_t id, std::size_t rank) {
    Bytes b(4096);
    if (rank % 2) {
        for (std::size_t k = 0; k < 4096; ++k) b[k] = static_cast<unsigned char>(1 + k % 2);
        b.at(5 * id + 1) = 3;
    } else {
        b.at(5 * id + 1) = 1;
        b.at(5 * id + 2) = 2;
        b.at(5 * id + 3) = 3;
    }
    return b;
}

Bytes suffix() {
    Bytes b(3081);
    for (std::size_t i = 0; i < b.size(); ++i)
        b[i] = static_cast<unsigned char>((i * 7 + 5) % 251);
    return b;
}

template<class G>
auto install(G& g, std::size_t slot, View v) {
    if constexpr (std::is_same_v<G, Raw>) return g.put(slot, v, 16);
    else return g.put(slot, v);
}
template<class G>
void tickets() {
    G a, b;
    const auto x = sample(0, 0), y = sample(1, 1);
    const auto previous = install(a, 0, x);
    const auto neighbor = install(a, 1, y);
    const auto foreign = install(b, 0, x);
    rejects(PoolFailure::ticket, [&] { (void)a.read(typename G::Ticket{}); });
    rejects(PoolFailure::ticket, [&] { (void)a.read(foreign); });
    rejects(PoolFailure::unit, [&] { (void)install(a, 0, View(y).first(4095)); });
    rejects(PoolFailure::index, [&] { (void)install(a, 16, x); });
    auto detached = a.read(previous);
    check(detached == x && a.read(neighbor) == y);
    detached.front() = 10;
    check(a.read(previous) == x);
    if constexpr (std::is_same_v<G, Raw>) {
        rejects(PoolFailure::index, [&] { (void)a.put(0, y, 15); });
        check(a.read(previous) == x);
    }
    const auto replacement = sample(2, 1);
    const auto current = install(a, 0, replacement);
    rejects(PoolFailure::ticket, [&] { (void)a.read(previous); });
    check(a.read(current) == replacement && a.read(neighbor) == y && b.read(foreign) == x);
    check(detached.front() == 10);
}

template<class G>
void invalid() {
    const auto good = directory(17);
    const auto bad = [&](std::size_t offset, unsigned count, std::size_t value) {
        auto d = good;
        le(d, offset, count, value);
        rejects(Fault::table, [&] { (void)Index<G>{d}; });
    };
    bad(0, 4, 2);
    bad(4, 4, 0);
    bad(4, 4, 256);
    bad(8, 4, 0);
    bad(8, 4, 273);
    bad(8, 4, 16);
    bad(12, 4, 271);
    bad(16, 1, 1);
    bad(18, 1, 'l');
    bad(19, 1, 'U');
    bad(20, 2, 0x754c);
    bad(20, 1, 'A');
    bad(527, 1, 1);
    bad(528 + 2 * 15, 2, 1);
    bad(528 + 2 * 31, 2, 0);
    bad(528 + 2 * 271, 2, 65535);
    rejects(Fault::tail, [&] { (void)Text<G>{Bytes(3080)}; });
    rejects(Fault::tail, [&] { (void)Text<G>{Bytes(3082)}; });
    rejects(Fault::size, [&] { (void)Dense<G>{0}; });
    rejects(Fault::size, [&] { (void)Dense<G>{548}; });

    Index<G> map(good);
    const auto x = sample(547 + 15, 0);
    rejects(Fault::key, [&] { (void)map.read(272); });
    rejects(Fault::key, [&] { map.put(272, x); });
    rejects(Fault::missing, [&] { map.put(0, x); });
    rejects(PoolFailure::ticket, [&] { (void)map.read(15); });
    map.put(15, x);
    rejects(PoolFailure::unit, [&] { map.put(15, View(x).first(4095)); });
    rejects(Fault::value, [&] { map.put(15, Bytes(4096)); });
    auto broken = x;
    broken.back() = 4;
    rejects(Fault::value, [&] { map.put(15, broken); });
    rejects(Fault::key, [&] { (void)map.dense().read(17); });
    check(map.read(15) == x && map.matches(good));
    auto missing = map.read(0);
    check(missing == Bytes(4096));
    missing.front() = 4;
    check(map.read(0) == Bytes(4096));
}

void zeros(Bytes& wire, std::size_t count) {
    const auto pairs = count / 255;
    for (std::size_t j = 0; j < pairs; ++j) wire.insert(wire.end(), {255, 0});
    if (count % 255) wire.insert(wire.end(), {static_cast<unsigned char>(count % 255), 0});
}

struct Bill {
    std::size_t slabs{}, nominal{}, spare{};
    bool operator==(const Bill&) const = default;
};

template<class G>
Bill inspect(const Dense<G>& data, bool map, std::size_t count) {
    constexpr bool raw = std::is_same_v<G, Raw>;
    Bill bill{};
    check(data.size() == count);
    const auto groups = (count + 15) / 16;
    for (std::size_t g = 0; g < groups; ++g) {
        const auto& owner = data.group(g);
        const auto live = (std::min)(count - 16 * g, std::size_t{16});
        std::size_t bytes = 0, runs = 0, plain = 0;
        Bytes wire;
        wire.reserve(65536);
        for (std::size_t k = 16 * g; k < 16 * g + live; ++k) {
            const auto id = map ? 547 + ((k + 1) * 272 - 1) / count : k;
            if (raw || k % 2) {
                const auto b = sample(id, k);
                wire.insert(wire.end(), b.begin(), b.end());
                ++plain;
                if (!raw) runs += 8192;
                bytes += 4096;
            } else {
                const auto start = wire.size();
                zeros(wire, 5 * id + 1);
                wire.insert(wire.end(), {1, 1, 1, 2, 1, 3});
                zeros(wire, 4092 - 5 * id);
                check(wire.size() == start + 40 || wire.size() == start + 42);
                bytes += wire.size() - start;
                runs += wire.size() - start;
                wire.resize(start + 48);
            }
        }
        const auto aligned = wire.size();
        wire.resize((aligned + 4095) / 4096 * 4096);
        check(owner.snapshot() == wire);
        const auto l = owner.ledger();
        check(l.live == live && l.raw == plain && l.candidates == runs);
        check(l.payload == bytes && l.record_pad == aligned - bytes && l.slab_pad == wire.size() - aligned);
        check(l.capacity >= wire.size() && l.spare == l.capacity - wire.size());
        check(l.index == (raw ? 0u : 64u) && l.descriptors == (raw ? 128u : 192u));
        check(l.control == 24 && l.retained() == sizeof(G) + l.capacity);
        bill.slabs += wire.size() / 4096;
        bill.nominal += sizeof(G) + wire.size();
        bill.spare += l.spare;
    }
    bill.nominal += count * sizeof(typename G::Ticket);
    return bill;
}

template<class G>
Bill restore_text(const Text<G>& text, std::size_t& reads) {
    for (std::size_t k = 0; k < 547; ++k) {
        check(text.pages.read(k) == sample(k, k));
        ++reads;
    }
    check(text.matches(suffix()) && text.capacity() >= 3081);
    auto bill = inspect(text.pages, false, 547);
    bill.nominal += sizeof(Bytes) + 3081;
    bill.spare += text.capacity() - 3081;
    return bill;
}

struct Report {
    char arm;
    std::size_t n, writes, reads, gaps;
    Bill text, map;
};

template<class G>
Report exercise(std::size_t n) {
    constexpr bool raw = std::is_same_v<G, Raw>;
    Report r{raw ? 'A' : 'P', n, 0, 0, 0, {}, {}};
    auto tail = suffix();
    Text<G> text(tail);
    tail.back() = 255;
    for (std::size_t k = 0; k < 547; ++k) {
        auto page = sample(k, k);
        text.pages.put(k, page);
        page.front() = 255;
        ++r.writes;
    }
    rejects(Fault::key, [&] { text.pages.put(547, sample(0, 0)); });
    rejects(Fault::key, [&] { (void)text.pages.read(547); });
    r.text = restore_text(text, r.reads);
    {
        auto d = directory(n);
        Index<G> map(d);
        d.front() = 255;
        check(map.matches(directory(n)));
        for (std::size_t p = 0; p < 272; ++p) {
            const auto rank = p * n / 272;
            if ((p + 1) * n / 272 == rank) continue;
            auto page = sample(547 + p, rank);
            map.put(p, page);
            page.back() = 255;
            ++r.writes;
        }
        check(restore_text(text, r.reads) == r.text);
        for (std::size_t p = 0; p < 272; ++p) {
            const auto rank = p * n / 272;
            const bool gap = (p + 1) * n / 272 == rank;
            check(map.read(p) == (gap ? Bytes(4096) : sample(547 + p, rank)));
            r.gaps += gap ? 1u : 0u;
            ++r.reads;
        }
        r.map = inspect(map.dense(), true, n);
        r.map.nominal += 1072;
    }
    check(restore_text(text, r.reads) == r.text);
    check(r.writes == 547 + n && r.gaps == 272 - n && r.reads == 1913);
    return r;
}
} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        tickets<Raw>();
        tickets<OwnedPool>();
        invalid<Raw>();
        invalid<OwnedPool>();
        std::array<Report, 8> results{};
        std::size_t at = 0;
        for (std::size_t n : {1u, 16u, 17u, 272u}) {
            results.at(at++) = exercise<Raw>(n);
            results.at(at++) = exercise<OwnedPool>(n);
        }
        for (const auto& r : results) {
            if (std::printf("%c|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu\n",
                r.arm, r.n, r.writes, r.reads, r.gaps, r.text.slabs, r.map.slabs,
                r.text.nominal, r.map.nominal, r.text.spare, r.map.spare) < 0) return 4;
        }
        return std::puts("OK FRU1C1") < 0 || std::fflush(stdout) != 0 ? 4 : 0;
    } catch (...) {
        return 3;
    }
}
