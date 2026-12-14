// FR-U1/M1: opt-in x64, one synthetic process and one implementation per run.
// Build in an otherwise empty directory with the five pinned local headers.
#include "probe.hpp"
#include <jobapi.h>
#include "u1_owners.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <type_traits>

namespace {
using fr_u1::Bytes;
using fr_u1::Directory;
using fr_u1::Index;
using fr_u1::OwnedPool;
using fr_u1::Raw;
using fr_u1::Text;
using fr_u1::View;
using Size = std::size_t;
using Octet = unsigned char;
using Page = std::array<Octet, 4096>;
using Tail = std::array<Octet, 3081>;

static_assert(sizeof(frm::Timeline) == 424 && sizeof(frm::Snapshot) == 80);
enum class Stop { job = 20, budget, table, capacity, bill, restored, output };
void require(bool ok, Stop why) { if (!ok) throw why; }

// A cumulative request screen for this fixed test, not a limit on the product.
// Authentication, host/caller headroom, boot and both EOFs remain external.
class Budget final {
    static constexpr Size MiB = 1048576;
    static constexpr Size D = 128 * MiB;
    static constexpr Size G = 16 * MiB;
    static constexpr Size P = 192 * MiB;
    Size entry_{};
    Size charged_{};
    static void direct() {
        BOOL in_job = TRUE;
        require(::IsProcessInJob(::GetCurrentProcess(), nullptr, &in_job) != 0 &&
                in_job == FALSE, Stop::job);
    }
public:
    Budget() {
        direct();
        frm::Snapshot s{};
        s.read();
        entry_ = s.private_commit;
        require(entry_ < 48 * MiB && s.peak_commit <= entry_ + G, Stop::budget);
    }
    void add(Size n) {
        require(n <= D - charged_, Stop::budget);
        charged_ += n;
    }
    void checkpoint() const {
        direct();
        frm::Snapshot s{};
        s.read();
        require(s.peak_commit <= P && s.peak_commit <= entry_ + charged_ + G &&
                P - s.private_commit > D - charged_ + G, Stop::budget);
    }
    Size entry() const { return entry_; }
    Size charged() const { return charged_; }
};

// One scratch copy of a page and the two small fixed references. No corpus.
struct Scratch {
    Page page{};
    Tail tail{};
    Directory directory{};

    Scratch() {
        Size next = 5;
        for (auto& b : tail) {
            b = static_cast<Octet>(next);
            next = (next + 7) % 251;
        }
        directory[0] = 1;
        directory[4] = 3;
        for (Size i : {8u, 12u}) {
            directory[i] = 16;
            directory[i + 1] = 1;
        }
        std::memcpy(directory.data() + 18, "LuNdZs", 6);
        for (Size i = 0; i < 272; ++i) {
            directory[528 + 2 * i] = static_cast<Octet>(i % 256);
            directory[529 + 2 * i] = static_cast<Octet>(i / 256);
        }
        // Touch all bytes of the reference storage before baseline.
        for (Size i = 0; i < page.size(); ++i)
            page[i] = static_cast<Octet>(i & 255);
        frm::verify_sha(page, "c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193");
    }

    void make(Size id) {
        const Size rank = id < 547 ? id : id - 547;
        const Size pos = 5 * id + 1;
        if (rank % 2 == 0) {
            page.fill(0);
            page[pos] = 1;
            page[pos + 1] = 2;
            page[pos + 2] = 3;
        } else {
            for (Size i = 0; i < page.size(); i += 2) {
                page[i] = 1;
                page[i + 1] = 2;
            }
            page[pos] = 3;
        }
    }

    template<class G>
    void references(const Text<G>& text, const Index<G>& index) const {
        for (Size i = 0; i < tail.size(); ++i)
            require(tail[i] == (7 * i + 5) % 251, Stop::table);
        const auto word = [&](Size start, Size n) {
            Size value = 0;
            while (n) value = value * 256 + directory[start + --n];
            return value;
        };
        require(word(0, 4) == 1 && word(4, 4) == 3 && word(8, 4) == 272 &&
                word(12, 4) == 272 && word(16, 2) == 0 &&
                word(18, 2) == 0x754c && word(20, 2) == 0x644e &&
                word(22, 2) == 0x735a, Stop::table);
        for (Size i = 24; i < 528; ++i) require(!directory[i], Stop::table);
        for (Size i = 0; i < 272; ++i) require(word(528 + 2 * i, 2) == i, Stop::table);
        require(text.capacity() == tail.size() && text.matches(tail) && index.matches(directory),
                Stop::table);
    }
};
static_assert(sizeof(Scratch) == 8249);

void verify(Size id, const Bytes& result) {
    require(result.size() == 4096 && result.capacity() == 4096, Stop::capacity);
    // Map rank restarts at 547, reversing the parity of the global ID.
    const bool literal = (id % 2 != 0) != (id >= 547);
    const Size base = id * 5;
    for (Size i = 0; i < 4096; ++i) {
        const Size expected = literal ? (i == base + 1 ? 3 : 1 + i % 2)
            : (i > base && i <= base + 3 ? i - base : 0);
        require(result[i] == expected, Stop::restored);
    }
}

struct Bill {
    Size groups{}, literals{}, trials{}, payload{}, pad16{}, pad4096{}, cap{};
    bool operator==(const Bill&) const = default;
};

template<class G>
Bill inspect(const Text<G>& text, const Index<G>& index) {
    constexpr bool raw = std::is_same_v<G, Raw>;
    Bill total{};
    for (const auto* data : {&text.pages, &index.dense()}) {
        for (Size i = 0; i < data->size(); i += 16) {
            const auto v = data->group(i / 16).ledger();
            const auto width = (std::min)(Size{16}, data->size() - i);
            require(v.live == width && v.raw == (raw ? width : width / 2) &&
                    v.index == (raw ? 0u : 64u) && v.descriptors == (raw ? 128u : 192u) &&
                    v.control == 24 && v.retained() == sizeof(G) + v.capacity &&
                    !v.spare && v.capacity == v.payload + v.record_pad + v.slab_pad,
                    Stop::bill);
            ++total.groups;
            total.literals += v.raw;
            total.trials += v.candidates;
            total.payload += v.payload;
            total.pad16 += v.record_pad;
            total.pad4096 += v.slab_pad;
            total.cap += v.capacity;
        }
    }
    constexpr Bill a{52, 819, 0, 3354624, 0, 0, 3354624};
    constexpr Bill p{52, 409, 3366980, 1691716, 3228, 193312, 1888256};
    require(total == (raw ? a : p), Stop::bill);
    return total;
}

template<class G>
void observe() {
    constexpr bool raw = std::is_same_v<G, Raw>;
    constexpr Size tables = 52 * sizeof(G);
    constexpr Size tickets = 819 * sizeof(typename G::Ticket);
    constexpr Size fixed = tables + tickets + sizeof(Directory) + sizeof(Tail);
    constexpr Size wrappers = sizeof(Text<G>) + sizeof(Index<G>);
    Budget budget;
    frm::Timeline timeline{};
    budget.add(4096);
    timeline.prepare();
    Scratch scratch;
    const auto sample = [&](char phase) {
        timeline.sample(phase);
        budget.checkpoint();
    };
    Bill bill{};
    Size backing = 0;
    sample('B');
    {
        budget.add(fixed);
        Text<G> text(scratch.tail);
        Index<G> index(scratch.directory);
        scratch.references(text, index);
        for (Size id = 0; id < 819; ++id) {
            const Size rank = id < 547 ? id : id - 547;
            const Size slot = rank % 16;
            const Size width = id >= 544 && id < 547 ? 3u : 16u;
            const Size expected = 4096 * (raw ? width : 1 + (slot + 1) / 2);
            if (!raw || slot == 0) {
                budget.add(expected);
                backing += expected;
            }
            scratch.make(id);
            if (id < 547) text.pages.put(rank, scratch.page);
            else index.put(rank, scratch.page);
            const auto& group = (id < 547 ? text.pages : index.dense()).group(rank / 16);
            if constexpr (raw) {
                require(group.capacity() == expected, Stop::capacity);
            } else {
                const auto v = group.ledger();
                require(v.capacity == expected && !v.spare, Stop::capacity);
            }
        }
        require(backing == (raw ? 3354624u : 16732160u), Stop::bill);
        bill = inspect(text, index);
        scratch.references(text, index);
        sample('X');
        const auto read = [&](Size id) {
            budget.add(4096);
            return id < 547 ? text.pages.read(id) : index.read(id - 547);
        };
        for (Size id = 0; id < 819; ++id) verify(id, read(id));
        scratch.references(text, index);
        require(inspect(text, index) == bill, Stop::bill);
        sample('S');
        for (Size i = 819; i; --i) verify(i - 1, read(i - 1));
        const auto held = read(0);
        verify(0, held);
        scratch.references(text, index);
        require(inspect(text, index) == bill, Stop::bill);
        sample('R');
        verify(0, held);
    }
    sample('T');
    require(budget.charged() == fixed + backing + 1640 * 4096, Stop::bill);
    // Only the owner bill is a retained layout; the backing total is cumulative.
    require(std::printf("FRUM1 entry=%zu\n", budget.entry()) > 0, Stop::output);
    require(std::printf("%c|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu|%zu\n",
            raw ? 'A' : 'P', bill.groups, bill.literals, bill.trials, bill.payload,
            bill.pad16, bill.pad4096, bill.cap, tables, tickets, sizeof(Directory), sizeof(Tail),
            wrappers, fixed + wrappers + bill.cap, backing, budget.charged()) > 0, Stop::output);
    timeline.print();
    require(std::puts("FRUM1_OK") >= 0 && std::fflush(stdout) == 0, Stop::output);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    try {
        if (std::strcmp(argv[1], "raw") == 0) observe<Raw>();
        else if (std::strcmp(argv[1], "packed") == 0) observe<OwnedPool>();
        else return 2;
        return 0;
    } catch (frm::Fault fault) {
        return static_cast<int>(fault);
    } catch (Stop fault) {
        return static_cast<int>(fault);
    } catch (...) {
        return 127;
    }
}
