// Original adaptive probability bridge research. Source-only, not a
// compiled or dispatched shader. Host must prove exact resource identities,
// state transitions, whole dispatch/copy retirement and CPU parity.
#ifndef FLITZ_ADAPTIVE_LANES
#error FLITZ_ADAPTIVE_LANES must be 128 or 256
#endif
#if FLITZ_ADAPTIVE_LANES != 128 && FLITZ_ADAPTIVE_LANES != 256
#error unsupported adaptive width
#endif
#ifndef FLITZ_ADAPTIVE_STAGE
#error FLITZ_ADAPTIVE_STAGE must be in 1..5
#endif
#if FLITZ_ADAPTIVE_STAGE < 1 || FLITZ_ADAPTIVE_STAGE > 5
#error unsupported adaptive stage
#endif

static const uint kMaxBytes = 65536u;
static const uint kSlab = 8192u;
static const uint kPoison = 0xffffffffu;
static const uint kOk = 0u;
static const uint kBadControl = 1u;
static const uint kBadInput = 2u;
static const uint kBadUpstream = 3u;
static const uint kBadPermutation = 4u;
static const uint kBadCounts = 5u;

cbuffer AdaptiveControl : register(b0) {
    uint logical_bytes;
    uint begin_site;
    uint site_count;
    uint generation;
    uint lane_count;
    uint model_order;
    uint model_count;
    uint tile_count;
    uint table_count;
    uint reserved0;
    uint reserved1;
    uint reserved2;
};

uint cells_for(uint order) {
    if (order == 0u) return 255u;
    if (order == 1u) return 65535u;
    if (order == 2u) return 65536u;
    return 0u;
}
bool base_control() {
    return logical_bytes > 0u && logical_bytes <= kMaxBytes &&
           lane_count == FLITZ_ADAPTIVE_LANES &&
           reserved0 == 0u && reserved1 == 0u && reserved2 == 0u;
}
bool init_control() {
    return base_control() && begin_site == 0u && site_count == 0u &&
           generation == 0u && tile_count == 0u && table_count == 0u &&
           model_order < 3u && model_count == cells_for(model_order);
}
bool slab_control(bool join_only) {
    if (!base_control()) return false;
    if ((begin_site % kSlab) != 0u || begin_site >= 8u * logical_bytes) return false;
    const uint exact_sites = min(kSlab, 8u * logical_bytes - begin_site);
    if (site_count != exact_sites || site_count == 0u || (site_count & 7u) != 0u ||
        generation != begin_site / kSlab + 1u || generation > 64u) return false;
    const uint exact_tiles = (site_count + FLITZ_ADAPTIVE_LANES - 1u) / FLITZ_ADAPTIVE_LANES;
    if (tile_count != exact_tiles || table_count != 16u * tile_count) return false;
    return join_only ? (model_order == 3u && model_count == 0u) :
                       (model_order < 3u && model_count == cells_for(model_order));
}
bool group_in(uint3 group_id, uint groups) {
    return group_id.x < groups && group_id.y == 0u && group_id.z == 0u;
}
bool dim_match(uint count, uint stride, uint exact) {
    return count == exact && stride == 4u;
}

// Per-group boolean reduction. Every admitted group calls together; no
// group-sync lies in a lane-divergent branch or loop.
groupshared uint bad_words[FLITZ_ADAPTIVE_LANES];
bool group_bad(uint lane, bool local_bad) {
    bad_words[lane] = local_bad ? 1u : 0u;
    GroupMemoryBarrierWithGroupSync();
    for (uint stride = FLITZ_ADAPTIVE_LANES / 2u; stride != 0u; stride /= 2u) {
        if (lane < stride) bad_words[lane] |= bad_words[lane + stride];
        GroupMemoryBarrierWithGroupSync();
    }
    const bool answer = bad_words[0] != 0u;
    GroupMemoryBarrierWithGroupSync();
    return answer;
}
#define FLITZ_ADIM(resource, exact) resource.GetDimensions(dc, ds); valid = dim_match(dc, ds, exact) && valid

#if FLITZ_ADAPTIVE_STAGE >= 2 && FLITZ_ADAPTIVE_STAGE <= 4
StructuredBuffer<uint> input_bytes : register(t0);

// Reconstruct causal key/bit from already admitted immutable global input.
// Modulo high16 multiply uses two bounded nonoverflowing half products;
// the same-key recurrence, including collisions, is unchanged.
bool derive(uint local, out uint key, out uint bit) {
    key = 0u;
    bit = 0u;
    if (local >= site_count || model_order >= 3u) return false;
    const uint ordinal = begin_site + local;
    if (ordinal >= 8u * logical_bytes) return false;
    const uint i = ordinal / 8u;
    const uint j = ordinal & 7u;
    const uint x = input_bytes[i];
    if (x > 255u) return false;
    uint a = 256u;
    uint b = 256u;
    if (i >= 2u) {
        a = input_bytes[i - 2u];
        if (a > 255u) return false;
    }
    if (i >= 1u) {
        b = input_bytes[i - 1u];
        if (b > 255u) return false;
    }
    const uint prefix = (1u << j) | (x >> (8u - j));
    if (prefix == 0u || prefix > 255u) return false;
    const uint k0 = prefix - 1u;
    const uint k1 = b * 255u + k0;
    const uint full = (a * 257u + b) * 255u + k0;
    if (k0 >= 255u || k1 >= 65535u || full > 16842494u) return false;
    const uint lo = full & 65535u;
    const uint hi = full >> 16u;
    const uint low_product = lo * 31153u;
    const uint middle = ((lo * 40503u) & 65535u) +
                        ((hi * 31153u) & 65535u) + (low_product >> 16u);
    const uint k2 = middle & 65535u;
    key = model_order == 0u ? k0 : (model_order == 1u ? k1 : k2);
    bit = (x >> (7u - j)) & 1u;
    return key < model_count;
}
bool unpack_pair(uint packed, out uint z, out uint o) {
    z = packed & 65535u;
    o = packed >> 16u;
    return z != 0u && o != 0u && z + o <= 1023u;
}
#endif

#if FLITZ_ADAPTIVE_STAGE == 1
// One initial write per model cell; initialization is not a slab reset.
RWStructuredBuffer<uint> model : register(u0);
RWStructuredBuffer<uint> init_status : register(u1);

[numthreads(FLITZ_ADAPTIVE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint groups = 0u;
    const bool control = init_control();
    if (control) groups = (model_count + FLITZ_ADAPTIVE_LANES - 1u) / FLITZ_ADAPTIVE_LANES;
    uint sc, ss;
    init_status.GetDimensions(sc, ss);
    const bool owns_status = control && group_in(group_id, groups) && dim_match(sc, ss, groups);
    bool valid = owns_status;
    uint dc, ds;
    FLITZ_ADIM(model, model_count);
    if (!valid) {
        if (lane == 0u && owns_status) init_status[group_id.x] = kBadControl;
        return;
    }
    const uint index = group_id.x * FLITZ_ADAPTIVE_LANES + lane;
    if (index < model_count) model[index] = 0x00010001u;
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u) init_status[group_id.x] = kOk;
}

#elif FLITZ_ADAPTIVE_STAGE == 2
// Exact unique ordinal writes. Reuse these distinct roles only after the
// previous order's whole retirement; each order gets its own qword role.
RWStructuredBuffer<uint> keys : register(u0);
RWStructuredBuffer<uint> initial_order : register(u1);
RWStructuredBuffer<uint> owners : register(u2);
RWStructuredBuffer<uint> qword : register(u3);
RWStructuredBuffer<uint> key_status : register(u4);

[numthreads(FLITZ_ADAPTIVE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc, ss;
    key_status.GetDimensions(sc, ss);
    const bool owns_status = slab_control(false) && group_in(group_id, tile_count) &&
                             dim_match(sc, ss, tile_count);
    bool valid = owns_status;
    uint dc, ds;
    FLITZ_ADIM(input_bytes, logical_bytes);
    FLITZ_ADIM(keys, site_count);
    FLITZ_ADIM(initial_order, site_count);
    FLITZ_ADIM(owners, site_count);
    FLITZ_ADIM(qword, site_count);
    if (!valid) {
        if (lane == 0u && owns_status) key_status[group_id.x] = kBadControl;
        return;
    }
    const uint ordinal = group_id.x * FLITZ_ADAPTIVE_LANES + lane;
    const bool active = ordinal < site_count;
    uint key = 0u;
    uint bit = 0u;
    bool bad = false;
    if (active) bad = !derive(ordinal, key, bit);
    if (group_bad(lane, bad)) {
        if (lane == 0u) key_status[group_id.x] = kBadInput;
        return;
    }
    if (active) {
        keys[ordinal] = key;
        initial_order[ordinal] = ordinal;
        owners[ordinal] = kPoison;
        qword[ordinal] = 0u;
    }
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u) key_status[group_id.x] = kOk;
}

#elif FLITZ_ADAPTIVE_STAGE == 3
// The previous exact stable radix stages remain separate. This entire
// permutation/count proof is a distinct single group BEFORE any model write.
StructuredBuffer<uint> keys : register(t1);
StructuredBuffer<uint> sorted_order : register(t2);
StructuredBuffer<uint> model : register(t3);
StructuredBuffer<uint> key_status : register(t4);
StructuredBuffer<uint> scatter_status : register(t5);
RWStructuredBuffer<uint> owners : register(u0);
RWStructuredBuffer<uint> validate_status : register(u1);
groupshared uint seen_words[256];

[numthreads(FLITZ_ADAPTIVE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc, ss;
    validate_status.GetDimensions(sc, ss);
    const bool owns_status = slab_control(false) && group_in(group_id, 1u) && dim_match(sc, ss, 1u);
    bool valid = owns_status;
    uint dc, ds;
    FLITZ_ADIM(input_bytes, logical_bytes);
    FLITZ_ADIM(keys, site_count);
    FLITZ_ADIM(sorted_order, site_count);
    FLITZ_ADIM(model, model_count);
    FLITZ_ADIM(key_status, tile_count);
    FLITZ_ADIM(scatter_status, tile_count);
    FLITZ_ADIM(owners, site_count);
    if (!valid) {
        if (lane == 0u && owns_status) validate_status[0] = kBadControl;
        return;
    }

    // One writer of each shared word during initialization; one serial
    // owner thereafter. At most 8192 bits/256 words. The bitmap prevents
    // any duplicate owner's same-dispatch read-after-write dependency.
    for (uint word = lane; word < 256u; word += FLITZ_ADAPTIVE_LANES) seen_words[word] = 0u;
    GroupMemoryBarrierWithGroupSync();
    uint failure = kOk;
    if (lane == 0u) {
        for (uint t = 0u; t < tile_count; ++t) {
            if (key_status[t] != kOk || scatter_status[t] != kOk) failure = kBadUpstream;
        }
        uint previous_key = 0u;
        uint previous_ordinal = 0u;
        for (uint position = 0u; position < site_count && failure == kOk; ++position) {
            const uint ordinal = sorted_order[position];
            if (ordinal >= site_count) {
                failure = kBadPermutation;
                break;
            }
            const uint word = ordinal >> 5u;
            const uint mask = 1u << (ordinal & 31u);
            if ((seen_words[word] & mask) != 0u || owners[ordinal] != kPoison) {
                failure = kBadPermutation;
                break;
            }
            uint key = 0u;
            uint bit = 0u;
            const bool derived = derive(ordinal, key, bit);
            if (!derived || keys[ordinal] != key) {
                failure = kBadInput;
                break;
            }
            if (position != 0u &&
                (previous_key > key || (previous_key == key && previous_ordinal >= ordinal))) {
                failure = kBadPermutation;
                break;
            }
            if (position == 0u || previous_key != key) {
                uint z, o;
                if (!unpack_pair(model[key], z, o)) {
                    failure = kBadCounts;
                    break;
                }
            }
            seen_words[word] |= mask;
            owners[ordinal] = position;
            previous_key = key;
            previous_ordinal = ordinal;
        }
    }
    // Complete serial UAV writes before the inverse is read. All lanes
    // reach this barrier regardless of a bounded prefix refusal.
    AllMemoryBarrierWithGroupSync();
    if (lane == 0u && failure == kOk) {
        for (uint ordinal = 0u; ordinal < site_count; ++ordinal) {
            const uint position = owners[ordinal];
            if ((seen_words[ordinal >> 5u] & (1u << (ordinal & 31u))) == 0u ||
                position >= site_count) {
                failure = kBadPermutation;
                break;
            }
            if (sorted_order[position] != ordinal) {
                failure = kBadPermutation;
                break;
            }
        }
    }
    GroupMemoryBarrierWithGroupSync();
    if (lane == 0u) validate_status[0] = failure;
}

#elif FLITZ_ADAPTIVE_STAGE == 4
// Exactly one sorted-run owner per key cell. Validation proved a complete
// chronological permutation and admitted all touched counts in a prior
// whole-retired dispatch. The host guarantees immutable input/keys/order/
// owners, exclusive model role and distinct qword output.
StructuredBuffer<uint> keys : register(t1);
StructuredBuffer<uint> sorted_order : register(t2);
StructuredBuffer<uint> owners : register(t3);
StructuredBuffer<uint> validate_status : register(t4);
RWStructuredBuffer<uint> model : register(u0);
RWStructuredBuffer<uint> qword : register(u1);
RWStructuredBuffer<uint> owner_status : register(u2);

bool observe(inout uint z, inout uint o, uint bit, out uint packed) {
    packed = 0u;
    if (z == 0u || o == 0u || z + o > 1023u || bit > 1u) return false;
    const uint sum = z + o;
    const uint q = clamp(4096u * z / sum, 1u, 4095u);
    const uint weight = model_order == 0u ? 8u :
                        (model_order == 1u ? min(32u, sum - 2u) : min(64u, sum - 2u));
    if (bit == 0u) ++z;
    else ++o;
    uint rescaled = 0u;
    if (z + o == 1024u) {
        z = (z + 1u) / 2u;
        o = (o + 1u) / 2u;
        if (z + o > 513u) return false;
        rescaled = 1u;
    }
    if (z == 0u || o == 0u || z + o > 1023u) return false;
    packed = q | (weight << 12u) | (rescaled << 19u);
    return packed != 0u;
}

[numthreads(FLITZ_ADAPTIVE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc, ss;
    owner_status.GetDimensions(sc, ss);
    const bool owns_status = slab_control(false) && group_in(group_id, tile_count) &&
                             dim_match(sc, ss, tile_count);
    bool valid = owns_status;
    uint dc, ds;
    FLITZ_ADIM(input_bytes, logical_bytes);
    FLITZ_ADIM(keys, site_count);
    FLITZ_ADIM(sorted_order, site_count);
    FLITZ_ADIM(owners, site_count);
    FLITZ_ADIM(validate_status, 1u);
    FLITZ_ADIM(model, model_count);
    FLITZ_ADIM(qword, site_count);
    if (!valid) {
        if (lane == 0u && owns_status) owner_status[group_id.x] = kBadControl;
        return;
    }
    // Same immutable scalar, group-uniform before any group synchronization.
    if (validate_status[0] != kOk) {
        if (lane == 0u) owner_status[group_id.x] = kBadUpstream;
        return;
    }
    const uint position = group_id.x * FLITZ_ADAPTIVE_LANES + lane;
    const bool active = position < site_count;
    uint key = 0u;
    bool starts = false;
    bool bad = false;
    if (active) {
        const uint ordinal = sorted_order[position];
        if (ordinal >= site_count) bad = true;
        else {
            uint bit = 0u;
            const bool derived = derive(ordinal, key, bit);
            bad = !derived || owners[ordinal] != position || keys[ordinal] != key;
            if (position == 0u) starts = true;
            else {
                const uint previous = sorted_order[position - 1u];
                if (previous >= site_count) bad = true;
                else {
                    const uint previous_key = keys[previous];
                    if (previous_key > key || (previous_key == key && previous >= ordinal)) bad = true;
                    starts = previous_key != key;
                }
            }
        }
    }
    if (group_bad(lane, bad)) {
        if (lane == 0u) owner_status[group_id.x] = kBadPermutation;
        return;
    }

    if (active && starts) {
        uint z, o;
        bad = !unpack_pair(model[key], z, o);
        uint previous = 0u;
        // Only this run start updates this cell, and all qword locations
        // are distinct by the earlier exact permutation/owner proof.
        for (uint at = position; at < site_count && !bad; ++at) {
            const uint ordinal = sorted_order[at];
            if (ordinal >= site_count) {
                bad = true;
                break;
            }
            const uint value = keys[ordinal];
            if (value != key) break;
            if (owners[ordinal] != at || qword[ordinal] != 0u ||
                (at != position && previous >= ordinal)) {
                bad = true;
                break;
            }
            uint rederived = 0u;
            uint bit = 0u;
            uint packed = 0u;
            const bool derived = derive(ordinal, rederived, bit);
            if (!derived || rederived != key) {
                bad = true;
                break;
            }
            const bool observed = observe(z, o, bit, packed);
            if (!observed) {
                bad = true;
                break;
            }
            qword[ordinal] = packed;
            previous = ordinal;
        }
        if (!bad) model[key] = z | (o << 16u);
    }
    // A semantic refusal can leave private partial output; no successor may
    // reuse it. Whole host retirement, not this group status, is authority.
    const bool failed = group_bad(lane, bad);
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u) owner_status[group_id.x] = failed ? kBadCounts : kOk;
}

#elif FLITZ_ADAPTIVE_STAGE == 5
// Cross-group qword writes are read only after the entire three owner
// dispatches retire, with distinct current status roles and host barriers.
StructuredBuffer<uint> q0 : register(t0);
StructuredBuffer<uint> q1 : register(t1);
StructuredBuffer<uint> q2 : register(t2);
StructuredBuffer<uint> owner_status0 : register(t3);
StructuredBuffer<uint> owner_status1 : register(t4);
StructuredBuffer<uint> owner_status2 : register(t5);
RWStructuredBuffer<uint> frequency : register(u0);
RWStructuredBuffer<uint> join_status : register(u1);

bool decode_word(uint word, out uint q, out uint weight) {
    q = word & 4095u;
    weight = (word >> 12u) & 127u;
    return (word >> 20u) == 0u && q != 0u;
}

[numthreads(FLITZ_ADAPTIVE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc, ss;
    join_status.GetDimensions(sc, ss);
    const bool owns_status = slab_control(true) && group_in(group_id, tile_count) &&
                             dim_match(sc, ss, tile_count);
    bool valid = owns_status;
    uint dc, ds;
    FLITZ_ADIM(q0, site_count);
    FLITZ_ADIM(q1, site_count);
    FLITZ_ADIM(q2, site_count);
    FLITZ_ADIM(owner_status0, tile_count);
    FLITZ_ADIM(owner_status1, tile_count);
    FLITZ_ADIM(owner_status2, tile_count);
    FLITZ_ADIM(frequency, site_count);
    if (!valid) {
        if (lane == 0u && owns_status) join_status[group_id.x] = kBadControl;
        return;
    }
    bool bad = false;
    // Each group checks all current owner status slots, not just its tile.
    for (uint t = lane; t < tile_count; t += FLITZ_ADAPTIVE_LANES) {
        if (owner_status0[t] != kOk || owner_status1[t] != kOk || owner_status2[t] != kOk) bad = true;
    }
    if (group_bad(lane, bad)) {
        if (lane == 0u) join_status[group_id.x] = kBadUpstream;
        return;
    }
    const uint ordinal = group_id.x * FLITZ_ADAPTIVE_LANES + lane;
    const bool active = ordinal < site_count;
    uint joined = 0u;
    bad = false;
    if (active) {
        uint p0, p1, p2, w0, w1, w2;
        const bool ok0 = decode_word(q0[ordinal], p0, w0);
        const bool ok1 = decode_word(q1[ordinal], p1, w1);
        const bool ok2 = decode_word(q2[ordinal], p2, w2);
        if (!ok0 || !ok1 || !ok2 || w0 != 8u || w1 > 32u || w2 > 64u) bad = true;
        else {
            const uint numerator = 8u * p0 + w1 * p1 + w2 * p2;
            const uint denominator = 8u + w1 + w2;
            if (numerator > 425880u || denominator < 8u || denominator > 104u) bad = true;
            else joined = clamp(numerator / denominator, 1u, 4095u);
        }
    }
    if (group_bad(lane, bad)) {
        if (lane == 0u) join_status[group_id.x] = kBadCounts;
        return;
    }
    if (active) frequency[ordinal] = joined;
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u) join_status[group_id.x] = kOk;
}
#endif
#undef FLITZ_ADIM
