// Original prospective compute staging of R5 stable integer tile radix math.
// No wave operations, atomics, compiler or device result is claimed.
#ifndef FLITZ_TILE_LANES
#error FLITZ_TILE_LANES must be 128 or 256
#endif
#if FLITZ_TILE_LANES == 128
#define FLITZ_SCAN_PAD 1024
#elif FLITZ_TILE_LANES == 256
#define FLITZ_SCAN_PAD 512
#else
#error unsupported tile width
#endif
#ifndef FLITZ_TILE_STAGE
#error FLITZ_TILE_STAGE must be 1, 2, 3 or 4
#endif
#if FLITZ_TILE_STAGE < 1 || FLITZ_TILE_STAGE > 4
#error unsupported tile stage
#endif

static const uint kBins = 16u;
static const uint kMaxOrdinals = 65537u;
static const uint kOk = 0u;
static const uint kBadControl = 1u;
static const uint kBadInput = 2u;
static const uint kBadUpstream = 3u;
static const uint kBadPrefix = 4u;

cbuffer TileControl : register(b0) {
    uint ordinal_count;
    uint tile_count;
    uint key_offset;
    uint digit_shift;
    uint table_count;
    uint lane_count;
    uint reserved0;
    uint reserved1;
};

groupshared uint scan_words[FLITZ_SCAN_PAD];
groupshared uint bad_words[FLITZ_TILE_LANES];
groupshared uint scan_total;

bool valid_control() {
    // All values are initialized; refusal is a predicate, never a partial return.
    const uint bounded_count = min(ordinal_count, kMaxOrdinals);
    const uint requested = (bounded_count + FLITZ_TILE_LANES - 1u) / FLITZ_TILE_LANES;
    const uint bounded_tiles = min(tile_count, (uint)FLITZ_SCAN_PAD);
    return ordinal_count != 0u && ordinal_count <= kMaxOrdinals &&
           lane_count == FLITZ_TILE_LANES && key_offset < ordinal_count &&
           digit_shift <= 16u && (digit_shift & 3u) == 0u && reserved0 == 0u && reserved1 == 0u &&
           tile_count == requested && tile_count <= FLITZ_SCAN_PAD &&
           table_count == bounded_tiles * kBins;
}
uint active_lanes(uint tile) {
    // Only called for an admitted tile in [0,tile_count).
    return min(ordinal_count - tile * FLITZ_TILE_LANES, (uint)FLITZ_TILE_LANES);
}
bool valid_group(uint3 group_id, uint groups) {
    return group_id.y == 0u && group_id.z == 0u && group_id.x < groups;
}
bool dimension_match(uint count, uint stride, uint extent) {
    return count == extent && stride == 4u;
}

// Every lane calls these helpers together, even for refused work. Barriers are
// outside the strided work loops and the lane-divergent branches.
bool group_bad(uint lane, bool local_bad) {
    bad_words[lane] = local_bad ? 1u : 0u;
    GroupMemoryBarrierWithGroupSync();
    for (uint stride = FLITZ_TILE_LANES / 2u; stride != 0u; stride /= 2u) {
        if (lane < stride) {
            bad_words[lane] |= bad_words[lane + stride];
        }
        GroupMemoryBarrierWithGroupSync();
    }
    const bool answer = bad_words[0] != 0u;
    GroupMemoryBarrierWithGroupSync();
    return answer;
}

// The stage and width are compile-time constants. Every lane of every group,
// including refused groups, reaches the same tree levels and synchronization.
// Caller initializes every word used by this stage (zero for inactive work).
#if FLITZ_TILE_STAGE == 1 || FLITZ_TILE_STAGE == 4
static const uint kScanLength = FLITZ_TILE_LANES;
#elif FLITZ_TILE_STAGE == 2
static const uint kScanLength = FLITZ_SCAN_PAD;
#else
static const uint kScanLength = kBins;
#endif
void exclusive_scan(uint lane) {
    for (uint up_stride = 1u; up_stride < kScanLength; up_stride *= 2u) {
        const uint up_nodes = kScanLength / (2u * up_stride);
        for (uint up_node = lane; up_node < up_nodes; up_node += FLITZ_TILE_LANES) {
            const uint up_right = (up_node + 1u) * 2u * up_stride - 1u;
            scan_words[up_right] += scan_words[up_right - up_stride];
        }
        GroupMemoryBarrierWithGroupSync();
    }
    if (lane == 0u) {
        scan_total = scan_words[kScanLength - 1u];
        scan_words[kScanLength - 1u] = 0u;
    }
    GroupMemoryBarrierWithGroupSync();
    for (uint down_stride = kScanLength / 2u; down_stride != 0u; down_stride /= 2u) {
        const uint down_nodes = kScanLength / (2u * down_stride);
        for (uint down_node = lane; down_node < down_nodes; down_node += FLITZ_TILE_LANES) {
            const uint down_right = (down_node + 1u) * 2u * down_stride - 1u;
            const uint left_value = scan_words[down_right - down_stride];
            scan_words[down_right - down_stride] = scan_words[down_right];
            scan_words[down_right] += left_value;
        }
        GroupMemoryBarrierWithGroupSync();
    }
}

// Exact descriptor view extents; no physical resource identity or no-alias proof.
#define FLITZ_DIM(resource, extent) resource.GetDimensions(dc, ds); valid = dimension_match(dc, ds, extent) && valid

#if FLITZ_TILE_STAGE == 1

StructuredBuffer<uint> input_order : register(t0);
StructuredBuffer<uint> rank_values : register(t1);
RWStructuredBuffer<uint> lane_digit : register(u0);
RWStructuredBuffer<uint> lane_before : register(u1);
RWStructuredBuffer<uint> tile_histogram : register(u2);
RWStructuredBuffer<uint> tile_status : register(u3);

[numthreads(FLITZ_TILE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc = 0u, ss = 0u;
    tile_status.GetDimensions(sc, ss);
    const bool owns_status = valid_control() && valid_group(group_id, tile_count) &&
                             dimension_match(sc, ss, tile_count);
    bool valid = owns_status;
    uint dc = 0u, ds = 0u;
    FLITZ_DIM(input_order, ordinal_count);
    FLITZ_DIM(rank_values, ordinal_count);
    FLITZ_DIM(lane_digit, ordinal_count);
    FLITZ_DIM(lane_before, ordinal_count);
    FLITZ_DIM(tile_histogram, table_count);

    const uint tile = valid ? group_id.x : 0u;
    const uint pos = tile * FLITZ_TILE_LANES + lane;
    const bool active = valid && lane < active_lanes(tile);
    uint digit = 0u;
    bool bad = false;
    if (active) {
        const uint ordinal = input_order[pos];
        if (ordinal >= ordinal_count) {
            bad = true;
        } else {
            const uint joined = ordinal + key_offset;
            const uint index = joined < ordinal_count ? joined : joined - ordinal_count;
            const uint value = rank_values[index];
            if (value >= kMaxOrdinals) {
                bad = true;
            } else {
                digit = (value >> digit_shift) & 15u;
            }
        }
    }
    const bool any_bad = group_bad(lane, bad);
    const bool publish = valid && !any_bad;

    uint prefix = 0u;
    for (uint bin = 0u; bin < kBins; ++bin) {
        scan_words[lane] = (publish && active && digit == bin) ? 1u : 0u;
        GroupMemoryBarrierWithGroupSync();
        exclusive_scan(lane);
        if (publish && lane == 0u) tile_histogram[tile * kBins + bin] = scan_total;
        if (publish && active && digit == bin) prefix = scan_words[lane];
        GroupMemoryBarrierWithGroupSync();
    }
    if (publish && active) {
        lane_digit[pos] = digit;
        lane_before[pos] = prefix;
    }
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u && owns_status) {
        tile_status[group_id.x] = !valid ? kBadControl : (any_bad ? kBadInput : kOk);
    }
}

#elif FLITZ_TILE_STAGE == 2

// One group per bin; exact tile-order exclusive scan with zero padding.
StructuredBuffer<uint> tile_histogram : register(t0);
StructuredBuffer<uint> tile_status : register(t1);
RWStructuredBuffer<uint> tile_before : register(u0);
RWStructuredBuffer<uint> bin_total : register(u1);
RWStructuredBuffer<uint> bin_status : register(u2);

[numthreads(FLITZ_TILE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc = 0u, ss = 0u;
    bin_status.GetDimensions(sc, ss);
    const bool owns_status = valid_control() && valid_group(group_id, kBins) && dimension_match(sc, ss, kBins);
    bool valid = owns_status;
    uint dc = 0u, ds = 0u;
    FLITZ_DIM(tile_histogram, table_count);
    FLITZ_DIM(tile_status, tile_count);
    FLITZ_DIM(tile_before, table_count);
    FLITZ_DIM(bin_total, kBins);

    const uint bin = valid ? group_id.x : 0u;
    bool bad = false;
    for (uint input_tile = lane; input_tile < FLITZ_SCAN_PAD; input_tile += FLITZ_TILE_LANES) {
        uint value = 0u;
        if (valid && input_tile < tile_count) {
            const uint active = active_lanes(input_tile);
            uint sum = 0u;
            bool tile_bad = tile_status[input_tile] != kOk;
            // Each bin group checks complete tile occupancy before a scan.
            for (uint b = 0u; b < kBins; ++b) {
                const uint count = tile_histogram[input_tile * kBins + b];
                if (count > active) {
                    tile_bad = true;
                } else {
                    sum += count;
                }
                if (b == bin && count <= active) value = count;
            }
            if (tile_bad || sum != active) {
                value = 0u;
                bad = true;
            }
        }
        scan_words[input_tile] = value;
    }
    const bool any_bad = group_bad(lane, bad);
    // group_bad's barriers publish the padded scan input.
    exclusive_scan(lane);
    const uint total = scan_total;
    const bool publish = valid && !any_bad && total <= ordinal_count;
    if (publish) {
        for (uint output_tile = lane; output_tile < tile_count; output_tile += FLITZ_TILE_LANES) {
            tile_before[output_tile * kBins + bin] = scan_words[output_tile];
        }
        if (lane == 0u) bin_total[bin] = total;
    }
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u && owns_status) {
        bin_status[group_id.x] = !valid ? kBadControl :
            (any_bad ? kBadUpstream : (total > ordinal_count ? kBadPrefix : kOk));
    }
}

#elif FLITZ_TILE_STAGE == 3

// Distinct dispatch after stage 2: scan the immutable sixteen bin totals.
StructuredBuffer<uint> bin_total : register(t0);
StructuredBuffer<uint> bin_status : register(t1);
RWStructuredBuffer<uint> bin_base : register(u0);
RWStructuredBuffer<uint> base_status : register(u1);

[numthreads(FLITZ_TILE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc = 0u, ss = 0u;
    base_status.GetDimensions(sc, ss);
    const bool owns_status = valid_control() && valid_group(group_id, 1u) && dimension_match(sc, ss, 1u);
    bool valid = owns_status;
    uint dc = 0u, ds = 0u;
    FLITZ_DIM(bin_total, kBins);
    FLITZ_DIM(bin_status, kBins);
    FLITZ_DIM(bin_base, kBins);

    bool bad = false;
    if (lane < kBins) {
        uint scan_value = 0u;
        if (valid) {
            const uint value = bin_total[lane];
            bad = bin_status[lane] != kOk || value > ordinal_count;
            scan_value = bad ? 0u : value;
        }
        scan_words[lane] = scan_value;
    }
    const bool any_bad = group_bad(lane, bad);
    exclusive_scan(lane);
    const bool correct_total = scan_total == ordinal_count;
    const bool publish = valid && !any_bad && correct_total;
    if (publish && lane < kBins) bin_base[lane] = scan_words[lane];
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u && owns_status) {
        base_status[0] = !valid ? kBadControl :
            (any_bad ? kBadUpstream : (!correct_total ? kBadPrefix : kOk));
    }
}

#elif FLITZ_TILE_STAGE == 4

// Checked scatter from immutable prior-stage SRVs. Each tile independently
// proves the same global intervals and exact local ranks before output.
StructuredBuffer<uint> input_order : register(t0);
StructuredBuffer<uint> rank_values : register(t1);
StructuredBuffer<uint> lane_digit : register(t2);
StructuredBuffer<uint> lane_before : register(t3);
StructuredBuffer<uint> tile_histogram : register(t4);
StructuredBuffer<uint> tile_before : register(t5);
StructuredBuffer<uint> bin_total : register(t6);
StructuredBuffer<uint> bin_base : register(t7);
StructuredBuffer<uint> tile_status : register(t8);
StructuredBuffer<uint> bin_status : register(t9);
StructuredBuffer<uint> base_status : register(t10);
RWStructuredBuffer<uint> output_order : register(u0);
RWStructuredBuffer<uint> destination_by_input : register(u1);
RWStructuredBuffer<uint> scatter_status : register(u2);

groupshared uint verified_total[16];
groupshared uint verified_before[16];
groupshared uint verified_base[16];

[numthreads(FLITZ_TILE_LANES, 1, 1)]
void main(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint sc = 0u, ss = 0u;
    scatter_status.GetDimensions(sc, ss);
    const bool owns_status = valid_control() && valid_group(group_id, tile_count) &&
                             dimension_match(sc, ss, tile_count);
    bool valid = owns_status;
    uint dc = 0u, ds = 0u;
    FLITZ_DIM(input_order, ordinal_count);
    FLITZ_DIM(rank_values, ordinal_count);
    FLITZ_DIM(lane_digit, ordinal_count);
    FLITZ_DIM(lane_before, ordinal_count);
    FLITZ_DIM(tile_histogram, table_count);
    FLITZ_DIM(tile_before, table_count);
    FLITZ_DIM(bin_total, kBins);
    FLITZ_DIM(bin_base, kBins);
    FLITZ_DIM(tile_status, tile_count);
    FLITZ_DIM(bin_status, kBins);
    FLITZ_DIM(base_status, 1u);
    FLITZ_DIM(output_order, ordinal_count);
    FLITZ_DIM(destination_by_input, ordinal_count);

    const uint tile = valid ? group_id.x : 0u;
    const uint pos = tile * FLITZ_TILE_LANES + lane;
    const bool active = valid && lane < active_lanes(tile);

    // Check occupancy and statuses for every tile independently of the
    // producing dispatch. This is a bounded reference check, not a future
    // efficiency or adversarial concurrent GPU memory claim.
    bool bad = false;
    if (valid) {
        bad = base_status[0] != kOk;
        for (uint occupancy_tile = lane; occupancy_tile < tile_count; occupancy_tile += FLITZ_TILE_LANES) {
            const uint count_limit = active_lanes(occupancy_tile);
            uint sum = 0u;
            if (tile_status[occupancy_tile] != kOk) bad = true;
            for (uint occupancy_bin = 0u; occupancy_bin < kBins; ++occupancy_bin) {
                const uint occupancy_count = tile_histogram[occupancy_tile * kBins + occupancy_bin];
                if (occupancy_count > count_limit) {
                    bad = true;
                } else {
                    sum += occupancy_count;
                }
            }
            if (sum != count_limit) bad = true;
        }
    }
    if (lane < kBins) {
        uint total = 0u;
        uint before = 0u;
        if (valid) {
            for (uint total_tile = 0u; total_tile < tile_count; ++total_tile) {
                const uint bin_count = tile_histogram[total_tile * kBins + lane];
                if (bin_count > active_lanes(total_tile)) {
                    bad = true;
                } else {
                    total += bin_count;
                    if (total_tile < tile) before += bin_count;
                }
            }
            if (total != bin_total[lane] || before != tile_before[tile * kBins + lane] ||
                bin_status[lane] != kOk) {
                bad = true;
            }
        }
        verified_total[lane] = total;
        verified_before[lane] = before;
    }
    GroupMemoryBarrierWithGroupSync();
    if (lane < kBins) {
        uint base = 0u;
        uint full = 0u;
        if (valid) {
            for (uint base_bin = 0u; base_bin < kBins; ++base_bin) {
                full += verified_total[base_bin];
                if (base_bin < lane) base += verified_total[base_bin];
            }
            if (full != ordinal_count || base != bin_base[lane]) bad = true;
        }
        verified_base[lane] = base;
    }
    const bool upstream_bad = group_bad(lane, bad);
    const bool upstream_ok = valid && !upstream_bad;

    uint ordinal = 0u;
    uint digit = 0u;
    uint prefix = 0u;
    bad = false;
    if (upstream_ok && active) {
        ordinal = input_order[pos];
        if (ordinal >= ordinal_count) {
            bad = true;
        } else {
            const uint joined = ordinal + key_offset;
            const uint index = joined < ordinal_count ? joined : joined - ordinal_count;
            const uint value = rank_values[index];
            if (value >= kMaxOrdinals) {
                bad = true;
            } else {
                digit = (value >> digit_shift) & 15u;
                prefix = lane_before[pos];
                if (digit != lane_digit[pos] || prefix >= tile_histogram[tile * kBins + digit]) {
                    bad = true;
                }
            }
        }
    }
    const bool input_bad = group_bad(lane, bad);
    const bool input_ok = upstream_ok && !input_bad;
    bad = false;

    // Recompute exact local exclusive ranks, not merely their ranges.
    for (uint rank_bin = 0u; rank_bin < kBins; ++rank_bin) {
        scan_words[lane] = (input_ok && active && digit == rank_bin) ? 1u : 0u;
        GroupMemoryBarrierWithGroupSync();
        exclusive_scan(lane);
        if (input_ok) {
            if (lane == 0u && scan_total != tile_histogram[tile * kBins + rank_bin]) bad = true;
            if (active && digit == rank_bin && scan_words[lane] != prefix) bad = true;
        }
        GroupMemoryBarrierWithGroupSync();
    }

    uint destination = 0u;
    if (input_ok && active) {
        const uint destination_before = verified_before[digit] + prefix;
        destination = verified_base[digit] + destination_before;
        if (destination_before >= verified_total[digit] || destination >= ordinal_count) bad = true;
    }
    const bool prefix_bad = group_bad(lane, bad);
    const bool publish = input_ok && !prefix_bad;

    // Exact immutable tile/bin interval proof makes all writing groups
    // disjoint. No cross-group synchronization or atomic reservation.
    // Diagnostic status is not a queue fence.
    if (publish && active) {
        output_order[destination] = ordinal;
        destination_by_input[pos] = destination;
    }
    DeviceMemoryBarrierWithGroupSync();
    if (lane == 0u && owns_status) {
        scatter_status[group_id.x] = !valid ? kBadControl :
            (upstream_bad ? kBadUpstream : (input_bad ? kBadInput : (prefix_bad ? kBadPrefix : kOk)));
    }
}

#endif
#undef FLITZ_DIM
#undef FLITZ_SCAN_PAD
