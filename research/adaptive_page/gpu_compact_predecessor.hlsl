// Opt-in compact predecessor transport, Shader Model 5.1 typed R32_UINT.
// Original fixed 4096-word neutral workgroup chronology projected to HLSL.
// The caller owns exact 1..32 page resources and seeds both guard regions.
// No compiled shader bytecode or runtime/device qualification is included.
Buffer<uint> q_words : register(t0);
RWBuffer<uint> packed_words : register(u0);
RWBuffer<uint> chunk_status : register(u1);

groupshared uint table[4096];

uint octet_at(uint start, uint at)
{
    return (q_words[start + at / 4u] >> (8u * (at % 4u))) & 255u;
}

uint key_at(uint start, uint at)
{
    uint key = 0xffffffffu;
    if (at < 4094u)
    {
        uint a = octet_at(start, at);
        uint b = octet_at(start, at + 1u);
        uint c = octet_at(start, at + 2u);
        key = (((251u * a ^ 31u * b ^ c) & 511u) << 12u) | at;
    }
    return key;
}

// Every lookup reads only a fully completed shared-table order.
// 4096 sites admit at most thirteen lower-bound comparisons.
uint previous_field(uint start, uint at, out uint code)
{
    code = 0u;
    uint field = 4095u;
    if (at < 4094u)
    {
        uint key = key_at(start, at);
        uint lo = 0u;
        uint hi = 4096u;
        [loop]
        while (lo < hi)
        {
            uint mid = lo + (hi - lo) / 2u;
            if (table[mid] < key)
                lo = mid + 1u;
            else
                hi = mid;
        }
        // Explicit nested bounds: don't depend on logical short circuiting.
        if (lo >= 4094u)
            code = 1u;
        else if (table[lo] != key)
            code = 1u;
        else if (lo != 0u)
        {
            uint prior = table[lo - 1u];
            if (prior >= (1u << 21u) || (prior & 4095u) >= 4094u)
                code = 2u;
            else if ((prior >> 12u) == (key >> 12u))
            {
                if ((prior & 4095u) >= at)
                    code = 2u;
                else
                    field = prior & 4095u;
            }
        }
    }
    return field;
}

[numthreads(256, 1, 1)]
void main(uint3 group : SV_GroupID, uint lane : SV_GroupIndex)
{
    uint input_count, output_count, status_count;
    q_words.GetDimensions(input_count);
    packed_words.GetDimensions(output_count);
    chunk_status.GetDimensions(status_count);
    // These are group-uniform before any barrier. Reject malformed descriptors
    // without touching output; host guards and complete status/payload check
    // still decide readback, not mere shader return.
    if (input_count % 1024u != 0u)
        return;
    uint pages = input_count / 1024u;
    if (pages == 0u || pages > 32u)
        return;
    if (output_count != 1544u * pages || status_count != 520u * pages ||
        group.x >= pages || group.y != 0u || group.z != 0u)
        return;

    uint src = group.x * 1024u;
    [unroll]
    for (uint load_index = 0u; load_index < 16u; ++load_index)
    {
        uint at = lane + 256u * load_index;
        table[at] = key_at(src, at);
    }
    GroupMemoryBarrierWithGroupSync();

    // Each level has 2048 disjoint pairs, eight per lane.
    // 78 levels plus the initial barrier, no lane-dependent exit.
    [loop]
    for (uint size = 2u; size <= 4096u; size *= 2u)
    {
        [loop]
        for (uint d = size / 2u; d != 0u; d /= 2u)
        {
            [unroll]
            for (uint pair_index = 0u; pair_index < 8u; ++pair_index)
            {
                uint p = lane + 256u * pair_index;
                uint left = 2u * d * (p / d) + p % d;
                uint right = left + d;
                uint a = table[left];
                uint b = table[right];
                bool ascending = (left & size) == 0u;
                bool exchange = ascending ? a > b : a < b;
                table[left] = exchange ? b : a;
                table[right] = exchange ? a : b;
            }
            GroupMemoryBarrierWithGroupSync();
        }
    }

    // One lane owns two complete, disjoint chunks. Never read-modify-write
    // shared output words and never touch the eight guard words in either UAV.
    [unroll]
    for (uint chunk_index = 0u; chunk_index < 2u; ++chunk_index)
    {
        uint chunk = lane + 256u * chunk_index;
        uint v[8];
        uint flags = 0u;
        [unroll]
        for (uint field_index = 0u; field_index < 8u; ++field_index)
        {
            uint code = 0u;
            v[field_index] = previous_field(src, chunk * 8u + field_index, code);
            flags |= code;
        }
        if (flags != 0u)
        {
            [unroll]
            for (uint reset_index = 0u; reset_index < 8u; ++reset_index)
                v[reset_index] = 4095u;
        }
        uint out_at = group.x * 1544u + 3u * chunk;
        packed_words[out_at] = v[0] | (v[1] << 12u) | ((v[2] & 255u) << 24u);
        packed_words[out_at + 1u] = (v[2] >> 8u) | (v[3] << 4u) |
                                    (v[4] << 16u) | ((v[5] & 15u) << 28u);
        packed_words[out_at + 2u] = (v[5] >> 4u) | (v[6] << 8u) | (v[7] << 20u);
        chunk_status[group.x * 520u + chunk] = flags;
    }
}
