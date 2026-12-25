// Original private minimal software-WARP typed R32_UINT canary control.
// Exactly one group and one lane; host owns four words including three guards.
RWBuffer<uint> canary : register(u0);

[numthreads(1,1,1)]
void main(uint3 group : SV_GroupID, uint lane : SV_GroupIndex)
{
    uint count;
    canary.GetDimensions(count);
    if (count != 4u || group.x != 0u || group.y != 0u || group.z != 0u || lane != 0u)
        return;
    canary[1u] = 0x6e45c12bu;
}
