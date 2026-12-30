#include "offsets.h"

#include <assert.h>
#include <stdio.h>

static void Check(const char *machine, const char *build,
                  uint64_t base, uint32_t generation,
                  uint32_t link, uint32_t mutex)
{
    KRWKernelLayout layout = {0};
    char reason[128] = {0};
    assert(krw_offsets_find(machine, build, &layout,
                            reason, sizeof(reason)) == 0);
    assert(layout.staticKernelBase == base);
    assert(layout.aneGeneration == generation);
    assert(layout.readPostObjectLinkOffset == link);
    assert(layout.remoteCallThreadMutexOffset == mutex);
    uint32_t sharedSlide = base == UINT64_C(0xfffffe000700c000) ?
        (build[2] == 'A' ? 0x644 : 0x640) : 0;
    assert(layout.remoteCallTaskSharedRegionSlideOffset == sharedSlide);
    assert(krw_offsets_validate(&layout, reason, sizeof(reason)) == 0);
}

int main(void)
{
    Check("iPhone12,5", "24B156", UINT64_C(0xfffffff00700c000),
          KRWANEGenerationH11, 0, 0x430);
    Check("iPhone15,4", "24A446", UINT64_C(0xfffffff00700c000),
          KRWANEGenerationH11, 0x2710, 0x438);
    Check("iPad17,1", "24B156", UINT64_C(0xfffffe000700c000),
          KRWANEGenerationH16, 0, 0x448);
    Check("iPhone19,2", "24A446", UINT64_C(0xfffffe000700c000),
          KRWANEGenerationH16, 0x2710, 0x450);

    KRWKernelLayout unknown = {0};
    assert(krw_offsets_find("iPhone0,0", "0A0", &unknown,
                            NULL, 0) != 0);
    puts("OFFSETS PASS");
    return 0;
}
