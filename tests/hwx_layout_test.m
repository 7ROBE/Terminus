#import <Foundation/Foundation.h>

#import "../sources/krw/hwx_layout.h"

#define CHECK(value)                                                     \
    do {                                                                 \
        if (!(value)) {                                                  \
            fprintf(stderr, "HWX FAIL line %d: %s\n", __LINE__, #value); \
            return 1;                                                    \
        }                                                                \
    } while (0)

int main(void) {
    @autoreleasepool {
        NSString* error = nil;
        const char* zeroNames[] = {
            "zero_template", "zero_h12_template", "zero_h18_template", "zero_s6_template", "zero_s9_template",
        };
        KRWHWXZeroMapLayout zero = {0};
        for (NSUInteger i = 0; i < 5; ++i) {
            NSUInteger pairs = i == 2 ? 2 : 1;
            CHECK(krw_hwx_select_zero_layout(zeroNames[i], pairs, &zero, &error));
            CHECK(zero.pairCount == pairs);
        }
        KRWHWXMaximumWriteLayout maximum = {0};
        KRWHWXExactWriteLayout exact = {0};
        krw_hwx_get_write_layouts(&maximum, &exact);
        CHECK(maximum.loadControlFileOffset == 0x5158);
        CHECK(exact.mapFileOffsets[5] == 0x7070);
    }
    puts("HWX OFFSETS PASS");
    return 0;
}
