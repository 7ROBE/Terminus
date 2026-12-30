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
        KRWHWXNativeReadLayout native = {0};
        KRWHWXGenericReadLayout generic = {0};
        NSString* error = nil;
        CHECK(KRWHWXSelectReadLayout("read_h12_template", YES, &native, &generic, &error));
        CHECK(native.mapFileOffsets[0] == 0x52bc);
        CHECK(native.mapFileOffsets[3] == 0x55ec);

        const char* genericNames[] = {
            "read_template",
            "read_s6_template",
            "read_s9_template",
        };
        for (NSUInteger i = 0; i < 3; ++i) {
            CHECK(KRWHWXSelectReadLayout(genericNames[i], NO, &native, &generic, &error));
            CHECK(generic.commonMapFileOffsets[0] == 0x5608);
            CHECK(generic.commonMapFileOffsets[1] == 0x573c);
        }
        CHECK(!KRWHWXSelectReadLayout("unknown", NO, &native, &generic, &error));

        const char* zeroNames[] = {
            "zero_template", "zero_h12_template", "zero_h18_template", "zero_s6_template", "zero_s9_template",
        };
        KRWHWXZeroMapLayout zero = {0};
        for (NSUInteger i = 0; i < 5; ++i) {
            NSUInteger pairs = i == 2 ? 2 : 1;
            CHECK(KRWHWXSelectZeroLayout(zeroNames[i], pairs, &zero, &error));
            CHECK(zero.pairCount == pairs);
        }

        KRWHWXMaximumWriteLayout maximum = {0};
        KRWHWXExactWriteLayout exact = {0};
        KRWHWXSelectWriteLayouts(&maximum, &exact);
        CHECK(maximum.loadControlFileOffset == 0x5158);
        CHECK(exact.mapFileOffsets[5] == 0x7070);
    }
    puts("HWX OFFSETS PASS");
    return 0;
}
