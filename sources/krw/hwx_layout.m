#import "hwx_layout.h"

#import <string.h>

typedef struct {
    const char* name;
    KRWHWXZeroMapLayout layout;
} KRWZeroEntry;

/* These byte offsets belong to the bundled model files. templateNamed:
 * verifies each complete file by length and SHA-256 before this table is used,
 * so a changed compiler output cannot redirect a model patch. */
static const KRWZeroEntry kZeroLayouts[] = {
    {"zero_template",
     {
         .pairCount = 1,
         .lowMapFileOffsets = {0x5608},
         .highMapFileOffsets = {0x573c},
     }},
    {"zero_h12_template",
     {
         .pairCount = 1,
         .lowMapFileOffsets = {0x45f0},
         .highMapFileOffsets = {0x4724},
     }},
    {"zero_h18_template",
     {
         .pairCount = 2,
         .lowMapFileOffsets = {0x4338, 0x545c},
         .highMapFileOffsets = {0x446c, 0x5590},
         .redirectLowMapFileOffsets = {0x4204, 0x5328},
         .redirectHighMapFileOffsets = {0x40d0, 0x51f4},
     }},
    {"zero_s6_template",
     {
         .pairCount = 1,
         .lowMapFileOffsets = {0x42c8},
         .highMapFileOffsets = {0x43fc},
     }},
    {"zero_s9_template",
     {
         .pairCount = 1,
         .lowMapFileOffsets = {0x42c8},
         .highMapFileOffsets = {0x43fc},
     }},
};

static BOOL layout_fail(NSString* _Nullable* _Nullable message, const char* name) {
    if (message) *message = [NSString stringWithFormat:@"no sealed HWX layout for %s", name ?: "missing template"];
    return NO;
}

BOOL krw_hwx_select_zero_layout(const char* name, NSUInteger expectedPairCount, KRWHWXZeroMapLayout* layout, NSString* _Nullable* _Nullable errorMessage) {
    if (!name || !layout) return layout_fail(errorMessage, name);
    memset(layout, 0, sizeof(*layout));
    for (NSUInteger i = 0; i < sizeof(kZeroLayouts) / sizeof(*kZeroLayouts); ++i) {
        if (!strcmp(name, kZeroLayouts[i].name) && expectedPairCount == kZeroLayouts[i].layout.pairCount) {
            *layout = kZeroLayouts[i].layout;
            return YES;
        }
    }
    return layout_fail(errorMessage, name);
}

void krw_hwx_get_write_layouts(KRWHWXMaximumWriteLayout* maximum, KRWHWXExactWriteLayout* exact) {
    if (maximum)
        *maximum = (KRWHWXMaximumWriteLayout){
            .targetMapFileOffsets = {0x659c, 0x66d0},
            .valueLowFileOffset = 0x6aa8,
            .loadControlFileOffset = 0x5158,
        };
    if (exact)
        *exact = (KRWHWXExactWriteLayout){
            .mapFileOffsets = {0x659c, 0x66d0, 0x6cd4, 0x6e08, 0x6f3c, 0x7070},
            .loadControlFileOffset = 0x5158,
        };
}
