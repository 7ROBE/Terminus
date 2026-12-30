#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

enum {
    KRWHWXMaximumZeroMapPairs = 2,
    KRWHWXExactWriteMapCount = 6,
};

// Every offset below is a byte offset from the start of one verified HWX file.
// pairCount selects the entries that the model patcher can access.
typedef struct {
    NSUInteger pairCount;
    NSUInteger lowMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    NSUInteger highMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    // H18 has one redirect pair for each zero pair. Other templates leave
    // these arrays at zero.
    NSUInteger redirectLowMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    NSUInteger redirectHighMapFileOffsets[KRWHWXMaximumZeroMapPairs];
} KRWHWXZeroMapLayout;

// The maximum-write operation patches one compiler value object.
typedef struct {
    NSUInteger targetMapFileOffsets[2];
    NSUInteger valueLowFileOffset;
    NSUInteger loadControlFileOffset;
} KRWHWXMaximumWriteLayout;

// Three ordered low/high pairs carry the context, callee procedure and caller
// procedure. Each entry is the file offset of a complete PlanarMap record.
typedef struct {
    NSUInteger mapFileOffsets[KRWHWXExactWriteMapCount];
    NSUInteger loadControlFileOffset;
} KRWHWXExactWriteLayout;

FOUNDATION_EXPORT BOOL krw_hwx_select_zero_layout(const char* templateName, NSUInteger expectedPairCount, KRWHWXZeroMapLayout* layout, NSString* _Nullable* _Nullable errorMessage);

FOUNDATION_EXPORT void krw_hwx_get_write_layouts(KRWHWXMaximumWriteLayout* maximumLayout, KRWHWXExactWriteLayout* exactLayout);

NS_ASSUME_NONNULL_END
