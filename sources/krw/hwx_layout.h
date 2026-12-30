#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

enum {
    KRWHWXMaximumZeroMapPairs = 2,
    KRWHWXMaximumWriteValueCount = 3,
    KRWHWXExactWriteMapCount = 6,
};

typedef struct {
    NSUInteger pairCount;
    NSUInteger lowMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    NSUInteger highMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    // H18 has one redirect pair and one verified native descriptor for each
    // zero pair. Other templates leave these arrays at zero.
    NSUInteger redirectLowMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    NSUInteger redirectHighMapFileOffsets[KRWHWXMaximumZeroMapPairs];
    NSUInteger descriptorFileOffsets[KRWHWXMaximumZeroMapPairs];
} KRWHWXZeroMapLayout;

// The maximum-write template contains three compiler value objects. The live
// operation uses valueLowFileOffsets[0]. The other two offsets are retained so
// the resolver can prove that all three objects still have the expected shape.
typedef struct {
    NSUInteger targetMapFileOffsets[2];
    NSUInteger valueLowFileOffsets[KRWHWXMaximumWriteValueCount];
    NSUInteger loadControlFileOffset;
} KRWHWXMaximumWriteLayout;

// Three ordered low/high pairs carry the context, callee procedure and caller
// procedure. Each entry is the file offset of a complete PlanarMap record.
typedef struct {
    NSUInteger mapFileOffsets[KRWHWXExactWriteMapCount];
    NSUInteger loadControlFileOffset;
} KRWHWXExactWriteLayout;

FOUNDATION_EXPORT BOOL KRWHWXSelectZeroLayout(const char* templateName, NSUInteger expectedPairCount, KRWHWXZeroMapLayout* layout, NSString* _Nullable* _Nullable errorMessage);

FOUNDATION_EXPORT void KRWHWXSelectWriteLayouts(KRWHWXMaximumWriteLayout* maximumLayout, KRWHWXExactWriteLayout* exactLayout);

NS_ASSUME_NONNULL_END
