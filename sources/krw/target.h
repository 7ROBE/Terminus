#import <Foundation/Foundation.h>
#import "../kaslr/offsets.h"

NS_ASSUME_NONNULL_BEGIN

// One bundled model file. The byte count and SHA-256 digest identify the exact
// compiler output before Terminus patches any fields.
typedef struct {
    const char* name;
    size_t size;
    const char* sha256;
} KRWModelTemplate;

// The live ANE subtype and kernel geometry select one sealed carrier plan.
typedef struct {
    // A composed exact write clears one 8-byte target before the max store.
    // The caller must keep that target quiescent between both model loads.
    BOOL transientZeroWrite;
    // Some confirmed carriers return a live program after their mapped store.
    BOOL acceptsCompletedLoad;
    uint32_t aneSubtype;
    uint32_t writeLowPlane;
    uint32_t writeHighPlane;
    uint32_t zeroMapCount;
    // Low output plane that overwrites the exact caller's saved procedure.
    uint32_t exactCallerProcedureLowPlane;
    // Non-null selects the compiler-clone transport for this ANE architecture.
    const char* _Nullable cloneArchitecture;
    KRWModelTemplate maximumWrite;
    KRWModelTemplate exactWrite;
    KRWModelTemplate zeroWrite;
} KRWTarget;

// Read the ANE CPU subtype that the running driver publishes for this phone.
// The value selects a bundled model compiled for the live ANE architecture.
FOUNDATION_EXPORT BOOL krw_read_ane_subtype(uint32_t* subtype, NSString* _Nullable* _Nullable errorMessage);

// Convert a structurally verified kernel layout and live ANE CPU subtype into
// one carrier plan. The function rejects combinations that have no submitted
// hardware evidence. It does not consult a machine or build table.
FOUNDATION_EXPORT BOOL krw_target_configure(const KRWKernelLayout* layout, uint32_t aneSubtype, KRWTarget* target, NSString* _Nullable* _Nullable errorMessage);

NS_ASSUME_NONNULL_END
