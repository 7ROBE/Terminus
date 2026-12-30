#import <Foundation/Foundation.h>
#import "../kaslr/offsets.h"

NS_ASSUME_NONNULL_BEGIN

// The live ANE subtype and kernel geometry select one sealed carrier plan.
typedef struct {
    // A composed exact write clears one 8-byte target before the max store.
    // The caller must keep that target quiescent between both model loads.
    BOOL transientZeroWrite;
    // Some confirmed carriers return a live program after their mapped store.
    BOOL acceptsCompletedLoad;
    uint32_t hwxCPUSubtype;
    uint32_t writeLowPlane;
    uint32_t writeHighPlane;
    uint32_t zeroMapCount;
    // Low output plane that overwrites the exact caller's saved procedure.
    uint32_t exactCallerProcedureLowPlane;
    // Non-null selects the compiler-clone transport for this ANE architecture.
    const char* _Nullable cloneArchitecture;
    const char* writeTemplate;
    size_t writeTemplateSize;
    const char* writeTemplateSHA256;
    const char* exactWriteTemplate;
    size_t exactWriteTemplateSize;
    const char* exactWriteTemplateSHA256;
    const char* zeroTemplate;
    size_t zeroTemplateSize;
    const char* zeroTemplateSHA256;
} KRWTarget;

// Read the ANE CPU subtype that the running driver publishes for this phone.
// The value selects a bundled model compiled for the live ANE architecture.
FOUNDATION_EXPORT BOOL KRWReadANECPUSubtype(uint32_t* subtype, NSString* _Nullable* _Nullable errorMessage);

// Convert a structurally verified kernel layout and live ANE CPU subtype into
// one carrier plan. The function rejects combinations that have no submitted
// hardware evidence. It does not consult a machine or build table.
FOUNDATION_EXPORT BOOL KRWTargetConfigure(const KRWKernelLayout* layout, uint32_t hwxCPUSubtype, KRWTarget* target, NSString* _Nullable* _Nullable errorMessage);

NS_ASSUME_NONNULL_END
