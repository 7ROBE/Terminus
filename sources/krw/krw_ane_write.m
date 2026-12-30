#import "krw_internal.h"

#import <string.h>
#import <unistd.h>

// These byte offsets describe the verified HWX templates and the target-owned
// 12 KiB scratch range used by zero and exact writes.
static const uint64_t kZeroRedirectProcedureOffset = 0x2500ULL;
static const uint64_t kZeroRedirectVectorOffset = 0x2620ULL;
static const uint64_t kZeroRedirectDescriptorOffset = 0x2640ULL;

static const uint64_t kExactFakeProcedureOffset = 0x2b38ULL;
static const uint64_t kExactFakeContextOffset = 0x2d30ULL;
static const uint64_t kExactStateVectorOffset = 0x2e10ULL;
static const uint64_t kExactStateVectorEndOffset = 0x2e60ULL;
static const uint64_t kExactStateOffset = 0x700ULL;
static const NSUInteger kExactStateCount = 9;
static const NSUInteger kExactStateRecordCount = kExactStateCount;
static const uint64_t kExactStateStride = 0x10ULL;
static const uint64_t kExactDescriptorVectorOffset = 0x2748ULL;
static const NSUInteger kExactBindVectorCapacity = 2;
static const uint64_t kExactBindSentinelDescriptorOffset = 0x28a0ULL;
static const uint64_t kExactBindSentinelMetadataOffset = 0x2920ULL;
static const uint64_t kExactDescriptorOffset = 0x2e80ULL;
static const uint64_t kExactMetadataVectorOffset = 0x2ef8ULL;
static const uint64_t kExactMetadataOffset = 0x2f00ULL;
static const uint64_t kExactTriplesOffset = 0x2f58ULL;
static const uint64_t kExactLogVectorOffset = 0x2980ULL;
static const uint64_t kExactLogBufferOffset = 0x29d0ULL;
static const uint64_t kExactLogRecordSize = 0x30ULL;
static const uint64_t kExactScratchEndOffset = 0x2fe8ULL;

static BOOL UsesComposedExactWrite(const KRWTarget* target) {
    return target && target->transientZeroWrite;
}

static BOOL UsesH12Carrier(const KRWTarget* target) {
    return target && target->hwxCPUSubtype == 3;
}

@interface KRWContext (ANEWritePrivate)
- (BOOL)validateAlignedWriteAddress:(uint64_t)address error:(NSError**)error;
- (BOOL)validateMaxWriteAddress:(uint64_t)address error:(NSError**)error;
- (BOOL)expectedFailResult:(KRWModelLoadResult*)result op:(NSString*)op error:(NSError**)error;
- (BOOL)prepareZeroRedirectScratchWithError:(NSError**)error;
@end

@implementation KRWContext (ANEWrite)

#pragma mark - Write primitives

- (BOOL)validateAlignedWriteAddress:(uint64_t)address error:(NSError**)error {
    if (!self.ready) return [self fail:@"krw not initialized" code:20 error:error];
    if (!KRWIsCanonicalKernelAddress(address) || (address & 7)) {
        return [self fail:[NSString stringWithFormat:@"write address is not canonical/aligned: %@", KRWHex64(address)] code:21 error:error];
    }
    return YES;
}

- (BOOL)validateMaxWriteAddress:(uint64_t)address error:(NSError**)error {
    uint64_t last = 0;
    if (!self.ready) return [self fail:@"krw not initialized" code:20 error:error];
    if (!KRWIsCanonicalKernelAddress(address) || __builtin_add_overflow(address, 7ULL, &last) || !KRWIsCanonicalKernelAddress(last)) {
        return [self fail:[NSString stringWithFormat:@"max-write address is not a canonical eight-byte window: %@", KRWHex64(address)] code:21 error:error];
    }
    return YES;
}

- (BOOL)expectedFailResult:(KRWModelLoadResult*)result op:(NSString*)op error:(NSError**)error {
    NSNumber* underlying = [result.loadError.userInfo[@"_ANEErrorUnderlyingStatus"] isKindOfClass:NSNumber.class] ? result.loadError.userInfo[@"_ANEErrorUnderlyingStatus"] : nil;
    NSNumber* stage = [result.loadError.userInfo[@"_ANEErrorLoadStage"] isKindOfClass:NSNumber.class] ? result.loadError.userInfo[@"_ANEErrorLoadStage"] : nil;
    BOOL expected = result && !result.exceptionRaised && !result.loaded && result.programHandle == 0 && result.loadError && [result.loadError.domain isEqualToString:@"com.apple.appleneuralengine"] &&
                    (result.loadError.code == 53 || result.loadError.code == 59) && underlying.unsignedIntValue == 1 && stage.unsignedIntValue == 4;
    if (!expected) {
        return [self fail:[NSString stringWithFormat:@"%@ did not reach the pinned post-store failure: loaded=%d handle=%llu error=%@", op, result.loaded, result.programHandle,
                                                     result.errorChain ?: @"missing-result"]
                     code:22
                    error:error];
    }
    return YES;
}

- (BOOL)prepareZeroRedirectScratchWithError:(NSError**)error {
    if (_target.zeroMapCount != 2 || _zeroRedirectScratchReady) return YES;

    const uint64_t base = self.scratchAddress;
    const uint64_t procedure = base + kZeroRedirectProcedureOffset;
    const uint64_t vector = base + kZeroRedirectVectorOffset;
    const uint64_t descriptor = base + kZeroRedirectDescriptorOffset;
    uint64_t scratchEnd = 0;
    if (!KRWIsCanonicalKernelAddress(base) || __builtin_add_overflow(base, _target.scratchSize, &scratchEnd) || _target.scratchSize < 0x2710 || descriptor + 0x78 > scratchEnd) {
        return [self fail:@"zero redirect exceeds its scratch contract" code:23 error:error];
    }

    typedef struct {
        uint64_t address;
        uint64_t value;
    } ZeroRedirectWrite;
    const ZeroRedirectWrite writes[] = {
        // Publish an empty bind range because this object persists in scratch.
        // A stale entry can otherwise reach descriptor->name at byte 0x68.
        {procedure + 0xd0, vector},
        {procedure + 0xd8, vector},
        {procedure + 0xe0, vector},
        {procedure + 0x100, vector},
        {procedure + 0x108, vector + sizeof(uint64_t)},
        {procedure + 0x110, vector + sizeof(uint64_t)},
        {vector, descriptor},
        // Resource kind 10 returns without storing through x4.
        {descriptor + 0x30, 10ULL << 16},
    };
    BOOL prepared = YES;
    for (NSUInteger i = 0; i < sizeof(writes) / sizeof(writes[0]); ++i) {
        if (![self write64MaxAtAddress:writes[i].address value:writes[i].value error:error]) {
            prepared = NO;
            break;
        }
    }
    if (!prepared) return NO;

    _zeroRedirectScratchReady = YES;
    return YES;
}

- (BOOL)zero64AtAddress:(uint64_t)address error:(NSError**)error {
    return [self zero64AtAddress:address loadResult:NULL error:error];
}

- (BOOL)zero64AtAddress:(uint64_t)address loadResult:(KRWModelLoadResult* _Nullable* _Nullable)loadResult error:(NSError**)error {
    if (loadResult) *loadResult = nil;
    if (![self validateAlignedWriteAddress:address error:error]) return NO;
    if (_target.zeroMapCount == 2 && ![self prepareZeroRedirectScratchWithError:error]) return NO;
    if (_zeroTemplate.length != _target.zeroTemplateSize || !_zeroMapLayoutReady || _zeroMapLayout.pairCount != _target.zeroMapCount || _target.zeroMapCount == 0 || _target.zeroMapCount > 2) {
        return [self fail:@"zero64 template layout is unavailable" code:23 error:error];
    }
    uint64_t encoded = 0;
    if (__builtin_add_overflow(address, 0x80ULL, &encoded)) {
        return [self fail:@"zero64 target overflow" code:24 error:error];
    }
    NSMutableData* model = [_zeroTemplate mutableCopy];
    if (_target.zeroMapCount == 2) {
        const uint64_t redirect = self.scratchAddress + kZeroRedirectProcedureOffset;
        for (NSUInteger i = 0; i < 2; ++i) {
            if (!KRWWrite32(model, _zeroMapLayout.redirectLowMapFileOffsets[i] + 0x9c, (uint32_t)redirect) ||
                !KRWWrite32(model, _zeroMapLayout.redirectHighMapFileOffsets[i] + 0x9c, (uint32_t)(redirect >> 32))) {
                return [self fail:@"zero64 redirect patch failed" code:23 error:error];
            }
        }
    }
    for (uint32_t i = 0; i < _target.zeroMapCount; ++i) {
        if (!KRWWrite32(model, _zeroMapLayout.lowMapFileOffsets[i] + 0x9c, (uint32_t)encoded) || !KRWWrite32(model, _zeroMapLayout.highMapFileOffsets[i] + 0x9c, (uint32_t)(encoded >> 32))) {
            return [self fail:@"zero64 target patch failed" code:23 error:error];
        }
    }
    KRWModelLoadResult* result = [_transport loadModelData:model operation:KRWModelOperationZero error:error];
    if (!result) return [self fail:@"zero64 transport failure" code:25 error:error];
    // Completed native graphs must match their confirmed input/output shape.
    BOOL h12Completed = _target.hwxCPUSubtype == 3 && _target.zeroMapCount == 1 && !result.exceptionRaised && result.loaded && result.programHandle != 0 && result.numInputs == 8 &&
                        result.numOutputs == 1 && !result.loadError;
    const BOOL s6Completed = _target.hwxCPUSubtype == 6 && _target.zeroMapCount == 1 && !result.exceptionRaised && result.loaded && result.programHandle != 0 && result.numInputs == 10 &&
                             result.numOutputs == 1 && !result.loadError;
    const BOOL h13Completed = _target.hwxCPUSubtype == 4 && _target.zeroMapCount == 2 && !result.exceptionRaised && result.loaded && result.programHandle != 0 && !result.loadError;
    const BOOL confirmedCompleted = _target.acceptsCompletedLoad && !result.exceptionRaised && result.loaded && result.programHandle != 0 && !result.loadError;
    if (!h12Completed && !s6Completed && !h13Completed && !confirmedCompleted && ![self expectedFailResult:result op:@"zero64" error:error]) return NO;
    if (loadResult) *loadResult = result;
    return YES;
}

- (BOOL)write64MaxAtAddress:(uint64_t)address value:(uint64_t)value error:(NSError**)error {
    return [self write64MaxAtAddress:address value:value loadResult:NULL error:error];
}

- (BOOL)write64MaxAtAddress:(uint64_t)address value:(uint64_t)value loadResult:(KRWModelLoadResult* _Nullable* _Nullable)loadResult error:(NSError**)error {
    if (loadResult) *loadResult = nil;
    if (![self validateMaxWriteAddress:address error:error]) return NO;
    if (_target.writeLowPlane == 0 || _target.writeHighPlane == 0) {
        return [self fail:@"write carrier is not resolved for this kernel" code:26 error:error];
    }
    if (_writeTemplate.length != _target.writeTemplateSize || !_maximumWriteLayoutReady) {
        return [self fail:@"write64_max template scalar mismatch" code:26 error:error];
    }
    NSMutableData* model = _writeModelScratch;
    if (model == nil) {
        model = [_writeTemplate mutableCopy];
        if (model == nil) {
            return [self fail:@"write model scratch unavailable" code:26 error:error];
        }
        _writeModelScratch = model;
    }
    const NSUInteger lowMap = _maximumWriteLayout.targetMapFileOffsets[0];
    const NSUInteger highMap = _maximumWriteLayout.targetMapFileOffsets[1];
    const NSUInteger valueOffset = _maximumWriteLayout.valueLowFileOffsets[0];
    if (!KRWWrite32(model, lowMap + 0x64, _target.writeLowPlane) || !KRWWrite32(model, lowMap + 0x9c, (uint32_t)address) || !KRWWrite32(model, highMap + 0x64, _target.writeHighPlane) ||
        !KRWWrite32(model, highMap + 0x9c, (uint32_t)(address >> 32)) || !KRWWrite32(model, valueOffset, (uint32_t)value) || !KRWWrite32(model, valueOffset + 8, (uint32_t)(value >> 32)) ||
        !KRWWrite64(model, _maximumWriteLayout.loadControlFileOffset, 0)) {
        return [self fail:@"write64_max model patch failed" code:26 error:error];
    }
    KRWModelLoadResult* result = [_transport loadModelData:model operation:KRWModelOperationMaximum error:error];
    if (!result) return [self fail:@"write64_max transport failure" code:27 error:error];
    BOOL redirectCompleted = _target.zeroMapCount == 2 && !result.exceptionRaised && result.loaded && result.programHandle != 0 && result.numInputs == 7 && result.numOutputs == 1;
    const BOOL s6Completed =
        _target.hwxCPUSubtype == 6 && _target.writeLowPlane == 93 && !result.exceptionRaised && result.loaded && result.programHandle != 0 && result.numInputs == 7 && result.numOutputs == 1;
    if (!redirectCompleted && !s6Completed && ![self expectedFailResult:result op:@"write64_max" error:error]) return NO;
    if (loadResult) *loadResult = result;
    return YES;
}

- (BOOL)composedWrite64AtAddress:(uint64_t)address value:(uint64_t)value error:(NSError**)error {
    return [self composedWrite64AtAddress:address value:value zeroLoadResult:NULL maxLoadResult:NULL error:error];
}

- (BOOL)composedWrite64AtAddress:(uint64_t)address
                           value:(uint64_t)value
                  zeroLoadResult:(KRWModelLoadResult* _Nullable* _Nullable)zeroLoadResult
                   maxLoadResult:(KRWModelLoadResult* _Nullable* _Nullable)maxLoadResult
                           error:(NSError**)error {
    if (zeroLoadResult) *zeroLoadResult = nil;
    if (maxLoadResult) *maxLoadResult = nil;
    if (![self validateAlignedWriteAddress:address error:error]) return NO;
    if (![self zero64AtAddress:address loadResult:zeroLoadResult error:error]) return NO;
    if (value == 0) return YES;
    if (![self write64MaxAtAddress:address value:value loadResult:maxLoadResult error:error]) return NO;
    return YES;
}

#pragma mark - Exact write context

- (BOOL)prepareExactWriteScratchWithError:(NSError**)error {
    _exactScratchReady = NO;
    const uint64_t base = self.scratchAddress;
    uint64_t scratchEnd = 0;
    uint64_t traceCounter = 0;
    if (!KRWIsCanonicalKernelAddress(base) || __builtin_add_overflow(base, _target.scratchSize, &scratchEnd) || _target.scratchSize < kExactScratchEndOffset ||
        __builtin_add_overflow(_target.traceRingCounter, self.slide, &traceCounter) || !KRWIsCanonicalKernelAddress(traceCounter)) {
        return [self fail:@"exact-write graph exceeds pinned writable scratch" code:28 error:error];
    }

    const uint64_t context = base + kExactFakeContextOffset;
    const uint64_t stateVector = base + kExactStateVectorOffset;
    const uint64_t state = base + kExactStateOffset;
    const uint64_t procedure = base + kExactFakeProcedureOffset;
    const uint64_t descriptorVector = base + kExactDescriptorVectorOffset;
    const uint64_t descriptor = base + kExactDescriptorOffset;
    const uint64_t bindDescriptorVector = base + KRWExactBindSentinelVectorOffset;
    const uint64_t bindDescriptor = base + kExactBindSentinelDescriptorOffset;
    const uint64_t bindMetadata = base + kExactBindSentinelMetadataOffset;
    const uint64_t metadataVector = base + kExactMetadataVectorOffset;
    const uint64_t metadata = base + kExactMetadataOffset;
    const uint64_t triples = base + kExactTriplesOffset;
    const uint64_t logVector = base + kExactLogVectorOffset;
    const uint64_t logBuffer = base + kExactLogBufferOffset;
    const uint64_t logRecordCapacity = 1;
    const uint64_t logBufferEnd = logBuffer + logRecordCapacity * kExactLogRecordSize;
    const BOOL h12NaturalZero = UsesH12Carrier(&_target);

    typedef struct {
        uint64_t address;
        uint64_t value;
    } ExactScratchWrite;
    ExactScratchWrite writes[1056] = {0};
    NSUInteger count = 0;
#define EXACT_SCRATCH_WRITE(a, v)                        \
    do {                                                 \
        writes[count++] = (ExactScratchWrite){(a), (v)}; \
    } while (0)
    EXACT_SCRATCH_WRITE(context + 0xa0, stateVector);
    EXACT_SCRATCH_WRITE(context + 0xa8, stateVector + kExactStateCount * sizeof(uint64_t));
    // Slots 0 through 8 hold parser caches. Slot 9 receives one owned state.
    EXACT_SCRATCH_WRITE(context + 0xb0, stateVector + (kExactStateCount + 1) * sizeof(uint64_t));
    // Keep the packed plane name and kind inside a non-wrapping interval.
    EXACT_SCRATCH_WRITE(context + 0x18, 0);
    EXACT_SCRATCH_WRITE(context + 0xd8, 1);
    // Every rebuilt record vector starts at index 0. Reusing index 9 would fail
    // the later nine-record builder's strict index bound.
    for (NSUInteger i = 0; i < kExactStateCount; ++i) {
        const uint64_t laneState = state + i * kExactStateStride;
        EXACT_SCRATCH_WRITE(stateVector + i * sizeof(uint64_t), laneState);
        // Byte 0 is valid; the three cached indices remain zero.
        EXACT_SCRATCH_WRITE(laneState, 1);
        EXACT_SCRATCH_WRITE(laneState + 8, 0);
    }

    EXACT_SCRATCH_WRITE(procedure, 0);
    EXACT_SCRATCH_WRITE(procedure + 0x40, logVector);
    EXACT_SCRATCH_WRITE(procedure + 0x50, triples);
    EXACT_SCRATCH_WRITE(procedure + 0x58, triples + 0x18);
    // Publish the live bind only after the complete graph is ready.
    EXACT_SCRATCH_WRITE(procedure + 0xa0, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xa8, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xb0, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xb8, 0);
    EXACT_SCRATCH_WRITE(procedure + 0xc0, 0);
    // This one-entry vector writes through the range at procedure+0x118.
    EXACT_SCRATCH_WRITE(procedure + 0x100, descriptorVector);
    EXACT_SCRATCH_WRITE(procedure + 0x108, descriptorVector + 8);
    // Controls replace +0x118/+0x120 with the requested output interval.
    EXACT_SCRATCH_WRITE(procedure + 0x130, metadataVector);
    EXACT_SCRATCH_WRITE(procedure + 0x138, metadataVector + 8);
    EXACT_SCRATCH_WRITE(procedure + 0x148, 0);
    EXACT_SCRATCH_WRITE(procedure + 0x150, 0);
    EXACT_SCRATCH_WRITE(procedure + 0x1f0, 0);

    EXACT_SCRATCH_WRITE(descriptorVector, descriptor);
    // Resource kind 2 selects helper type 9.
    EXACT_SCRATCH_WRITE(descriptor + 0x30, 2ULL << 16);
    EXACT_SCRATCH_WRITE(descriptor + 0x38, 0);
    EXACT_SCRATCH_WRITE(descriptor + 0x48, 0);
    EXACT_SCRATCH_WRITE(descriptor + 0x60, 0);
    EXACT_SCRATCH_WRITE(metadataVector, metadata);
    // The type-10 sentinel uses a separate descriptor and metadata pair.
    EXACT_SCRATCH_WRITE(metadata + 0x08, 0);
    EXACT_SCRATCH_WRITE(metadata + 0x48, 0);
    EXACT_SCRATCH_WRITE(metadata + 0x50, 0);
    EXACT_SCRATCH_WRITE(triples, 0);
    EXACT_SCRATCH_WRITE(triples + 8, 0);
    EXACT_SCRATCH_WRITE(triples + 0x10, 0);
    // begin/current/end at +0x08/+0x10/+0x18 select the empty-vector path.
    EXACT_SCRATCH_WRITE(logVector + 0x08, logBufferEnd);
    EXACT_SCRATCH_WRITE(logVector + 0x18, logBufferEnd);
    // Clear the unordered-map header that follows the vector.
    EXACT_SCRATCH_WRITE(logVector + 0x20, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x28, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x30, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x38, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x40, 0);
    EXACT_SCRATCH_WRITE(logVector + 0x48, 0x3f800000ULL);
    for (NSUInteger i = 1; i < kExactBindVectorCapacity; ++i) {
        EXACT_SCRATCH_WRITE(descriptorVector + i * sizeof(uint64_t), descriptor);
    }
    for (NSUInteger i = 0; i < kExactBindVectorCapacity; ++i) {
        EXACT_SCRATCH_WRITE(bindDescriptorVector + i * sizeof(uint64_t), bindDescriptor);
    }
    EXACT_SCRATCH_WRITE(procedure + KRWExactBindVectorOffset, bindDescriptorVector);
    EXACT_SCRATCH_WRITE(procedure + KRWExactBindVectorOffset + 8, bindDescriptorVector + kExactBindVectorCapacity * sizeof(uint64_t));
    EXACT_SCRATCH_WRITE(bindDescriptor + 0x30, 2ULL << 16);
    EXACT_SCRATCH_WRITE(bindDescriptor + 0x38, 0);
    EXACT_SCRATCH_WRITE(bindDescriptor + 0x48, bindMetadata);
    EXACT_SCRATCH_WRITE(bindDescriptor + 0x60, 0);
    EXACT_SCRATCH_WRITE(bindDescriptor + 0x70, 0);
    // Type 10 skips the bind. Type 9 remains exclusive to exact output.
    EXACT_SCRATCH_WRITE(bindMetadata + 0x08, 10);
    EXACT_SCRATCH_WRITE(bindMetadata + 0x48, 0);
    EXACT_SCRATCH_WRITE(bindMetadata + 0x50, 0);
    EXACT_SCRATCH_WRITE(context + 0x28, 0x40000);
#undef EXACT_SCRATCH_WRITE

    NSCAssert(count <= sizeof(writes) / sizeof(writes[0]), @"exact scratch write table overflow");
    NSCAssert(kExactStateVectorOffset + (kExactStateCount + 1) * sizeof(uint64_t) <= kExactStateVectorEndOffset && kExactStateRecordCount == kExactStateCount && kExactStateOffset >= 0x700 &&
                  kExactStateOffset + kExactStateRecordCount * kExactStateStride <= KRWScratchChildAOffset,
              @"exact state vector/cache packing is outside protected gaps");
    NSCAssert(kExactDescriptorVectorOffset >= KRWScratchAuxOffset + 0xb0 && kExactDescriptorVectorOffset + kExactBindVectorCapacity * sizeof(uint64_t) <= kExactFakeProcedureOffset &&
                  kExactBindSentinelMetadataOffset + 0x58 <= kExactLogVectorOffset && kExactLogVectorOffset + 0x50 <= kExactLogBufferOffset &&
                  kExactLogBufferOffset + kExactLogRecordSize <= kExactFakeProcedureOffset && kExactTriplesOffset + 0x18 <= kExactScratchEndOffset && (KRWReversibleScratchOffset & 7) == 0 &&
                  kExactDescriptorVectorOffset + kExactBindVectorCapacity * sizeof(uint64_t) <= KRWReversibleScratchOffset &&
                  KRWReversibleScratchOffset + KRWReversibleScratchSpan <= KRWExactBindSentinelVectorOffset &&
                  KRWExactBindSentinelVectorOffset + kExactBindVectorCapacity * sizeof(uint64_t) <= kExactBindSentinelDescriptorOffset &&
                  kExactBindSentinelDescriptorOffset + 0x78 <= kExactBindSentinelMetadataOffset && kExactBindSentinelMetadataOffset + 0x58 <= kExactFakeProcedureOffset,
              @"exact descriptor/graph packing is outside protected scratch");
    // H12 scratch does not overlap the trace, so leave its counter unchanged.
    if (!h12NaturalZero && ![self zero64AtAddress:traceCounter error:error]) return NO;
    for (NSUInteger i = 0; i < count; ++i) {
        // H12 scratch starts at zero. Seed scalars 1 and 10 with the monotonic
        // carrier; use zero+max composition for larger values.
        BOOL fieldWritten = YES;
        if (!h12NaturalZero || writes[i].value != 0) {
            BOOL smallH12Scalar = h12NaturalZero && (writes[i].value == 1 || writes[i].value == 10);
            fieldWritten =
                smallH12Scalar ? [self write64MaxAtAddress:writes[i].address value:writes[i].value error:error] : [self composedWrite64AtAddress:writes[i].address value:writes[i].value error:error];
        }
        if (!fieldWritten) return NO;
    }
    [self emit:@"KRW persistent carrier state ready"];
    _exactScratchReady = YES;
    return YES;
}

- (BOOL)write64ExactAtAddress:(uint64_t)address value:(uint64_t)value error:(NSError**)error {
    if (![self validateAlignedWriteAddress:address error:error]) return NO;
    uint64_t targetEnd = 0;
    if (__builtin_add_overflow(address, 8ULL, &targetEnd) || !KRWIsCanonicalKernelAddress(targetEnd - 1)) {
        return [self fail:@"write64_exact target window overflow" code:29 error:error];
    }
    const BOOL h12DirectZero = UsesH12Carrier(&_target) && value == 0;
    if (UsesComposedExactWrite(&_target) && !h12DirectZero) {
        // Zero then max writes an exact value; UINT64_MAX needs no clear.
        const BOOL transientTargetZero = value != UINT64_MAX;
        BOOL issued = transientTargetZero ? [self composedWrite64AtAddress:address value:value error:error] : [self write64MaxAtAddress:address value:value error:error];
        if (!issued) return NO;
        // Two-map loads need their measured 1.2 second visibility window.
        if (_target.zeroMapCount == 2) {
            usleep(1200 * 1000);
        }
        return YES;
    }
    if (!_exactScratchReady && ![self prepareExactWriteScratchWithError:error]) return NO;

    // [UINT64_MAX, UINT64_MAX+1) wraps, so use the max carrier directly.
    if (value == UINT64_MAX) {
        if (![self write64MaxAtAddress:address value:value error:error]) return NO;
        return YES;
    }

    const uint64_t base = self.scratchAddress;
    const uint64_t context = base + kExactFakeContextOffset;
    const uint64_t procedure = base + kExactFakeProcedureOffset;
    const uint64_t descriptor = base + kExactDescriptorOffset;
    const uint64_t bindDescriptor = base + kExactBindSentinelDescriptorOffset;
    const uint64_t logVector = base + kExactLogVectorOffset;
    const uint64_t logBuffer = base + kExactLogBufferOffset;
    uint64_t traceCounter = 0;
    if (__builtin_add_overflow(_target.traceRingCounter, self.slide, &traceCounter) || !KRWIsCanonicalKernelAddress(traceCounter) ||
        (!h12DirectZero && ![self zero64AtAddress:traceCounter error:error])) {
        _exactScratchReady = NO;
        return NO;
    }

    struct {
        uint64_t address;
        uint64_t value;
    } controls[32] = {0};
    NSUInteger controlCount = 0;
#define EXACT_CONTROL(a, v)                                             \
    do {                                                                \
        controls[controlCount++] = (__typeof__(controls[0])){(a), (v)}; \
    } while (0)
    if (!h12DirectZero) {
        EXACT_CONTROL(context + 0xd0, value);
        EXACT_CONTROL(descriptor + 0x70, value);
        EXACT_CONTROL(bindDescriptor + 0x70, value);
    }
    // +0x118/+0x120 is the complete output byte range.
    EXACT_CONTROL(procedure + 0x118, address);
    EXACT_CONTROL(procedure + 0x120, targetEnd);
    EXACT_CONTROL(logVector + 0x10, logBuffer);
    // Publish the live descriptor count last.
    EXACT_CONTROL(procedure + 0xa0, 1);
#undef EXACT_CONTROL
    NSCAssert(controlCount <= sizeof(controls) / sizeof(controls[0]), @"exact control write table overflow");
    for (NSUInteger i = 0; i < controlCount; ++i) {
        BOOL h12SmallControl = h12DirectZero && controls[i].value == 1 && controls[i].address == procedure + 0xa0;
        BOOL controlWritten = h12SmallControl ? [self write64MaxAtAddress:controls[i].address value:controls[i].value error:error]
                                              : [self composedWrite64AtAddress:controls[i].address value:controls[i].value error:error];
        if (!controlWritten) {
            _exactScratchReady = NO;
            return NO;
        }
    }
    // Wait for every two-map control store before consuming the graph again.
    if (_target.zeroMapCount == 2) {
        usleep(1200 * 1000);
    }

    if (_exactWriteTemplate.length != _target.exactWriteTemplateSize || !_exactWriteLayoutReady) {
        _exactScratchReady = NO;
        return [self fail:@"write64_exact template scalar mismatch" code:29 error:error];
    }
    NSMutableData* model = [_exactWriteTemplate mutableCopy];
    // The profile records the caller-procedure plane for its graph variant.
    const uint32_t callerProcedureLowPlane = _target.exactCallerProcedureLowPlane;
    const uint32_t callerProcedureHighPlane = callerProcedureLowPlane + 1;
    const NSUInteger* maps = _exactWriteLayout.mapFileOffsets;
    BOOL patched = KRWWrite32(model, maps[0] + 0x9c, (uint32_t)context) && KRWWrite32(model, maps[1] + 0x9c, (uint32_t)(context >> 32)) && KRWWrite32(model, maps[2] + 0x9c, (uint32_t)procedure) &&
                   KRWWrite32(model, maps[3] + 0x9c, (uint32_t)(procedure >> 32)) && KRWWrite32(model, maps[4] + 0x9c, (uint32_t)procedure) &&
                   KRWWrite32(model, maps[5] + 0x9c, (uint32_t)(procedure >> 32)) && KRWWrite32(model, maps[4] + 0x64, callerProcedureLowPlane) &&
                   KRWWrite32(model, maps[5] + 0x64, callerProcedureHighPlane) && KRWWrite64(model, _exactWriteLayout.loadControlFileOffset, 0);
    if (!patched) {
        _exactScratchReady = NO;
        return [self fail:@"write64_exact model patch failed" code:29 error:error];
    }

    KRWModelLoadResult* result = [_transport loadModelData:model operation:KRWModelOperationExactWrite error:error];
    if (!result || ![self expectedFailResult:result op:@"write64_exact" error:error]) {
        _exactScratchReady = NO;
        if (!result && error && !*error) {
            [self fail:@"write64_exact transport failure" code:29 error:error];
        }
        return NO;
    }
    return YES;
}

@end
