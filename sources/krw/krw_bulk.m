#import "krw_internal.h"

#import <mach/mach.h>
#import <mach/mach_host.h>
#import <mach/mach_time.h>
#import <string.h>
#import <unistd.h>

static NSString *const KRWBulkErrorDomain = @"com.0xjohnny.krw";
static const uint64_t kBulkPageSize = 0x4000ULL;
static const NSUInteger kBulkPrimeCalls = 16;
static const NSUInteger kBulkWindowLimit = 262144;
static const NSUInteger kBulkPollLimit = 524288;
static const uint64_t kBulkSessionLimitMilliseconds =
    30ULL * 60ULL * 1000ULL;

_Static_assert(HOST_VM_INFO64_COUNT == 0x68,
               "24B156 HOST_VM_INFO64 count changed");

static BOOL BulkUsesComposedExactWrite(const KRWTarget *target) {
    return target && target->transientZeroWrite;
}

static uint64_t BulkElapsedMilliseconds(uint64_t startTicks) {
    if (!startTicks) return 0;
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mach_timebase_info(&timebase);
    });
    uint64_t elapsedTicks = mach_absolute_time() - startTicks;
    __uint128_t nanoseconds = (__uint128_t)elapsedTicks * timebase.numer /
        timebase.denom;
    return (uint64_t)(nanoseconds / 1000000ULL);
}

// Each poll reuses caller-provided storage and does not allocate. Repeated ANE
// model creation can damage the app heap while the trigger is active, so an
// NSData creation at this point can abort the process. The caller owns `out`,
// which holds exactly `expectedCount` 32-bit words for one kernel copyout.
static kern_return_t BulkHostStatisticsFill(
    host_flavor_t flavor, mach_msg_type_number_t expectedCount,
    NSUInteger calls, uint32_t *out,
    mach_msg_type_number_t *lastCount) {
    if (expectedCount == 0 || expectedCount > HOST_VM_INFO64_COUNT) {
        return KERN_FAILURE;
    }
    if (calls == 0) calls = 1;
    kern_return_t result = KERN_FAILURE;
    mach_msg_type_number_t count = 0;
    for (NSUInteger index = 0; index < calls; ++index) {
        memset(out, 0, (size_t)expectedCount * sizeof(uint32_t));
        count = expectedCount;
        result = host_statistics64(mach_host_self(), flavor,
                                   (host_info64_t)out, &count);
        if (result != KERN_SUCCESS || count != expectedCount) break;
    }
    if (lastCount) *lastCount = count;
    return result;
}

static NSData *BulkHostStatisticsCacheCopy(
    host_flavor_t flavor, mach_msg_type_number_t expectedCount,
    NSUInteger calls, kern_return_t *lastReturn,
    mach_msg_type_number_t *lastCount) {
    if (expectedCount == 0 || expectedCount > HOST_VM_INFO64_COUNT) return nil;
    uint32_t words[HOST_VM_INFO64_COUNT] = {0};
    mach_msg_type_number_t count = 0;
    kern_return_t result = BulkHostStatisticsFill(
        flavor, expectedCount, calls, words, &count);
    if (lastReturn) *lastReturn = result;
    if (lastCount) *lastCount = count;
    if (result != KERN_SUCCESS || count != expectedCount) return nil;
    return [NSData dataWithBytes:words
                         length:(NSUInteger)expectedCount * sizeof(uint32_t)];
}

@interface KRWContext (BulkSessionPrivate)
- (BOOL)bulkReadAtAddress:(uint64_t)address
                   output:(void *)output
                     size:(size_t)size
                    error:(NSError **)error;
- (BOOL)setBulkReadDataPointer:(uint64_t)value
                    forceExact:(BOOL)forceExact
                         error:(NSError **)error;
- (BOOL)copyBulkReadAcknowledgedPointer:(uint64_t *)value
                                  error:(NSError **)error;
- (BOOL)waitForBulkReadDataPointer:(uint64_t)value
                             error:(NSError **)error;
- (void)releaseObservedLoadResult:(nullable KRWModelLoadResult *)result;
- (BOOL)performBulkReadSessionTeardownWithError:(NSError **)error;
@end

static BOOL KRWBulkRead(KRWContext *context, uint64_t address,
                        void *output, size_t size, NSError **error) {
    return [context bulkReadAtAddress:address output:output size:size
                                error:error];
}

static BOOL KRWSessionWrite(KRWContext *context, uint64_t address,
                            const void *input, size_t size, NSError **error) {
    return [context aneWriteAtAddress:address input:input size:size
                                error:error];
}

@implementation KRWContext (BulkSession)

#pragma mark - Acknowledged bulk cache session

- (BOOL)isBulkReadSessionActive {
    return _bulk.active;
}

- (BOOL)beginBulkReadSessionWithError:(NSError **)error {
    if (_bulk.active) {
        return [self fail:@"a bulk kernel read session is already open"
                         code:84 error:error];
    }
    if (!self.ready) {
        return [self fail:@"bulk session requires initialized kernel I/O"
                         code:84 error:error];
    }

    uint64_t control = 0;
    uint64_t originalData = 0;
    uint64_t ackControl = 0;
    uint64_t ackOriginalData = 0;
    uint64_t primaryPointerField = 0;
    uint64_t imageEnd = 0;
    uint64_t originalEnd = 0;
    uint64_t ackOriginalEnd = 0;
    const size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    const size_t ackWindowSize =
        (size_t)_target.bulkReadAckCount * sizeof(uint32_t);
    if (_target.bulkReadControlBase == 0 ||
        _target.bulkReadDataBase == 0 ||
        _target.bulkReadFlavor == 0 ||
        _target.bulkReadCount == 0 ||
        _target.bulkReadAckControlBase == 0 ||
        _target.bulkReadAckDataBase == 0 ||
        _target.bulkReadAckFlavor == 0 ||
        _target.bulkReadAckCount == 0 ||
        _target.bulkReadCount > HOST_VM_INFO64_COUNT ||
        _target.bulkReadAckCount > HOST_VM_INFO64_COUNT ||
        windowSize != 16 || ackWindowSize < sizeof(uint64_t) ||
        ackWindowSize > kBulkPageSize ||
        __builtin_add_overflow(_target.bulkReadControlBase,
                               self.slide, &control) ||
        __builtin_add_overflow(_target.bulkReadDataBase,
                               self.slide, &originalData) ||
        __builtin_add_overflow(_target.bulkReadAckControlBase,
                               self.slide, &ackControl) ||
        __builtin_add_overflow(_target.bulkReadAckDataBase,
                               self.slide, &ackOriginalData) ||
        __builtin_add_overflow(control, 0x18ULL, &primaryPointerField) ||
        __builtin_add_overflow(self.runtimeKernelBase, _target.imageSize,
                               &imageEnd) ||
        __builtin_add_overflow(originalData, windowSize, &originalEnd) ||
        __builtin_add_overflow(ackOriginalData, ackWindowSize,
                               &ackOriginalEnd) ||
        control < self.runtimeKernelBase || control + 0x28 > imageEnd ||
        originalData < self.runtimeKernelBase || originalEnd > imageEnd ||
        ackControl < self.runtimeKernelBase || ackControl + 0x28 > imageEnd ||
        ackOriginalData < self.runtimeKernelBase || ackOriginalEnd > imageEnd ||
        ackControl == control || ackOriginalData == originalData ||
        primaryPointerField < self.runtimeKernelBase ||
        primaryPointerField + ackWindowSize > imageEnd) {
        return [self fail:@"bulk cache address invariant failed"
                         code:84 error:error];
    }

    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *prime = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount,
        kBulkPrimeCalls, &hostReturn, &hostCount);
    if (!prime || prime.length != windowSize) {
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache prime failed kr=0x%x count=%u",
            hostReturn, hostCount] code:84 error:error];
    }
    NSData *ackPrime = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount,
        kBulkPrimeCalls, &hostReturn, &hostCount);
    if (!ackPrime || ackPrime.length != ackWindowSize) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache prime failed kr=0x%x count=%u",
            hostReturn, hostCount] code:84 error:error];
    }

    // Publish cleanup state before either record is frozen. A carrier error
    // can still leave its mapped store visible, so teardown must be able to
    // restore a partially configured session.
    memset(&_bulk, 0, sizeof(_bulk));
    _bulk.active = YES;
    _bulk.control = control;
    _bulk.originalData = originalData;
    _bulk.currentData = originalData;
    _bulk.pointerUncertain = NO;
    _bulk.ackControl = ackControl;
    _bulk.ackOriginalData = ackOriginalData;
    _bulk.ackCurrentData = ackOriginalData;
    _bulk.ackPointerUncertain = NO;
    _bulk.ackReady = NO;
    _bulk.windowCount = 0;
    _bulk.pointerPollCount = 0;
    _bulk.valuePollCount = 0;
    _bulk.startTicks = mach_absolute_time();

    NSError *ackError = nil;
    BOOL freezeAckLast = [self write64MaxAtAddress:ackControl
                                             value:UINT64_MAX
                                             error:&ackError];
    BOOL freezeAckCurrent = freezeAckLast &&
        [self write64MaxAtAddress:ackControl + 8 value:0x100
                            error:&ackError];
    NSData *ackFrozen = freezeAckCurrent ? BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount) : nil;
    if (!ackFrozen || ackFrozen.length != ackWindowSize) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache freeze failed: %@; "
             "kr=0x%x count=%u cleanup=%@%@",
            ackError.localizedDescription ?: @"unknown", hostReturn,
            hostCount, cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }

    _bulk.ackPointerUncertain = YES;
    KRWModelLoadResult *ackZeroResult = nil;
    KRWModelLoadResult *ackMaxResult = nil;
    BOOL redirected = NO;
    if (BulkUsesComposedExactWrite(&_target) && _target.zeroMapCount == 1) {
        // H12's carrier returns only after both stores are visible, so its
        // successful zero load can be released as soon as the cache confirms
        // the final pointer.
        redirected = [self composedWrite64AtAddress:ackControl + 0x18
                                               value:primaryPointerField
                                      zeroLoadResult:&ackZeroResult
                                       maxLoadResult:&ackMaxResult
                                               error:&ackError];
    } else {
        // H18 must retain its bounded settle here: this cache cannot safely
        // observe its own temporarily zero pointer. iPad uses direct exact.
        redirected = [self write64ExactAtAddress:ackControl + 0x18
                                      value:primaryPointerField
                                      error:&ackError];
    }
    uint64_t observedPointer = 0;
    if (redirected) {
        _bulk.ackCurrentData = primaryPointerField;
        _bulk.ackPointerUncertain = NO;
        redirected = [self copyBulkReadAcknowledgedPointer:&observedPointer
                                                     error:&ackError];
        if (redirected && observedPointer != originalData) {
            // A previously interrupted session (or a different kernel state)
            // can leave the primary cache pointed somewhere other than the
            // target's data base.  Adopt the observed pointer as this
            // session's baseline: every read retargets it before a copyout
            // and teardown restores this observed value, so nothing depends
            // on the target value matching the live kernel state.
            uint64_t observedEnd = 0;
            BOOL adoptable =
                KRWIsCanonicalKernelAddress(observedPointer) &&
                !__builtin_add_overflow(observedPointer,
                                        (uint64_t)windowSize - 1,
                                        &observedEnd) &&
                KRWIsCanonicalKernelAddress(observedEnd);
            if (adoptable) {
                originalData = observedPointer;
                _bulk.originalData = originalData;
                _bulk.currentData = originalData;
            } else {
                redirected = NO;
                ackError = [NSError errorWithDomain:KRWBulkErrorDomain code:84
                    userInfo:@{NSLocalizedDescriptionKey:
                        [NSString stringWithFormat:
                            @"acknowledgement cache observed %@ instead of %@",
                            KRWHex64(observedPointer), KRWHex64(originalData)]}];
            }
        }
        if (!redirected && !ackError) {
            ackError = [NSError errorWithDomain:KRWBulkErrorDomain code:84
                userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:
                        @"acknowledgement cache observed %@ instead of %@",
                        KRWHex64(observedPointer), KRWHex64(originalData)]}];
        }
    }
    if (!redirected) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache redirect failed: %@; cleanup=%@%@",
            ackError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    [self releaseObservedLoadResult:ackZeroResult];
    [self releaseObservedLoadResult:ackMaxResult];
    _bulk.ackReady = YES;

    NSError *freezeError = nil;
    BOOL freezeLast = [self write64MaxAtAddress:control
                                          value:UINT64_MAX
                                          error:&freezeError];
    BOOL freezeCurrent = freezeLast &&
        [self write64MaxAtAddress:control + 8 value:0x100
                            error:&freezeError];
    if (!freezeCurrent) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache freeze failed: %@; cleanup=%@%@",
            freezeError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    NSData *frozen = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount, 1,
        &hostReturn, &hostCount);
    if (!frozen || frozen.length != windowSize) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk frozen-cache check failed kr=0x%x count=%u; cleanup=%@%@",
            hostReturn, hostCount, cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }

    // Socket setup temporarily selects the bulk reader. Keep its unused write
    // slot valid with the direct ANE writer. Teardown selects the socket.
    _primitives = (KRWPrimitivePair){
        .read = KRWBulkRead,
        .write = KRWSessionWrite,
    };
    return YES;
}

- (BOOL)copyBulkReadAcknowledgedPointer:(uint64_t *)value
                                  error:(NSError **)error {
    if (!_bulk.active || _bulk.ackControl == 0 ||
        _target.bulkReadAckFlavor == 0 ||
        _target.bulkReadAckCount == 0) {
        return [self fail:@"bulk acknowledgement requested without a cache"
                         code:85 error:error];
    }
    if (_bulk.pointerPollCount >= kBulkPollLimit) {
        return [self fail:@"bulk acknowledgement poll limit reached"
                         code:85 error:error];
    }
    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *snapshot = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount);
    ++_bulk.pointerPollCount;
    if (!snapshot || snapshot.length < sizeof(uint64_t)) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement copy failed kr=0x%x count=%u",
            hostReturn, hostCount] code:85 error:error];
    }
    uint64_t observed = 0;
    memcpy(&observed, snapshot.bytes, sizeof(observed));
    if (value) *value = observed;
    return YES;
}

- (BOOL)waitForBulkReadDataPointer:(uint64_t)value
                             error:(NSError **)error {
    uint64_t start = mach_absolute_time();
    uint64_t observed = 0;
    while (BulkElapsedMilliseconds(start) <= 1500) {
        NSError *pollError = nil;
        if (![self copyBulkReadAcknowledgedPointer:&observed
                                             error:&pollError]) {
            return [self fail:[NSString stringWithFormat:
                @"bulk pointer acknowledgement failed: %@",
                pollError.localizedDescription ?: @"unknown"]
                             code:85 error:error];
        }
        if (observed == value) return YES;
        usleep(1000);
    }
    return [self fail:[NSString stringWithFormat:
        @"bulk pointer acknowledgement timed out wanted=%@ observed=%@",
        KRWHex64(value), KRWHex64(observed)] code:85 error:error];
}

- (void)releaseObservedLoadResult:(KRWModelLoadResult *)result {
    if (!result || result.programHandle == 0) return;
    // Every result already owns a delayed unload. Queue an immediate unload
    // after the mapped store is visible. If this request fails, the delayed
    // unload remains responsible for releasing the model.
    [_transport acknowledgeObservedLoadResult:result error:nil];
}

- (BOOL)setBulkReadDataPointer:(uint64_t)value
                    forceExact:(BOOL)forceExact
                         error:(NSError **)error {
    if (!_bulk.active || !_bulk.ackReady) {
        return [self fail:@"bulk pointer update without an acknowledged session"
                         code:85 error:error];
    }
    if (!_bulk.pointerUncertain && _bulk.currentData == value) {
        return YES;
    }

    const uint64_t previous = _bulk.currentData;
    const BOOL monotonic = !forceExact && !_bulk.pointerUncertain &&
        value > previous;
    _bulk.pointerUncertain = YES;
    BOOL issued = NO;
    KRWModelLoadResult *zeroResult = nil;
    KRWModelLoadResult *maxResult = nil;
    if (monotonic) {
        issued = [self write64MaxAtAddress:_bulk.control + 0x18
                                     value:value loadResult:&maxResult
                                     error:error];
    } else if (BulkUsesComposedExactWrite(&_target)) {
        // The acknowledgement cache treats the pointer field as data, so it
        // safely observes the zero+max pair without dereferencing the zero.
        issued = [self composedWrite64AtAddress:_bulk.control + 0x18
                                           value:value
                                  zeroLoadResult:&zeroResult
                                   maxLoadResult:&maxResult
                                           error:error];
    } else {
        issued = [self write64ExactAtAddress:_bulk.control + 0x18
                                  value:value error:error];
    }
    if (!issued) return NO;

    if (![self waitForBulkReadDataPointer:value error:error]) {
        return NO;
    }
    [self releaseObservedLoadResult:zeroResult];
    [self releaseObservedLoadResult:maxResult];
    _bulk.currentData = value;
    _bulk.pointerUncertain = NO;
    return YES;
}

- (BOOL)bulkReadAtAddress:(uint64_t)address
                   output:(void *)output
                     size:(size_t)size
                    error:(NSError **)error {
    if (!_bulk.active) {
        return [self fail:@"bulk read requested without an open session"
                         code:85 error:error];
    }
    if (size == 0) return YES;
    if (!output || !KRWIsCanonicalKernelAddress(address)) {
        return [self fail:@"bulk read received an invalid kernel range"
                         code:85 error:error];
    }
    uint64_t requestedEnd = 0;
    if (__builtin_add_overflow(address, (uint64_t)size - 1,
                               &requestedEnd) ||
        !KRWIsCanonicalKernelAddress(requestedEnd)) {
        return [self fail:@"bulk read kernel range overflow"
                         code:85 error:error];
    }
    if (BulkElapsedMilliseconds(_bulk.startTicks) >
        kBulkSessionLimitMilliseconds) {
        return [self fail:@"bulk session exceeded its 30 minute bound"
                         code:85 error:error];
    }

    uint8_t *destination = output;
    uint64_t cursor = address;
    size_t remaining = size;
    const uint64_t pageMask = kBulkPageSize - 1;
    const size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    while (remaining != 0) {
        if (_bulk.windowCount >= kBulkWindowLimit) {
            return [self fail:@"bulk session window limit reached"
                             code:85 error:error];
        }
        uint64_t pageOffset = cursor & pageMask;
        size_t pageRemaining = (size_t)(kBulkPageSize - pageOffset);
        size_t amount = MIN(remaining, pageRemaining);
        amount = MIN(amount, windowSize);

        // The 16-byte flavor-3 record matches one allocator tag granule.
        // Align every copyout so the kernel memcpy cannot cross into a
        // differently tagged neighboring allocation.
        uint64_t windowStart = cursor & ~((uint64_t)windowSize - 1);
        size_t sourceOffset = (size_t)(cursor - windowStart);
        amount = MIN(amount, windowSize - sourceOffset);
        if (_bulk.currentData != windowStart &&
            ![self setBulkReadDataPointer:windowStart forceExact:NO
                                    error:error]) {
            return NO;
        }

        uint32_t words[HOST_VM_INFO64_COUNT] = {0};
        mach_msg_type_number_t hostCount = 0;
        kern_return_t hostReturn = BulkHostStatisticsFill(
            _target.bulkReadFlavor, _target.bulkReadCount, 1,
            words, &hostCount);
        if (hostReturn != KERN_SUCCESS ||
            hostCount != _target.bulkReadCount) {
            return [self fail:[NSString stringWithFormat:
                @"bulk copyout %@ failed kr=0x%x count=%u",
                KRWHex64(windowStart), hostReturn, hostCount]
                             code:85 error:error];
        }
        memcpy(destination, (const uint8_t *)words + sourceOffset, amount);
        ++_bulk.windowCount;
        destination += amount;
        cursor += amount;
        remaining -= amount;
    }
    return YES;
}

#pragma mark - Bulk session teardown

- (BOOL)endBulkReadSessionWithError:(NSError **)error {
    if (!_bulk.active) return YES;

    if (!_bulk.ackReady) {
        // A begin that failed before the acknowledgement cache was ready
        // leaves the session half configured, and the ordered restore path
        // below cannot run without an acknowledged session.  Restore the
        // primary data pointer directly and drop the session so every later
        // read falls back to the sealed path instead of failing forever.
        NSError *directError = nil;
        BOOL directRestore = NO;
        if (BulkUsesComposedExactWrite(&_target) && _target.zeroMapCount == 1) {
            directRestore = [self composedWrite64AtAddress:
                _bulk.control + 0x18
                                                   value:_bulk.originalData
                                                   error:&directError];
        } else {
            directRestore = [self write64MaxAtAddress:
                _bulk.control + 0x18
                                               value:_bulk.originalData
                                               error:&directError];
        }
        _bulk.active = NO;
        _bulk.ackReady = NO;
        _bulk.pointerUncertain = NO;
        _bulk.ackPointerUncertain = NO;
        [self selectRuntimePrimitives];
        if (!directRestore) {
            return [self fail:[NSString stringWithFormat:
                @"bulk partial-session restore failed: %@",
                directError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
        }
        return YES;
    }

    BOOL result = [self performBulkReadSessionTeardownWithError:error];
    if (!result) {
        // Even when an ordered restore step failed, stop routing reads
        // through the half torn down cache.
        _bulk.active = NO;
        _bulk.ackReady = NO;
    }
    [self selectRuntimePrimitives];
    return result;
}

- (BOOL)performBulkReadSessionTeardownWithError:(NSError **)error {
    if (!_bulk.active) return YES;

    NSError *restoreError = nil;
    BOOL restored = [self setBulkReadDataPointer:_bulk.originalData
                                      forceExact:_bulk.pointerUncertain
                                           error:&restoreError];
    if (!restored) {
        return [self fail:[NSString stringWithFormat:
            @"bulk data-pointer restore failed: %@",
            restoreError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }

    BOOL ackRestored = YES;
    KRWModelLoadResult *ackRestoreZero = nil;
    KRWModelLoadResult *ackRestoreMax = nil;
    if (_bulk.ackPointerUncertain ||
        _bulk.ackCurrentData != _bulk.ackOriginalData) {
        const BOOL monotonic = !_bulk.ackPointerUncertain &&
            _bulk.ackOriginalData > _bulk.ackCurrentData;
        _bulk.ackPointerUncertain = YES;
        if (monotonic) {
            ackRestored = [self write64MaxAtAddress:
                _bulk.ackControl + 0x18
                                                value:_bulk.ackOriginalData
                                           loadResult:&ackRestoreMax
                                                error:&restoreError];
            if (ackRestored && _target.zeroMapCount == 2) {
                // This cache cannot acknowledge its own pointer. Only H18's
                // asynchronous carrier needs the measured visibility bound.
                usleep(1200 * 1000);
            }
        } else if (BulkUsesComposedExactWrite(&_target) &&
                   _target.zeroMapCount == 1) {
            ackRestored = [self composedWrite64AtAddress:
                _bulk.ackControl + 0x18
                                                   value:_bulk.ackOriginalData
                                          zeroLoadResult:&ackRestoreZero
                                           maxLoadResult:&ackRestoreMax
                                                   error:&restoreError];
        } else {
            ackRestored = [self write64ExactAtAddress:_bulk.ackControl + 0x18
                                           value:_bulk.ackOriginalData
                                           error:&restoreError];
        }
        if (ackRestored) {
            _bulk.ackCurrentData = _bulk.ackOriginalData;
            _bulk.ackPointerUncertain = NO;
            [self releaseObservedLoadResult:ackRestoreZero];
            [self releaseObservedLoadResult:ackRestoreMax];
        }
    }
    if (!ackRestored) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-pointer restore failed: %@",
            restoreError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }

    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    KRWModelLoadResult *ackCurrentResult = nil;
    KRWModelLoadResult *ackLastResult = nil;
    NSError *ackCurrentError = nil;
    NSError *ackLastError = nil;
    BOOL resetAckCurrent = [self zero64AtAddress:_bulk.ackControl + 8
                                      loadResult:&ackCurrentResult
                                           error:&ackCurrentError];
    BOOL resetAckLast = resetAckCurrent &&
        [self zero64AtAddress:_bulk.ackControl
                   loadResult:&ackLastResult error:&ackLastError];
    if (!resetAckLast) {
        NSError *cause = ackCurrentError ?: ackLastError;
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache rearm failed: %@",
            cause.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }
    NSData *ackRearmed = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount);
    if (!ackRearmed ||
        ackRearmed.length !=
            (size_t)_target.bulkReadAckCount * sizeof(uint32_t)) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache refresh failed kr=0x%x count=%u",
            hostReturn, hostCount] code:86 error:error];
    }
    [self releaseObservedLoadResult:ackCurrentResult];
    [self releaseObservedLoadResult:ackLastResult];

    KRWModelLoadResult *currentResult = nil;
    KRWModelLoadResult *lastResult = nil;
    NSError *currentError = nil;
    NSError *lastError = nil;
    BOOL resetCurrent = [self zero64AtAddress:_bulk.control + 8
                                   loadResult:&currentResult
                                        error:&currentError];
    BOOL resetLast = resetCurrent &&
        [self zero64AtAddress:_bulk.control
                   loadResult:&lastResult error:&lastError];
    if (!resetLast) {
        NSError *cause = currentError ?: lastError;
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache rearm failed: %@",
            cause.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }
    NSData *rearmed = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount, 1,
        &hostReturn, &hostCount);
    size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    if (!rearmed || rearmed.length != windowSize) {
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache refresh failed kr=0x%x count=%u",
            hostReturn, hostCount] code:86 error:error];
    }
    [self releaseObservedLoadResult:currentResult];
    [self releaseObservedLoadResult:lastResult];

    memset(&_bulk, 0, sizeof(_bulk));
    return YES;
}

@end
