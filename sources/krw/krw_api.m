#import "krw_internal.h"
#import "krw_private.h"

static KRWContext* gContext;
static krw_log_block_t gLogger;
static NSString* gLastError = @"";
static const NSTimeInterval KRWTransportQuiesceTimeout = 180.0;
static int KRWAPISetError(KRWStatus status, NSString* message);

void KRWAPIClearError(void) {
    gLastError = @"";
}

static void KRWAPILog(NSString* message) {
    if (gLogger) gLogger(message ?: @"");
}

// Initialization can fail after a temporary read session redirects a cache,
// after ANE work starts, or after the socket carrier owns kernel state. Restore
// cache pointers, drain ANE work, then release the selected carrier in that
// order. A failed step retains the context for krw_deinit or the next krw_init.
static BOOL KRWAPICleanupContext(NSString** details) {
    if (!gContext) return YES;

    NSError* bulkError = nil;
    if (![gContext endBulkReadSessionWithError:&bulkError]) {
        if (details) {
            *details = [NSString stringWithFormat:@"bulk: %@", bulkError.localizedDescription ?: @"restore failed"];
        }
        return NO;
    }

    NSError* quiesceError = nil;
    if (![gContext quiesceTransportWithTimeout:KRWTransportQuiesceTimeout error:&quiesceError]) {
        if (details) {
            *details = [NSString stringWithFormat:@"transport: %@", quiesceError.localizedDescription ?: @"drain failed"];
        }
        return NO;
    }

    NSError* teardownError = nil;
    if (![gContext teardownWithError:&teardownError]) {
        if (details) {
            *details = [NSString stringWithFormat:@"carrier: %@", teardownError.localizedDescription ?: @"restore failed"];
        }
        return NO;
    }

    gContext.ready = NO;
    gContext = nil;
    return YES;
}

static int KRWAPIFailInitialization(KRWStatus status, NSString* message) {
    NSString* cleanupDetails = nil;
    if (!KRWAPICleanupContext(&cleanupDetails)) {
        message = [message stringByAppendingFormat:@"; cleanup incomplete: %@", cleanupDetails ?: @"unknown failure"];
    }
    return KRWAPISetError(status, message);
}

static int KRWAPISetError(KRWStatus status, NSString* message) {
    gLastError = [message copy] ?: @"unknown KRW error";
    KRWAPILog([NSString stringWithFormat:@"KRW error %ld: %@", (long)status, gLastError]);
    return (int)status;
}

static int KRWAPIValidateBuffer(uint64_t address, const void* buffer, size_t size, NSString* operation) {
    if (!gContext.primitiveActive) {
        return KRWAPISetError(KRWStatusNotReady, @"KRW is not initialized");
    }
    if (size == 0) return KRWStatusOK;
    if (!buffer) {
        return KRWAPISetError(KRWStatusInvalidArgument, [NSString stringWithFormat:@"%@ buffer is null", operation]);
    }

    uint64_t end = 0;
    if (!KRWIsCanonicalKernelAddress(address) || __builtin_add_overflow(address, (uint64_t)size - 1, &end) || !KRWIsCanonicalKernelAddress(end)) {
        return KRWAPISetError(KRWStatusOutOfRange, [NSString stringWithFormat:@"%@ range %@+0x%zx is not canonical kernel memory", operation, KRWHex64(address), size]);
    }
    return KRWStatusOK;
}

int krw_init(krw_log_block_t logger) {
    @synchronized(KRWContext.class) {
        if (logger) gLogger = [logger copy];
        if (gContext.primitiveActive) {
            KRWAPIClearError();
            return KRWStatusOK;
        }
        if (gContext) {
            NSString* cleanupDetails = nil;
            if (!KRWAPICleanupContext(&cleanupDetails)) {
                return KRWAPISetError(KRWStatusNotReady, [NSString stringWithFormat:@"previous KRW setup cleanup is incomplete: %@", cleanupDetails ?: @"unknown failure"]);
            }
        }
        gContext = [[KRWContext alloc] initWithLogger:gLogger];

        NSError* error = nil;
        if (![gContext initializeWithError:&error]) {
            return KRWAPIFailInitialization(KRWStatusPrimitiveFailed, error.localizedDescription ?: @"KRW initialization failed");
        }
        if (!gContext.ready) {
            return KRWAPIFailInitialization(KRWStatusNotReady, @"KRW initialization returned not-ready");
        }

        if (![gContext activatePrimitiveWithError:&error]) {
            NSString* message = error.localizedDescription ?: @"KRW primitive activation failed";
            return KRWAPIFailInitialization(KRWStatusPrimitiveFailed, message);
        }

        KRWAPIClearError();
        KRWAPILog([NSString stringWithFormat:@"KRW ready: slide=%@ base=%@", KRWHex64(gContext.slide), KRWHex64(gContext.runtimeKernelBase)]);
        return KRWStatusOK;
    }
}

int krw_deinit(void) {
    @synchronized(KRWContext.class) {
        NSString* cleanupDetails = nil;
        if (!KRWAPICleanupContext(&cleanupDetails)) {
            return KRWAPISetError(KRWStatusPrimitiveFailed, [NSString stringWithFormat:@"KRW cleanup incomplete: %@", cleanupDetails ?: @"unknown failure"]);
        }
        KRWAPILog(@"KRW stopped");
        gLogger = nil;
        KRWAPIClearError();
        return KRWStatusOK;
    }
}

int krw_kreadbuf(uint64_t address, void* output, size_t size) {
    @synchronized(KRWContext.class) {
        int status = KRWAPIValidateBuffer(address, output, size, @"kreadbuf");
        if (status != KRWStatusOK || size == 0) return status;

        NSError* error = nil;
        if (![gContext readAtAddress:address output:output size:size error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed, [NSString stringWithFormat:@"kreadbuf %@ failed: %@", KRWHex64(address), error.localizedDescription ?: @"unknown error"]);
        }
        KRWAPIClearError();
        return KRWStatusOK;
    }
}

int krw_kwrite64(uint64_t address, uint64_t value) {
    @synchronized(KRWContext.class) {
        int status = KRWAPIValidateBuffer(address, &value, sizeof(value), @"kwrite64");
        if (status != KRWStatusOK || (address & 7)) return status != KRWStatusOK ? status : KRWAPISetError(KRWStatusInvalidArgument, @"kwrite64 address is not aligned");

        NSError* error = nil;
        if (![gContext writeAtAddress:address input:&value size:sizeof(value) error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed, [NSString stringWithFormat:@"kwrite64 %@ failed: %@", KRWHex64(address), error.localizedDescription ?: @"unknown error"]);
        }
        KRWAPIClearError();
        return KRWStatusOK;
    }
}

BOOL krw_is_ready(void) {
    @synchronized(KRWContext.class) {
        return gContext.primitiveActive;
    }
}

KRWInfo krw_info(void) {
    @synchronized(KRWContext.class) {
        KRWInfo info = {0};
        if (!gContext.primitiveActive) return info;
        info.kernelSlide = gContext.slide;
        info.kernelBase = gContext.runtimeKernelBase;
        return info;
    }
}

NSString* krw_last_error(void) {
    @synchronized(KRWContext.class) {
        return [gLastError copy] ?: @"";
    }
}

#pragma mark - Demo operations

int krw_pid_hash_descriptor(uint64_t* address) {
    @synchronized(KRWContext.class) {
        uint64_t runtime = 0;
        if (!address) return KRWAPISetError(KRWStatusInvalidArgument, @"missing PID-hash output");
        if (!gContext.primitiveActive || !gContext->_target.socketPIDHashDescriptor || __builtin_add_overflow(gContext->_target.socketPIDHashDescriptor, gContext.slide, &runtime)) {
            return KRWAPISetError(KRWStatusNotReady, @"resolved PID-hash descriptor is unavailable");
        }
        *address = runtime;
        KRWAPIClearError();
        return KRWStatusOK;
    }
}

int krw_remotecall_stack_layout(KRWRemoteCallStackLayout* layout) {
    @synchronized(KRWContext.class) {
        uint64_t runtime = 0;
        int32_t spill = gContext ? (int32_t)gContext->_target.remoteCallTROSpillFromFP : 0;
        if (!layout) return KRWAPISetError(KRWStatusInvalidArgument, @"missing RemoteCall layout output");
        if (!gContext.primitiveActive || !gContext->_target.remoteCallTROLockReturn || !spill || !gContext->_target.remoteCallThreadMutexOffset || !gContext->_target.remoteCallThreadCtidOffset ||
            !gContext->_target.remoteCallThreadASTOffset || !gContext->_target.remoteCallTaskExcGuardOffset ||
            ((gContext->_target.staticKernelBase >> 40) != 0xffffff && !gContext->_target.remoteCallTaskSharedRegionSlideOffset) || !gContext->_target.remoteCallExceptionActionSize ||
            __builtin_add_overflow(gContext->_target.remoteCallTROLockReturn, gContext.slide, &runtime)) {
            return KRWAPISetError(KRWStatusNotReady, @"resolved RemoteCall layout is unavailable");
        }
        *layout = (KRWRemoteCallStackLayout){runtime,
                                            spill,
                                            gContext->_target.remoteCallThreadMutexOffset,
                                            gContext->_target.remoteCallThreadCtidOffset,
                                            gContext->_target.remoteCallThreadASTOffset,
                                            gContext->_target.remoteCallTaskExcGuardOffset,
                                            gContext->_target.remoteCallTaskSharedRegionSlideOffset,
                                            gContext->_target.remoteCallExceptionActionSize};
        KRWAPIClearError();
        return KRWStatusOK;
    }
}

int krw_kwrite64_exact_noreadback(uint64_t address, uint64_t value) {
    @synchronized(KRWContext.class) {
        if (!gContext.primitiveActive || ![gContext isStableSocketCarrierActive]) return KRWAPISetError(KRWStatusNotReady, @"no-readback write requires the socket carrier");
        if (address & 7) return KRWAPISetError(KRWStatusInvalidArgument, @"no-readback write address is not aligned");
        NSError* error = nil;
        if (![gContext socketCarrierStoreChunkAtAddress:address input:&value size:sizeof(value) error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed, error.localizedDescription ?: @"socket no-readback write failed");
        }
        KRWAPIClearError();
        return KRWStatusOK;
    }
}

BOOL krw_uses_socket_carrier(void) {
    @synchronized(KRWContext.class) {
        return gContext.primitiveActive && [gContext isStableSocketCarrierActive];
    }
}

int krw_transport_quiesce(uint32_t timeout_ms) {
    @synchronized(KRWContext.class) {
        if (!gContext) return KRWAPISetError(KRWStatusNotReady, @"transport quiesce has no context");
        NSError* error = nil;
        if (![gContext quiesceTransportWithTimeout:(NSTimeInterval)timeout_ms / 1000.0 error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed, error.localizedDescription ?: @"ANE unload drain failed");
        }
        KRWAPIClearError();
        return KRWStatusOK;
    }
}
