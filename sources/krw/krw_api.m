#import "krw_internal.h"
#import "krw_private.h"

static KRWContext* g_ctx;
static krw_log_block_t g_logger;
static NSString* g_last_error = @"";
static const NSTimeInterval kTransportQuiesceTimeout = 180.0;
static int set_error(KRWStatus status, NSString* message);

static void clear_error(void) {
    g_last_error = @"";
}

static void log_message(NSString* message) {
    if (g_logger) g_logger(message ?: @"");
}

// Initialization can fail after a temporary read session redirects a cache,
// after ANE work starts, or after the socket carrier owns kernel state. Restore
// cache pointers, drain ANE work, then release the selected carrier in that
// order. A failed step retains the context for krw_deinit or the next krw_init.
static BOOL cleanup_context(NSString** details) {
    if (!g_ctx) return YES;
    NSError* bulkError = nil;
    if (![g_ctx endBulkReadSessionWithError:&bulkError]) {
        if (details) {
            *details = [NSString stringWithFormat:@"bulk: %@", bulkError.localizedDescription ?: @"restore failed"];
        }
        return NO;
    }
    NSError* quiesceError = nil;
    if (![g_ctx quiesceTransportWithTimeout:kTransportQuiesceTimeout error:&quiesceError]) {
        if (details) {
            *details = [NSString stringWithFormat:@"transport: %@", quiesceError.localizedDescription ?: @"drain failed"];
        }
        return NO;
    }
    NSError* teardownError = nil;
    if (![g_ctx teardownWithError:&teardownError]) {
        if (details) {
            *details = [NSString stringWithFormat:@"carrier: %@", teardownError.localizedDescription ?: @"restore failed"];
        }
        return NO;
    }
    g_ctx.ready = NO;
    g_ctx = nil;
    return YES;
}

static int fail_initialization(KRWStatus status, NSString* message) {
    NSString* cleanupDetails = nil;
    if (!cleanup_context(&cleanupDetails)) {
        message = [message stringByAppendingFormat:@"; cleanup incomplete: %@", cleanupDetails ?: @"unknown failure"];
    }
    return set_error(status, message);
}

static int set_error(KRWStatus status, NSString* message) {
    g_last_error = [message copy] ?: @"unknown KRW error";
    log_message([NSString stringWithFormat:@"KRW error %ld: %@", (long)status, g_last_error]);
    return (int)status;
}

static int validate_buffer(uint64_t address, const void* buffer, size_t size, NSString* operation) {
    if (!g_ctx.primitiveActive) {
        return set_error(KRWStatusNotReady, @"KRW is not initialized");
    }
    if (size == 0) return KRWStatusOK;
    if (!buffer) {
        return set_error(KRWStatusInvalidArgument, [NSString stringWithFormat:@"%@ buffer is null", operation]);
    }
    uint64_t end = 0;
    if (!krw_is_kernel_address(address) || __builtin_add_overflow(address, (uint64_t)size - 1, &end) || !krw_is_kernel_address(end)) {
        return set_error(KRWStatusOutOfRange, [NSString stringWithFormat:@"%@ range %@+0x%zx is not canonical kernel memory", operation, krw_hex(address), size]);
    }
    return KRWStatusOK;
}

int krw_init(krw_log_block_t logger) {
    @synchronized(KRWContext.class) {
        if (logger) g_logger = [logger copy];
        if (g_ctx.primitiveActive) {
            clear_error();
            return KRWStatusOK;
        }
        if (g_ctx) {
            NSString* cleanupDetails = nil;
            if (!cleanup_context(&cleanupDetails)) {
                return set_error(KRWStatusNotReady, [NSString stringWithFormat:@"previous KRW setup cleanup is incomplete: %@", cleanupDetails ?: @"unknown failure"]);
            }
        }
        g_ctx = [[KRWContext alloc] initWithLogger:g_logger];
        NSError* error = nil;
        if (![g_ctx initializeWithError:&error]) {
            return fail_initialization(KRWStatusPrimitiveFailed, error.localizedDescription ?: @"KRW initialization failed");
        }
        if (!g_ctx.ready) {
            return fail_initialization(KRWStatusNotReady, @"KRW initialization returned not-ready");
        }
        if (![g_ctx activatePrimitiveWithError:&error]) {
            NSString* message = error.localizedDescription ?: @"KRW primitive activation failed";
            return fail_initialization(KRWStatusPrimitiveFailed, message);
        }
        clear_error();
        log_message([NSString stringWithFormat:@"KRW ready: slide=%@ base=%@", krw_hex(g_ctx.slide), krw_hex(g_ctx.runtimeKernelBase)]);
        return KRWStatusOK;
    }
}

int krw_deinit(void) {
    @synchronized(KRWContext.class) {
        NSString* cleanupDetails = nil;
        if (!cleanup_context(&cleanupDetails)) {
            return set_error(KRWStatusPrimitiveFailed, [NSString stringWithFormat:@"KRW cleanup incomplete: %@", cleanupDetails ?: @"unknown failure"]);
        }
        log_message(@"KRW stopped");
        g_logger = nil;
        clear_error();
        return KRWStatusOK;
    }
}

int krw_kreadbuf(uint64_t address, void* output, size_t size) {
    @synchronized(KRWContext.class) {
        int status = validate_buffer(address, output, size, @"kreadbuf");
        if (status != KRWStatusOK || size == 0) return status;
        NSError* error = nil;
        if (![g_ctx readAtAddress:address output:output size:size error:&error]) {
            return set_error(KRWStatusPrimitiveFailed, [NSString stringWithFormat:@"kreadbuf %@ failed: %@", krw_hex(address), error.localizedDescription ?: @"unknown error"]);
        }
        clear_error();
        return KRWStatusOK;
    }
}

int krw_kwrite64(uint64_t address, uint64_t value) {
    @synchronized(KRWContext.class) {
        int status = validate_buffer(address, &value, sizeof(value), @"kwrite64");
        if (status != KRWStatusOK || (address & 7)) return status != KRWStatusOK ? status : set_error(KRWStatusInvalidArgument, @"kwrite64 address is not aligned");
        NSError* error = nil;
        if (![g_ctx writeAtAddress:address input:&value size:sizeof(value) error:&error]) {
            return set_error(KRWStatusPrimitiveFailed, [NSString stringWithFormat:@"kwrite64 %@ failed: %@", krw_hex(address), error.localizedDescription ?: @"unknown error"]);
        }
        clear_error();
        return KRWStatusOK;
    }
}

BOOL krw_is_ready(void) {
    @synchronized(KRWContext.class) {
        return g_ctx.primitiveActive;
    }
}

KRWInfo krw_info(void) {
    @synchronized(KRWContext.class) {
        KRWInfo info = {0};
        if (!g_ctx.primitiveActive) return info;
        info.kernelSlide = g_ctx.slide;
        info.kernelBase = g_ctx.runtimeKernelBase;
        return info;
    }
}

NSString* krw_last_error(void) {
    @synchronized(KRWContext.class) {
        return [g_last_error copy] ?: @"";
    }
}

#pragma mark - Demo operations

int krw_resolved_layout(KRWKernelLayout* layout) {
    @synchronized(KRWContext.class) {
        if (!layout) return set_error(KRWStatusInvalidArgument, @"missing resolved-layout output");
        if (!g_ctx.primitiveActive) return set_error(KRWStatusNotReady, @"resolved layout is unavailable");
        *layout = g_ctx->_layout;
        clear_error();
        return KRWStatusOK;
    }
}

int krw_kwrite64_exact_noreadback(uint64_t address, uint64_t value) {
    @synchronized(KRWContext.class) {
        if (!g_ctx.primitiveActive || ![g_ctx isStableSocketCarrierActive]) return set_error(KRWStatusNotReady, @"no-readback write requires the socket carrier");
        if (address & 7) return set_error(KRWStatusInvalidArgument, @"no-readback write address is not aligned");
        NSError* error = nil;
        if (![g_ctx socketCarrierStoreChunkAtAddress:address input:&value size:sizeof(value) error:&error]) {
            return set_error(KRWStatusPrimitiveFailed, error.localizedDescription ?: @"socket no-readback write failed");
        }
        clear_error();
        return KRWStatusOK;
    }
}

BOOL krw_uses_socket_carrier(void) {
    @synchronized(KRWContext.class) {
        return g_ctx.primitiveActive && [g_ctx isStableSocketCarrierActive];
    }
}

int krw_transport_quiesce(uint32_t timeout_ms) {
    @synchronized(KRWContext.class) {
        if (!g_ctx) return set_error(KRWStatusNotReady, @"transport quiesce has no context");
        NSError* error = nil;
        if (![g_ctx quiesceTransportWithTimeout:(NSTimeInterval)timeout_ms / 1000.0 error:&error]) {
            return set_error(KRWStatusPrimitiveFailed, error.localizedDescription ?: @"ANE unload drain failed");
        }
        clear_error();
        return KRWStatusOK;
    }
}
