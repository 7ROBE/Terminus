#import "target.h"

#import <dlfcn.h>
#import <objc/message.h>

typedef struct {
    const char* name;
    size_t size;
    const char* sha256;
} KRWTemplate;

typedef NS_ENUM(NSUInteger, KRWTemplateID) {
    KRWWriteMaximum,
    KRWWriteExact,
    KRWZeroGeneric,
    KRWZeroH12,
    KRWZeroRedirect,
    KRWZeroS6,
    KRWZeroS9,
};

typedef struct {
    uint8_t subtype;
    uint8_t redirect;
    uint8_t mapCount;
    BOOL transientZero;
    BOOL completedLoad;
    KRWTemplateID zeroTemplate;
    const char* cloneArchitecture;
} KRWCarrierPlan;

static const KRWTemplate kTemplates[] = {
    [KRWWriteMaximum] = {"write_max_template", 81920, "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280"},
    [KRWWriteExact] = {"write_exact6_template", 81920, "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636"},
    [KRWZeroGeneric] = {"zero_template", 65536, "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63"},
    [KRWZeroH12] = {"zero_h12_template", 65536, "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc"},
    [KRWZeroRedirect] = {"zero_h18_template", 81920, "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d"},
    [KRWZeroS6] = {"zero_s6_template", 65536, "033b23a9b4f4d9cca3fd2621b0ffca87e0aa706f16e91f66a9d2d991206ff931"},
    [KRWZeroS9] = {"zero_s9_template", 65536, "9c04e4cff00cd8635cbf1cb25544193eb613a52d53461d7d3206fe166ff65cfe"},
};

// The live ANE subtype and the exact kernel's map geometry select one sealed
// carrier set. A missing pair is unsupported and stops before ANE starts.
static const KRWCarrierPlan kPlans[] = {
    {3, 0, 1, YES, NO, KRWZeroH12, "h12"},       {4, 0, 2, YES, NO, KRWZeroRedirect, NULL}, {4, 1, 2, YES, NO, KRWZeroRedirect, "h13"},
    {5, 0, 2, NO, NO, KRWZeroRedirect, NULL},     {5, 1, 2, YES, NO, KRWZeroRedirect, NULL}, {6, 0, 1, YES, NO, KRWZeroGeneric, NULL},
    {6, 1, 1, YES, NO, KRWZeroS6, NULL},          {7, 0, 1, NO, NO, KRWZeroGeneric, NULL},    {7, 1, 2, YES, YES, KRWZeroRedirect, NULL},
    {9, 0, 1, NO, NO, KRWZeroS9, NULL},           {9, 1, 2, YES, NO, KRWZeroRedirect, NULL}, {10, 0, 1, NO, NO, KRWZeroGeneric, NULL},
    {10, 1, 2, YES, NO, KRWZeroRedirect, NULL},   {11, 0, 1, NO, NO, KRWZeroGeneric, NULL},   {11, 1, 2, YES, NO, KRWZeroRedirect, NULL},
};

static BOOL KRWTargetFail(NSString* _Nullable* _Nullable errorMessage, NSString* message) {
    if (errorMessage) *errorMessage = message;
    return NO;
}

static void KRWUseTemplates(KRWTarget* target, KRWTemplateID zeroID) {
    const KRWTemplate* zero = &kTemplates[zeroID];
    const KRWTemplate* maximum = &kTemplates[KRWWriteMaximum];
    const KRWTemplate* exact = &kTemplates[KRWWriteExact];
    target->writeTemplate = maximum->name;
    target->writeTemplateSize = maximum->size;
    target->writeTemplateSHA256 = maximum->sha256;
    target->exactWriteTemplate = exact->name;
    target->exactWriteTemplateSize = exact->size;
    target->exactWriteTemplateSHA256 = exact->sha256;
    target->zeroTemplate = zero->name;
    target->zeroTemplateSize = zero->size;
    target->zeroTemplateSHA256 = zero->sha256;
}

static BOOL KRWSubtypeMatchesInterface(uint32_t subtype, uint32_t generation) {
    if (generation == KRWANEGenerationH11) {
        return subtype >= 3 && subtype <= 6;
    }
    if (generation == KRWANEGenerationH16) {
        return subtype == 7 || subtype == 9 || subtype == 10 || subtype == 11;
    }
    return NO;
}

BOOL KRWReadANECPUSubtype(uint32_t* subtype, NSString* _Nullable* _Nullable errorMessage) {
    if (subtype) *subtype = 0;
    if (!subtype) {
        return KRWTargetFail(errorMessage, @"missing ANE subtype output");
    }
    void* framework = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    Class deviceInfo = NSClassFromString(@"_ANEDeviceInfo");
    SEL selector = NSSelectorFromString(@"aneSubType");
    if (!framework || !deviceInfo || ![(id)deviceInfo respondsToSelector:selector]) {
        return KRWTargetFail(errorMessage, @"the ANE device information service is unavailable");
    }
    id value = ((id (*)(id, SEL))objc_msgSend)((id)deviceInfo, selector);
    if ([value isKindOfClass:NSNumber.class] && [value unsignedLongLongValue] <= UINT32_MAX) {
        *subtype = [value unsignedIntValue];
        return YES;
    }
    NSString* architecture = [[value description] lowercaseString];
    if ([architecture isEqualToString:@"h12"])
        *subtype = 3;
    else if ([architecture isEqualToString:@"h13"])
        *subtype = 4;
    else if ([architecture isEqualToString:@"h14"])
        *subtype = 5;
    else if ([architecture isEqualToString:@"h15"])
        *subtype = 6;
    else if ([architecture isEqualToString:@"h16"])
        *subtype = 7;
    else if ([architecture isEqualToString:@"h17"])
        *subtype = 9;
    else if ([architecture isEqualToString:@"h18"])
        *subtype = 10;
    else if ([architecture isEqualToString:@"h18g"] || [architecture isEqualToString:@"h19"])
        *subtype = 11;
    if (*subtype) return YES;
    return KRWTargetFail(errorMessage, [NSString stringWithFormat:@"the ANE device architecture is unsupported: %@", architecture ?: @"missing"]);
}

BOOL KRWTargetConfigure(const KRWKernelLayout* layout, uint32_t hwxCPUSubtype, KRWTarget* target, NSString* _Nullable* _Nullable errorMessage) {
    if (target) memset(target, 0, sizeof(*target));
    if (!layout || !target) {
        return KRWTargetFail(errorMessage, @"missing kernel layout or target output");
    }

    char validation[160] = {0};
    if (krw_offsets_validate(layout, validation, sizeof(validation)) != 0) {
        return KRWTargetFail(errorMessage, [NSString stringWithFormat:@"invalid derived kernel layout: %s", validation]);
    }
    if (!KRWSubtypeMatchesInterface(hwxCPUSubtype, layout->aneGeneration)) {
        return KRWTargetFail(errorMessage, [NSString stringWithFormat:@"ANE subtype %u does not match interface generation %u", hwxCPUSubtype, layout->aneGeneration]);
    }

    const BOOL legacyGeometry = !layout->redirectGeometry && layout->writeLowPlane == 91;
    const BOOL redirectGeometry = layout->redirectGeometry == 1 && layout->writeLowPlane == 93;
    if (!legacyGeometry && !redirectGeometry) {
        return KRWTargetFail(errorMessage, @"the derived ANE carrier geometry has no supported model plan");
    }

    const KRWCarrierPlan* plan = NULL;
    for (NSUInteger i = 0; i < sizeof(kPlans) / sizeof(kPlans[0]); ++i) {
        if (kPlans[i].subtype == hwxCPUSubtype && kPlans[i].redirect == redirectGeometry) {
            plan = &kPlans[i];
            break;
        }
    }
    if (!plan) {
        return KRWTargetFail(errorMessage, [NSString stringWithFormat:@"ANE subtype %u has no confirmed plan for %@ geometry", hwxCPUSubtype, redirectGeometry ? @"redirect" : @"legacy"]);
    }
    KRWTarget configured = {
        .transientZeroWrite = plan->transientZero,
        .acceptsCompletedLoad = plan->completedLoad,
        .zeroMapCount = plan->mapCount,
        .cloneArchitecture = plan->cloneArchitecture,
        .hwxCPUSubtype = hwxCPUSubtype,
        .writeLowPlane = layout->writeLowPlane,
        .writeHighPlane = layout->writeHighPlane,
    };
    // Legacy subtype 5 keeps the two-map zero carrier but saves the exact
    // caller procedure at plane 165. Other two-map callers use plane 163.
    configured.exactCallerProcedureLowPlane = configured.zeroMapCount == 2 && !(hwxCPUSubtype == 5 && legacyGeometry) ? 163 : 165;
    KRWUseTemplates(&configured, plan->zeroTemplate);

    configured.staticKernelBase = layout->staticKernelBase;
    configured.traceRingCounter = layout->traceRingCounter;
    configured.scratchBase = layout->scratchBase;
    configured.scratchSize = layout->scratchSize;
    configured.socketPIDHashDescriptor = layout->socketPIDHashDescriptor;
    configured.socketApertureCountPointer = layout->socketApertureCountPointer;
    configured.socketApertureTablePointer = layout->socketApertureTablePointer;
    configured.socketDebug = layout->socketDebug;
    configured.remoteCallTROLockReturn = layout->remoteCallTROLockReturn;
    configured.remoteCallTROSpillFromFP = layout->remoteCallTROSpillFromFP;
    configured.remoteCallThreadMutexOffset = layout->remoteCallThreadMutexOffset;
    configured.remoteCallThreadCtidOffset = layout->remoteCallThreadCtidOffset;
    configured.remoteCallThreadASTOffset = layout->remoteCallThreadASTOffset;
    configured.remoteCallTaskExcGuardOffset = layout->remoteCallTaskExcGuardOffset;
    configured.remoteCallTaskSharedRegionSlideOffset = layout->remoteCallTaskSharedRegionSlideOffset;
    configured.remoteCallExceptionActionSize = layout->remoteCallExceptionActionSize;
    configured.bulkReadControlBase = layout->bulkReadControlBase;
    configured.bulkReadDataBase = layout->bulkReadDataBase;
    configured.bulkReadFlavor = 3;
    configured.bulkReadCount = 4;
    configured.bulkReadAckControlBase = layout->bulkReadAckControlBase;
    configured.bulkReadAckDataBase = layout->bulkReadAckDataBase;
    configured.bulkReadAckFlavor = 5;
    configured.bulkReadAckCount = 12;
    *target = configured;
    return YES;
}
