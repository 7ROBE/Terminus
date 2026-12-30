#import "target.h"

#import <dlfcn.h>
#import <objc/message.h>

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

static const KRWModelTemplate kTemplates[] = {
    [KRWWriteMaximum] = {.name = "write_max_template", .size = 81920, .sha256 = "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280"},
    [KRWWriteExact] = {.name = "write_exact6_template", .size = 81920, .sha256 = "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636"},
    [KRWZeroGeneric] = {.name = "zero_template", .size = 65536, .sha256 = "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63"},
    [KRWZeroH12] = {.name = "zero_h12_template", .size = 65536, .sha256 = "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc"},
    [KRWZeroRedirect] = {.name = "zero_h18_template", .size = 81920, .sha256 = "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d"},
    [KRWZeroS6] = {.name = "zero_s6_template", .size = 65536, .sha256 = "033b23a9b4f4d9cca3fd2621b0ffca87e0aa706f16e91f66a9d2d991206ff931"},
    [KRWZeroS9] = {.name = "zero_s9_template", .size = 65536, .sha256 = "9c04e4cff00cd8635cbf1cb25544193eb613a52d53461d7d3206fe166ff65cfe"},
};

// The live ANE subtype and the exact kernel's map geometry select one sealed
// carrier set. A missing pair is unsupported and stops before ANE starts.
static const KRWCarrierPlan kPlans[] = {
    {.subtype = 3, .redirect = 0, .mapCount = 1, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroH12, .cloneArchitecture = "h12"},
    {.subtype = 4, .redirect = 0, .mapCount = 2, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
    {.subtype = 4, .redirect = 1, .mapCount = 2, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = "h13"},
    {.subtype = 5, .redirect = 0, .mapCount = 2, .transientZero = NO, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
    {.subtype = 5, .redirect = 1, .mapCount = 2, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
    {.subtype = 6, .redirect = 0, .mapCount = 1, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroGeneric, .cloneArchitecture = NULL},
    {.subtype = 6, .redirect = 1, .mapCount = 1, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroS6, .cloneArchitecture = NULL},
    {.subtype = 7, .redirect = 0, .mapCount = 1, .transientZero = NO, .completedLoad = NO, .zeroTemplate = KRWZeroGeneric, .cloneArchitecture = NULL},
    {.subtype = 7, .redirect = 1, .mapCount = 2, .transientZero = YES, .completedLoad = YES, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
    {.subtype = 9, .redirect = 0, .mapCount = 1, .transientZero = NO, .completedLoad = NO, .zeroTemplate = KRWZeroS9, .cloneArchitecture = NULL},
    {.subtype = 9, .redirect = 1, .mapCount = 2, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
    {.subtype = 10, .redirect = 0, .mapCount = 1, .transientZero = NO, .completedLoad = NO, .zeroTemplate = KRWZeroGeneric, .cloneArchitecture = NULL},
    {.subtype = 10, .redirect = 1, .mapCount = 2, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
    {.subtype = 11, .redirect = 0, .mapCount = 1, .transientZero = NO, .completedLoad = NO, .zeroTemplate = KRWZeroGeneric, .cloneArchitecture = NULL},
    {.subtype = 11, .redirect = 1, .mapCount = 2, .transientZero = YES, .completedLoad = NO, .zeroTemplate = KRWZeroRedirect, .cloneArchitecture = NULL},
};

static BOOL target_fail(NSString* _Nullable* _Nullable errorMessage, NSString* message) {
    if (errorMessage) *errorMessage = message;
    return NO;
}

static void use_templates(KRWTarget* target, KRWTemplateID zeroID) {
    target->maximumWrite = kTemplates[KRWWriteMaximum];
    target->exactWrite = kTemplates[KRWWriteExact];
    target->zeroWrite = kTemplates[zeroID];
}

static BOOL subtype_matches_interface(uint32_t subtype, uint32_t generation) {
    if (generation == KRWANEGenerationH11) {
        return subtype >= 3 && subtype <= 6;
    }
    if (generation == KRWANEGenerationH16) {
        return subtype == 7 || subtype == 9 || subtype == 10 || subtype == 11;
    }
    return NO;
}

BOOL krw_read_ane_subtype(uint32_t* subtype, NSString* _Nullable* _Nullable errorMessage) {
    if (subtype) *subtype = 0;
    if (!subtype) {
        return target_fail(errorMessage, @"missing ANE subtype output");
    }
    void* framework = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    Class deviceInfo = NSClassFromString(@"_ANEDeviceInfo");
    SEL selector = NSSelectorFromString(@"aneSubType");
    if (!framework || !deviceInfo || ![(id)deviceInfo respondsToSelector:selector]) {
        return target_fail(errorMessage, @"the ANE device information service is unavailable");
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
    return target_fail(errorMessage, [NSString stringWithFormat:@"the ANE device architecture is unsupported: %@", architecture ?: @"missing"]);
}

BOOL krw_target_configure(const KRWKernelLayout* layout, uint32_t aneSubtype, KRWTarget* target, NSString* _Nullable* _Nullable errorMessage) {
    if (target) memset(target, 0, sizeof(*target));
    if (!layout || !target) {
        return target_fail(errorMessage, @"missing kernel layout or target output");
    }
    char validation[160] = {0};
    if (krw_offsets_validate(layout, validation, sizeof(validation)) != 0) {
        return target_fail(errorMessage, [NSString stringWithFormat:@"invalid derived kernel layout: %s", validation]);
    }
    if (!subtype_matches_interface(aneSubtype, layout->aneGeneration)) {
        return target_fail(errorMessage, [NSString stringWithFormat:@"ANE subtype %u does not match interface generation %u", aneSubtype, layout->aneGeneration]);
    }
    const BOOL legacyGeometry = !layout->redirectGeometry && layout->writeLowPlane == 91;
    const BOOL redirectGeometry = layout->redirectGeometry == 1 && layout->writeLowPlane == 93;
    if (!legacyGeometry && !redirectGeometry) {
        return target_fail(errorMessage, @"the derived ANE carrier geometry has no supported model plan");
    }
    const KRWCarrierPlan* plan = NULL;
    for (NSUInteger i = 0; i < sizeof(kPlans) / sizeof(kPlans[0]); ++i) {
        if (kPlans[i].subtype == aneSubtype && kPlans[i].redirect == redirectGeometry) {
            plan = &kPlans[i];
            break;
        }
    }
    if (!plan) {
        return target_fail(errorMessage, [NSString stringWithFormat:@"ANE subtype %u has no confirmed plan for %@ geometry", aneSubtype, redirectGeometry ? @"redirect" : @"legacy"]);
    }
    KRWTarget configured = {
        .transientZeroWrite = plan->transientZero,
        .acceptsCompletedLoad = plan->completedLoad,
        .zeroMapCount = plan->mapCount,
        .cloneArchitecture = plan->cloneArchitecture,
        .aneSubtype = aneSubtype,
        .writeLowPlane = layout->writeLowPlane,
        .writeHighPlane = layout->writeHighPlane,
    };
    // Legacy subtype 5 keeps the two-map zero carrier but saves the exact
    // caller procedure at plane 165. Other two-map callers use plane 163.
    configured.exactCallerProcedureLowPlane = configured.zeroMapCount == 2 && !(aneSubtype == 5 && legacyGeometry) ? 163 : 165;
    use_templates(&configured, plan->zeroTemplate);
    *target = configured;
    return YES;
}
