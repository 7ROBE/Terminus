#import <Foundation/Foundation.h>
#import <stdint.h>

typedef struct {
    void *state;
    uint32_t terminalScriptQuiesced;
    uint32_t pendingScript;
    uint32_t postWakeScript;
    uint32_t postWakeTriggered;
    uint64_t slide;
    uint64_t base;
} RCDuoWorkerIO;

typedef struct {
    uint64_t triggerAddress;
    uint64_t triggerValue;
    uint64_t restoreAddress[2];
    uint64_t restoreValue[2];
    uint64_t reserved[2];
} RCDuoTROPostWakePlan;

typedef struct {
    uint64_t helperThread;
    uint64_t dummyThread;
    uint64_t dummyTro;
    uint64_t targetTro;
    uint64_t masks;
    uint64_t dummyMutex;
    uint32_t ownerCtid;
    uint32_t reserved;
    uint32_t behavior;
    uint32_t flavor;
    RCDuoTROPostWakePlan postWake;
} RCDuoTROPlan;

typedef struct {
    uint64_t kernelSP;
    uint64_t troSlot;
    uint64_t savedTro;
    uint64_t savedMask;
    uint64_t mutexReadback;
    uint32_t phase;
    uint32_t flags;
} RCDuoTROResult;

enum {
    RCDuoTROResultRetargeted = 1u << 0,
    RCDuoTROResultOwnerless = 1u << 1,
    RCDuoTROResultQuiesced = 1u << 2,
    RCDuoTROResultRetargetAttempted = 1u << 3,
    RCDuoTROResultPostWakeArmed = 1u << 4,
    RCDuoTROResultTriggered = 1u << 5,
    RCDuoTROResultRestored = 1u << 6,
};

BOOL RCDuoWorkerIOConnect(RCDuoWorkerIO *io, NSError **error);
BOOL RCDuoWorkerIORead(RCDuoWorkerIO *io, uint64_t address,
                       void *output, size_t size, NSError **error);
BOOL RCDuoWorkerIOWrite64(RCDuoWorkerIO *io, uint64_t address,
                          uint64_t value, NSError **error);
BOOL RCDuoWorkerIOQuiesce(RCDuoWorkerIO *io, NSError **error);

/* TROBegin starts an autonomous thread and returns after it stores the forged
 * mutex owner. TROFinish releases that thread to find and retarget the parked
 * helper stack. Trigger and Restore run only after the matching prior phase. */
BOOL RCDuoWorkerIOTROBegin(RCDuoWorkerIO *io,
                           const RCDuoTROPlan *plan, NSError **error);
BOOL RCDuoWorkerIOTROFinish(RCDuoWorkerIO *io,
                            RCDuoTROResult *result, NSError **error);
BOOL RCDuoWorkerIOTROTrigger(RCDuoWorkerIO *io, NSError **error);
BOOL RCDuoWorkerIOTRORestore(RCDuoWorkerIO *io, NSError **error);
void RCDuoWorkerIOClose(RCDuoWorkerIO *io);
