#import "demo_target.h"

#import "krw.h"
#import "krw_private.h"

#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <string.h>
#import <unistd.h>

extern int proc_listpids(uint32_t type, uint32_t typeInfo,
                         void *buffer, int bufferSize);
extern int proc_name(int pid, void *buffer, uint32_t bufferSize);

enum {
    RCProcAllPIDs = 1,
    RCProcPIDOffset = 0x60,
    RCProcPIDHashLinkOffset = 0xa0,
    RCProcROOffset = 0x18,
    RCProcROTaskOffset = 0x8,
    RCTaskThreadsOffset = 0x50,
    RCTaskItkSpaceOffset = 0x310,
    RCThreadROOwnerOffset = 0,
    RCThreadROTaskOffset = 0x28,
    RCIPCSpaceTableOffset = 0x48,
    RCIPCEntryObjectOffset = 0,
    RCIPCEntrySize = 0x18,
    RCIPCPortKobjectOffset = 0x50,
};

static RCDemoLayout gLayout;
static BOOL gLayoutReady;
static pid_t gSpringBoardPID = -1;

static BOOL RCFail(NSString **error, NSString *message)
{
    if (error) *error = message;
    return NO;
}

static BOOL RCRead(uint64_t address, void *output, size_t size)
{
    return krw_kreadbuf(address, output, size) == KRWStatusOK;
}

static uint64_t RCCanonicalize(uint64_t raw, uint32_t bits)
{
    if (bits != 39 && bits != 42) return 0;
    uint64_t mask = (UINT64_C(1) << bits) - 1;
    uint64_t value = raw & mask;
    if (value & (UINT64_C(1) << (bits - 1))) value |= ~mask;
    return value;
}

static uint64_t RCPointerForAccess(uint64_t raw, uint32_t bits)
{
    uint64_t canonical = RCCanonicalize(raw, bits);
    const uint64_t tagMask = UINT64_C(0x0f00000000000000);
    return bits == 42 ?
        (canonical & ~tagMask) | (raw & tagMask) : canonical;
}

static BOOL RCKernelPointer(uint64_t value, uint32_t bits)
{
    uint64_t canonical = RCCanonicalize(value, bits);
    if (bits == 39) {
        uint64_t top = canonical >> 32;
        return canonical != 0 && top >= UINT64_C(0xffffffc0) &&
            top <= UINT64_C(0xfffffff0);
    }
    uint64_t top = canonical >> 32;
    return canonical != 0 && top >= UINT64_C(0xfffffc00) &&
        top <= UINT64_C(0xfffffeff);
}

static BOOL RCReadPointer(uint64_t address, uint32_t bits, uint64_t *value)
{
    uint64_t raw = 0;
    if (!RCRead(address, &raw, sizeof(raw))) return NO;
    uint64_t resolved = RCPointerForAccess(raw, bits);
    if (!RCKernelPointer(resolved, bits)) return NO;
    *value = resolved;
    return YES;
}

static uint64_t RCDecodeSMRPointer(uint64_t raw, uint32_t bits)
{
    if (bits == 39) {
        uint64_t value = RCCanonicalize(raw, bits);
        const uint64_t smrBit = UINT64_C(2) << 37;
        const uint64_t compact = UINT64_C(0xffffffffffffc000) & ~smrBit;
        const uint64_t pointer = UINT64_C(0xffffffffffffffe0) & ~smrBit;
        if ((value & smrBit) == 0) {
            if (value) value = (value & compact) | smrBit;
        } else {
            value = (value & pointer) | smrBit;
        }
        return RCCanonicalize(value, bits);
    }

    const uint64_t mask = (UINT64_C(1) << 42) - 1;
    const uint64_t sign = UINT64_C(1) << 41;
    uint64_t value = raw & mask;
    if ((value & sign) == 0) {
        if (!value) return 0;
        value = (value & ~UINT64_C(0x3fff) & ~sign) | sign;
    } else {
        value &= ~UINT64_C(0x1f);
    }
    uint64_t canonical = RCCanonicalize(value, bits);
    const uint64_t tagMask = UINT64_C(0x0f00000000000000);
    return (canonical & ~tagMask) | (raw & tagMask);
}

static uint32_t RCPIDHash(uint32_t pid)
{
    pid ^= pid >> 16;
    pid *= UINT32_C(0x7feb352d);
    pid ^= pid >> 15;
    pid *= UINT32_C(0x846ca68b);
    pid ^= pid >> 16;
    return pid;
}

static BOOL RCPIDHashTable(const RCDemoLayout *layout,
                           uint64_t *table, uint32_t *mask,
                           NSString **error)
{
    uint64_t descriptor = 0;
    if (!layout || !table || !mask ||
        !RCRead(layout->pid_hash_descriptor, &descriptor,
                sizeof(descriptor))) {
        return RCFail(error, @"could not read the PID-hash descriptor");
    }
    unsigned shift = (unsigned)((descriptor >> 48) & 0x3f);
    uint64_t candidateMask = shift < 64 ? UINT64_MAX >> shift : 0;
    uint64_t candidateTable = RCPointerForAccess(
        descriptor, layout->kernel_va_bits);
    if (shift < 32 || candidateMask < 7 || candidateMask > UINT16_MAX ||
        (candidateMask & (candidateMask + 1)) != 0 ||
        !RCKernelPointer(candidateTable, layout->kernel_va_bits)) {
        return RCFail(error, @"PID-hash descriptor is invalid");
    }
    *table = candidateTable;
    *mask = (uint32_t)candidateMask;
    return YES;
}

static BOOL RCResolveProc(const RCDemoLayout *layout, pid_t wanted,
                          uint64_t *proc, NSString **error)
{
    uint64_t table = 0;
    uint32_t mask = 0;
    if (!proc || !RCPIDHashTable(layout, &table, &mask, error)) return NO;
    uint64_t index = RCPIDHash((uint32_t)wanted) & mask;

    uint64_t rawLink = 0;
    if (!RCRead(table + index * sizeof(uint64_t), &rawLink,
                sizeof(rawLink))) {
        return RCFail(error, @"could not read the PID-hash bucket");
    }
    for (unsigned chain = 0; chain < 24 && rawLink; ++chain) {
        uint64_t link = RCPointerForAccess(
            rawLink, layout->kernel_va_bits);
        if (!RCKernelPointer(link, layout->kernel_va_bits) ||
            link < layout->proc_pid_hash_link) break;
        uint64_t candidate = link - layout->proc_pid_hash_link;
        uint32_t pid = UINT32_MAX;
        if (!RCRead(candidate + layout->proc_pid, &pid, sizeof(pid))) {
            return RCFail(error, @"could not validate a PID-hash entry");
        }
        if (pid == (uint32_t)wanted) {
            *proc = candidate;
            return YES;
        }
        if (!RCRead(link, &rawLink, sizeof(rawLink))) {
            return RCFail(error, @"could not follow the PID-hash chain");
        }
    }
    return RCFail(error, [NSString stringWithFormat:
        @"PID %d is absent from its kernel hash bucket", wanted]);
}

static BOOL RCResolveProcName(const RCDemoLayout *layout, const char *wanted,
                              uint64_t *procOut, pid_t *pidOut,
                              NSString **error)
{
    size_t length = wanted ? strlen(wanted) : 0;
    uint64_t table = 0;
    uint32_t mask = 0;
    if (!length || length >= 32 || !procOut || !pidOut) {
        return RCFail(error, @"invalid process-name lookup");
    }
    if (!RCPIDHashTable(layout, &table, &mask, error)) return NO;
    for (uint32_t bucket = 0; bucket <= mask; ++bucket) {
        uint64_t rawLink = 0;
        if (!RCRead(table + (uint64_t)bucket * sizeof(uint64_t),
                    &rawLink, sizeof(rawLink))) {
            return RCFail(error, @"could not read a PID-hash bucket");
        }
        for (unsigned chain = 0; chain < 24 && rawLink; ++chain) {
            uint64_t link = RCPointerForAccess(
                rawLink, layout->kernel_va_bits);
            if (!RCKernelPointer(link, layout->kernel_va_bits) ||
                link < layout->proc_pid_hash_link) break;
            uint64_t proc = link - layout->proc_pid_hash_link;
            char name[32] = {0};
            uint32_t pid = 0;
            if (!RCRead(proc + layout->proc_name, name, length + 1) ||
                !RCRead(proc + layout->proc_pid, &pid, sizeof(pid))) {
                return RCFail(error, @"could not validate a PID-hash entry");
            }
            if (pid > 1 && memcmp(name, wanted, length + 1) == 0) {
                *procOut = proc;
                *pidOut = (pid_t)pid;
                return YES;
            }
            if (!RCRead(link, &rawLink, sizeof(rawLink))) {
                return RCFail(error, @"could not follow a PID-hash chain");
            }
        }
    }
    return RCFail(error, [NSString stringWithFormat:
        @"process %s is absent from the kernel PID hash", wanted]);
}

static BOOL RCResolveTask(
    const RCDemoLayout *layout, uint64_t proc,
    uint64_t *taskOut, NSString **error)
{
    uint64_t procRO = 0, task = 0, thread = 0, tro = 0;
    uint64_t owner = 0, ownerProc = 0, ownerTask = 0, predecessor = 0;
    uint32_t ctid = 0;
    if (!layout || !taskOut ||
        !RCKernelPointer(proc, layout->kernel_va_bits) ||
        !RCReadPointer(proc + layout->proc_ro,
                       layout->kernel_va_bits, &procRO) ||
        !RCReadPointer(procRO + layout->proc_ro_task,
                       layout->kernel_va_bits, &task) ||
        !RCReadPointer(task + layout->task_threads,
                       layout->kernel_va_bits, &thread) ||
        !RCReadPointer(thread + layout->thread_t_tro,
                       layout->kernel_va_bits, &tro) ||
        !RCReadPointer(tro + layout->thread_ro_owner,
                       layout->kernel_va_bits, &owner) ||
        !RCReadPointer(tro + layout->thread_ro_proc,
                       layout->kernel_va_bits, &ownerProc) ||
        !RCReadPointer(tro + layout->thread_ro_task,
                       layout->kernel_va_bits, &ownerTask) ||
        !RCReadPointer(thread + layout->thread_task_threads + 8,
                       layout->kernel_va_bits, &predecessor) ||
        !RCRead(thread + layout->thread_ctid, &ctid, sizeof(ctid)) ||
        owner != thread || ownerProc != proc || ownerTask != task ||
        predecessor != task + layout->task_threads || ctid == 0) {
        return RCFail(error,
            @"proc, task, thread, and thread-ro ownership did not match");
    }
    *taskOut = task;
    return YES;
}

static BOOL RCResolveIPC(RCDemoLayout *layout, NSString **error)
{
    mach_port_t taskPort = mach_task_self();
    uint64_t space = 0;
    uint64_t rawTable = 0;
    uint64_t port = 0;
    uint64_t object = 0;
    if (!RCReadPointer(layout->self_task + layout->task_itk_space,
                       layout->kernel_va_bits, &space) ||
        !RCRead(space + layout->ipc_space_table, &rawTable,
                sizeof(rawTable))) {
        return RCFail(error, @"live task IPC anchors did not resolve");
    }
    uint64_t table = RCDecodeSMRPointer(rawTable, layout->kernel_va_bits);
    uint64_t entry = table +
        ((uint64_t)(uint32_t)taskPort >> 8) * layout->ipc_entry_size;
    if (!RCKernelPointer(table, layout->kernel_va_bits) ||
        !RCReadPointer(entry + layout->ipc_entry_object,
                       layout->kernel_va_bits, &port) ||
        !RCReadPointer(port + layout->ipc_port_kobject,
                       layout->kernel_va_bits, &object) ||
        object != layout->self_task) {
        return RCFail(error, @"live task port did not point back to its task");
    }
    return YES;
}

static BOOL RCDyldSharedCacheSlide(uint32_t *slide)
{
    Dl_info info = {0};
    void *symbol = dlsym(RTLD_DEFAULT, "getpid");
    if (!symbol || dladdr(symbol, &info) == 0 || !info.dli_fbase) return NO;
    for (uint32_t index = 0; index < _dyld_image_count(); ++index) {
        if (_dyld_get_image_header(index) != info.dli_fbase) continue;
        intptr_t value = _dyld_get_image_vmaddr_slide(index);
        if (value < 0 || (uint64_t)value > UINT32_MAX) return NO;
        *slide = (uint32_t)value;
        return YES;
    }
    return NO;
}

static BOOL RCResolveSharedCacheSlide(RCDemoLayout *layout, NSString **error)
{
    uint32_t liveSlide = 0;
    uint32_t kernelSlide = 0;
    if (!layout->task_shared_region_slide ||
        !RCDyldSharedCacheSlide(&liveSlide) || liveSlide == 0 ||
        !RCRead(layout->self_task + layout->task_shared_region_slide,
                &kernelSlide, sizeof(kernelSlide)) ||
        kernelSlide != liveSlide) {
        return RCFail(error,
            @"task shared-cache slide did not match the live process");
    }
    return YES;
}

BOOL RCDemoResolveTarget(NSString **error)
{
    RCDemoLayout layout = {0};
    KRWRemoteCallStackLayout stack = {0};
    KRWInfo info = krw_info();
    if (!krw_is_ready() || info.kernelBase == 0 ||
        krw_pid_hash_descriptor(&layout.pid_hash_descriptor) != KRWStatusOK ||
        krw_remotecall_stack_layout(&stack) != KRWStatusOK) {
        return RCFail(error,
            @"KRW has no resolved process or RemoteCall code layout");
    }
    layout.tro_lock_return = stack.lockReturn;
    layout.tro_spill_from_fp = stack.spillFromFP;
    layout.thread_mutex_lck_mtx_data = stack.threadMutexOffset;
    layout.thread_ctid = stack.threadCtidOffset;
    layout.thread_ipc_active = stack.threadIPCActiveOffset;
    layout.thread_ast = stack.threadASTOffset;
    layout.task_exc_guard = stack.taskExcGuardOffset;
    layout.task_shared_region_slide = stack.taskSharedRegionSlideOffset;
    layout.exception_action_size = stack.exceptionActionSize;
    layout.kernel_va_bits = (info.kernelBase >> 40) == 0xffffff ? 39 : 42;
    layout.target = layout.kernel_va_bits == 42 ?
        RCDemoTargetDuo : RCDemoTargetLegacy;
    layout.proc_pid = RCProcPIDOffset;
    layout.proc_name = layout.kernel_va_bits == 42 ? 0x56d : 0x55c;
    layout.proc_ro = RCProcROOffset;
    layout.proc_pid_hash_link = RCProcPIDHashLinkOffset;
    layout.proc_ro_task = RCProcROTaskOffset;
    layout.task_threads = RCTaskThreadsOffset;
    layout.task_itk_space = RCTaskItkSpaceOffset;
    if (stack.threadMutexOffset < 0x88) {
        return RCFail(error, @"RemoteCall thread offsets are invalid");
    }
    layout.thread_t_tro = stack.threadMutexOffset - 0x28;
    layout.thread_task_threads = layout.thread_t_tro - 0x10;
    layout.thread_options = 0xc8;
    layout.thread_machine_flags = 0x100;
    layout.thread_machine_kstackptr = 0x150;
    layout.thread_rop_pid = layout.kernel_va_bits == 42 ? 0x1d0 : 0;
    layout.thread_jop_pid = layout.thread_rop_pid ? 0x1d8 : 0;
    layout.thread_mach_exc_os_reason =
        layout.thread_task_threads - 0x50;
    layout.thread_mach_exc_type = layout.thread_mach_exc_os_reason + 4;
    layout.thread_mach_exc_code = layout.thread_mach_exc_os_reason + 8;
    layout.thread_mach_exc_subcode = layout.thread_mach_exc_os_reason + 0x10;
    layout.thread_ro_owner = RCThreadROOwnerOffset;
    layout.thread_ro_proc = 0x18;
    layout.thread_ro_task = RCThreadROTaskOffset;
    layout.thread_ro_exc_actions = RCThreadROTaskOffset + 8;
    layout.arm_kernel_saved_state_sp = 0x60;
    layout.ipc_space_table = RCIPCSpaceTableOffset;
    layout.ipc_entry_object = RCIPCEntryObjectOffset;
    layout.ipc_entry_size = RCIPCEntrySize;
    layout.ipc_port_kobject = RCIPCPortKobjectOffset;
    if (!RCResolveProc(&layout, getpid(), &layout.self_proc, error) ||
        !RCResolveTask(&layout, layout.self_proc, &layout.self_task, error) ||
        !RCResolveIPC(&layout, error) ||
        (layout.target == RCDemoTargetDuo &&
         !RCResolveSharedCacheSlide(&layout, error))) {
        memset(&gLayout, 0, sizeof(gLayout));
        gLayoutReady = NO;
        return NO;
    }
    gLayout = layout;
    gLayoutReady = YES;
    return YES;
}

RCDemoTarget RCDemoCurrentTarget(void)
{
    return gLayoutReady ? gLayout.target : RCDemoTargetUnsupported;
}

const RCDemoLayout *RCDemoCurrentLayout(void)
{
    return gLayoutReady ? &gLayout : NULL;
}

BOOL RCDemoResolveProcByPID(pid_t pid, uint64_t *proc, NSString **error)
{
    if (!gLayoutReady || pid <= 0 || !proc) {
        return RCFail(error, @"RemoteCall layout is not ready");
    }
    return RCResolveProc(&gLayout, pid, proc, error);
}

BOOL RCDemoResolveTaskForProc(uint64_t proc, uint64_t *task,
                              NSString **error)
{
    if (!gLayoutReady) {
        return RCFail(error, @"RemoteCall layout is not ready");
    }
    return RCResolveTask(&gLayout, proc, task, error);
}

pid_t RCDemoPIDForName(const char *name)
{
    if (!name || !*name) return -1;
    BOOL springBoard = strcmp(name, "SpringBoard") == 0;
    if (springBoard && gSpringBoardPID > 1) {
        char cachedName[64] = {0};
        if (proc_name(gSpringBoardPID, cachedName, sizeof(cachedName)) > 0 &&
            strcmp(cachedName, name) == 0) return gSpringBoardPID;
        gSpringBoardPID = -1;
    }
    int bytes = proc_listpids(RCProcAllPIDs, 0, NULL, 0);
    if (bytes > 0) {
        NSMutableData *storage =
            [NSMutableData dataWithLength:(NSUInteger)bytes];
        bytes = proc_listpids(RCProcAllPIDs, 0, storage.mutableBytes, bytes);
        if (bytes > 0) {
            pid_t *pids = storage.mutableBytes;
            size_t count = (size_t)bytes / sizeof(*pids);
            for (size_t index = 0; index < count; ++index) {
                if (pids[index] <= 1) continue;
                char processName[64] = {0};
                if (proc_name(pids[index], processName,
                              sizeof(processName)) > 0 &&
                    strcmp(processName, name) == 0) {
                    if (springBoard) gSpringBoardPID = pids[index];
                    return pids[index];
                }
            }
        }
    }

    // iOS can filter SpringBoard from libproc immediately after a reboot.
    // The selected profile supplies p_name, and this read-only fallback walks
    // the same live PID hash already used for PID-to-proc resolution.
    uint64_t proc = 0;
    pid_t pid = -1;
    if (gLayoutReady &&
        RCResolveProcName(&gLayout, name, &proc, &pid, NULL)) {
        if (springBoard) gSpringBoardPID = pid;
        return pid;
    }
    return -1;
}
