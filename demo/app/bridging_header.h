#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// UI phases reported to SwiftUI. Keep in sync with content_view.swift.
typedef NS_ENUM(NSInteger, DemoPhase) {
    DemoPhaseIdle = 0,
    DemoPhaseKASLR = 1,
    DemoPhaseExploit = 2,
    DemoPhaseFind = 3,
    DemoPhaseRemoteCall = 4,   // remotecall'ing... (1/3)
    DemoPhaseDone = 5,
    DemoPhaseFailed = 6,
    DemoPhaseRemoteCall2 = 7,  // remotecall'ing... (2/3)
    DemoPhaseRemoteCall3 = 8,  // remotecall'ing... (3/3)
};

/// Runs KASLR + the kernel exploit (via the KRW engine) and then the RemoteCall
/// overlay demo.  Executes on a background queue; the block is called on that
/// queue and must hop to the main queue itself.
void RemoteCallRun(void (^phase)(DemoPhase phase));

/// Initializes KRW, proves the live RemoteCall layout, verifies that runtime
/// reads use the socket carrier, then restores all KRW-owned kernel state.
void KRWSelfTestRun(void (^completion)(BOOL passed));

/// Runs one SpringBoard getpid RemoteCall without creating the overlay. The
/// test restores the target and KRW state before reporting completion.
void RCGetPIDSelfTestRun(void (^completion)(BOOL passed));

/// Installs the one live UI observer and returns the complete persisted log in
/// the same operation. This prevents a line from being lost between reading
/// Demo.log and attaching the observer.
NSString *DemoLogStartObserving(void (^handler)(NSString *line));

/// Removes the live UI observer. File logging continues while work is active.
void DemoLogStopObserving(void);

/// Returns the persistent log file used by the system share sheet.
NSURL *DemoLogFileURL(void);

/// Returns the live machine identifier and OS build used in the console header.
NSString *DemoSystemSummary(void);

NS_ASSUME_NONNULL_END
