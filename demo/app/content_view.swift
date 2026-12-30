import SwiftUI
import UIKit

@MainActor
private final class DemoLogStore: ObservableObject {
    @Published private(set) var contents = ""
    @Published private(set) var revision = 0

    private var observing = false
    let fileURL = DemoLogFileURL()

    var displayText: String {
        let header = "Demo\n\(DemoSystemSummary())\n\nRemoteCall demonstration.\n"
        return contents.isEmpty ? header : header + "\n" + contents
    }

    var hasLog: Bool {
        !contents.isEmpty
    }

    func start() {
        guard !observing else { return }
        observing = true
        contents = DemoLogStartObserving { [weak self] line in
            DispatchQueue.main.async {
                self?.append(line)
            }
        }
        revision &+= 1
    }

    func stop() {
        guard observing else { return }
        observing = false
        DemoLogStopObserving()
    }

    private func append(_ line: String) {
        if !contents.isEmpty && !contents.hasSuffix("\n") {
            contents.append("\n")
        }
        contents.append(line)
        contents.append("\n")
        revision &+= 1
    }
}

private struct ConsolePrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .semibold, design: .monospaced))
            .foregroundStyle(Color.black)
            .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
            .background(Color.white.opacity(configuration.isPressed ? 0.75 : 1))
            .opacity(isEnabled ? 1 : 0.45)
    }
}

private struct ConsoleSecondaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .semibold, design: .monospaced))
            .foregroundStyle(Color.white)
            .frame(width: 112, height: 44)
            .background(Color.black)
            .overlay {
                Rectangle().stroke(Color.white, lineWidth: 1)
            }
            .opacity(isEnabled ? (configuration.isPressed ? 0.65 : 1) : 0.45)
    }
}

struct ContentView: View {
    private enum Phase: Int {
        case idle = 0
        case kaslr = 1
        case exploit = 2
        case find = 3
        case remote = 4
        case done = 5
        case failed = 6
        case remote2 = 7
        case remote3 = 8
    }

    @StateObject private var logStore = DemoLogStore()
    @State private var phase: Phase = .idle

    private var buttonTitle: String {
        switch phase {
        case .idle: return "START"
        case .failed: return "TRY AGAIN"
        case .kaslr: return "RESOLVING KASLR"
        case .exploit: return "STARTING KRW"
        case .find: return "FINDING SPRINGBOARD"
        case .remote: return "REMOTE CALL 1/3"
        case .remote2: return "REMOTE CALL 2/3"
        case .remote3: return "REMOTE CALL 3/3"
        case .done: return "READY"
        }
    }

    private var isRunEnabled: Bool {
        phase == .idle || phase == .done || phase == .failed
    }

    private var isShareEnabled: Bool {
        isRunEnabled && logStore.hasLog
    }

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            VStack(spacing: 0) {
                ScrollViewReader { proxy in
                    ScrollView(.vertical) {
                        Text(logStore.displayText)
                            .font(.system(size: 12,
                                          weight: .regular,
                                          design: .monospaced))
                            .foregroundStyle(Color.white)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity,
                                   alignment: .topLeading)

                        Color.clear
                            .frame(height: 1)
                            .id("log-bottom")
                    }
                    .onChange(of: logStore.revision) {
                        proxy.scrollTo("log-bottom", anchor: .bottom)
                    }
                }

                HStack(spacing: 8) {
                    ShareLink(item: logStore.fileURL,
                              preview: SharePreview("Demo.log")) {
                        Text("SHARE LOG")
                    }
                    .buttonStyle(ConsoleSecondaryButtonStyle())
                    .disabled(!isShareEnabled)

                    Button(action: run) {
                        Text(buttonTitle)
                    }
                    .buttonStyle(ConsolePrimaryButtonStyle())
                    .disabled(!isRunEnabled)
                }
                .padding(.top, 8)
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 10)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            logStore.start()
            handleLaunchArguments()
        }
        .onDisappear {
            logStore.stop()
        }
    }

    private func handleLaunchArguments() {
        if CommandLine.arguments.contains("--krw-self-test") {
            phase = .kaslr
            UIApplication.shared.isIdleTimerDisabled = true
            KRWSelfTestRun { passed in
                DispatchQueue.main.async {
                    UIApplication.shared.isIdleTimerDisabled = false
                    phase = passed ? .done : .failed
                    exit(passed ? 0 : 1)
                }
            }
            return
        }

        if CommandLine.arguments.contains("--rc-getpid-only") {
            phase = .kaslr
            UIApplication.shared.isIdleTimerDisabled = true
            RCGetPIDSelfTestRun { passed in
                DispatchQueue.main.async {
                    UIApplication.shared.isIdleTimerDisabled = false
                    phase = passed ? .done : .failed
                    exit(passed ? 0 : 1)
                }
            }
            return
        }

        if CommandLine.arguments.contains("--auto-run") {
            // Let the console render once before the long background work.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                run()
            }
        }
    }

    private func run() {
        guard isRunEnabled else { return }
        phase = .kaslr
        UIApplication.shared.isIdleTimerDisabled = true
        RemoteCallRun { newPhase in
            DispatchQueue.main.async {
                guard let mapped = Phase(rawValue: Int(newPhase.rawValue)) else {
                    return
                }
                phase = mapped
                if mapped == .failed {
                    UIApplication.shared.isIdleTimerDisabled = false
                } else if mapped == .done {
                    // The overlay belongs to SpringBoard. Return to it after
                    // cleanup, then exit without removing the installed view.
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                        UIApplication.shared.perform(
                            NSSelectorFromString("suspend"))
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                            exit(0)
                        }
                    }
                }
            }
        }
    }
}
