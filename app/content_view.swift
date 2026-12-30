import SwiftUI
import UIKit

struct ContentView: View {
    @State private var running = false
    @State private var status = "READY"

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            VStack(spacing: 20) {
                Text("Terminus")
                    .font(.system(size: 28, weight: .bold,
                                  design: .monospaced))

                Text("Kernel read/write + RemoteCall")
                    .font(.system(size: 13, design: .monospaced))

                Text(status)
                    .font(.system(size: 13, design: .monospaced))

                runButton("KRW POC") { run(remoteCall: false) }
                runButton("REMOTECALL") { run(remoteCall: true) }
            }
            .foregroundStyle(Color.white)
            .padding(24)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            if CommandLine.arguments.contains("--krw-only") {
                run(remoteCall: false)
            } else if CommandLine.arguments.contains("--auto-run") {
                run(remoteCall: true)
            }
        }
    }

    private func runButton(_ title: String,
                           action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(.system(size: 14, weight: .semibold,
                          design: .monospaced))
            .foregroundStyle(Color.black)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(Color.white)
            .disabled(running)
            .opacity(running ? 0.55 : 1)
    }

    private func run(remoteCall: Bool) {
        guard !running else { return }
        running = true
        status = remoteCall ? "RUNNING REMOTECALL" : "STARTING KRW"
        UIApplication.shared.isIdleTimerDisabled = true

        DemoRun(remoteCall) { success in
            DispatchQueue.main.async {
                running = false
                status = success ? (remoteCall ? "REMOTECALL COMPLETE" :
                    "KRW PASS") : "FAILED"
                UIApplication.shared.isIdleTimerDisabled = false

                if !success {
                    if CommandLine.arguments.contains("--auto-run") ||
                        CommandLine.arguments.contains("--krw-only") {
                        exit(1)
                    }
                    return
                }

                if !remoteCall {
                    if CommandLine.arguments.contains("--krw-only") {
                        exit(0)
                    }
                    return
                }

                // RemoteCall installs the overlay in SpringBoard. Leave this
                // app after cleanup so the installed overlay remains visible.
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
