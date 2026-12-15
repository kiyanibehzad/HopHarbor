import AppKit
import CoreFoundation
import Darwin
import WebKit

private let terminalURL = URL(string: "hopharbor-terminal://bundle/index.html")!

private struct TerminalSession: Decodable {
    let id: String
    let name: String
    let color: String?

    var event: [String: String] { ["id": id, "name": name, "color": color ?? ""] }
}

private struct TerminalConfiguration: Decodable {
    let servers: [TerminalSession]
}

private final class TerminalResources: NSObject, WKURLSchemeHandler {
    private let root: URL
    init(root: URL) { self.root = root.resolvingSymlinksInPath() }

    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        guard let url = task.request.url, url.host == "bundle",
              url.query == nil, url.user == nil, url.port == nil, task.request.httpMethod == "GET" else {
            task.didFailWithError(URLError(.unsupportedURL))
            return
        }
        let file = root.appendingPathComponent(String(url.path.dropFirst())).resolvingSymlinksInPath()
        let mime: [String: String] = ["html": "text/html", "js": "application/javascript",
                                      "css": "text/css", "woff2": "font/woff2"]
        guard file.path.hasPrefix(root.path + "/"),
              let type = mime[file.pathExtension], (type != "text/html" || url == terminalURL),
              let attributes = try? FileManager.default.attributesOfItem(atPath: file.path),
              attributes[.type] as? FileAttributeType == .typeRegular,
              (attributes[.size] as? NSNumber)?.intValue ?? Int.max <= 4 * 1024 * 1024,
              let data = try? Data(contentsOf: file) else {
            task.didFailWithError(URLError(.fileDoesNotExist))
            return
        }
        task.didReceive(URLResponse(url: url, mimeType: type, expectedContentLength: data.count,
                                    textEncodingName: type.hasPrefix("font/") ? nil : "utf-8"))
        task.didReceive(data)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
}

@MainActor
private final class TerminalWorker {
    // A tab ID survives Reconnect. Only accept input for its current PTY.
    var inputID = UUID().uuidString
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var incoming = Data()
    private var pending = Data()
    private var retryScheduled = false
    private var stopped = false
    private var receivedTerminalEvent = false
    var onEvents: (([[String: Any]], @escaping () -> Void) -> Void)?
    var onProcessExit: (() -> Void)?

    init(helper: URL, data: URL, app: URL, serverId: String, loopbackOnly: Bool) throws {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-I", "-B", helper.path, data.path, app.path, serverId]
            + (loopbackOnly ? ["--loopback-only"] : [])
        process.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async { [weak self] in self?.onProcessExit?() }
        }
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        let fd = input.fileHandleForWriting.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0, fcntl(fd, F_SETNOSIGPIPE, 1) == 0 else {
            throw CocoaError(.fileWriteUnknown)
        }
        try process.run()
    }

    func readNext() {
        guard !stopped else { return }
        let reader = output.fileHandleForReading
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var bytes = [UInt8](repeating: 0, count: 32 * 1024)
            let count = bytes.withUnsafeMutableBytes { buffer -> Int in
                var result: Int
                repeat {
                    result = Darwin.read(reader.fileDescriptor, buffer.baseAddress, buffer.count)
                } while result < 0 && errno == EINTR
                return result
            }
            let chunk = count > 0 ? Data(bytes.prefix(count)) : Data()
            DispatchQueue.main.async { [weak self] in self?.receive(chunk) }
        }
    }

    private func receive(_ chunk: Data) {
        guard !stopped else { return }
        if chunk.isEmpty {
            let events: [[String: Any]] = receivedTerminalEvent ? [] : [["type": "exit", "code": 1]]
            let finish = { [weak self] in self?.stop() ?? () }
            if events.isEmpty { finish() } else if let onEvents { onEvents(events, finish) }
            return
        }
        incoming.append(chunk)
        var events: [[String: Any]] = []
        while let end = incoming.firstIndex(of: 10) {
            let line = Data(incoming[..<end])
            incoming.removeSubrange(...end)
            guard line.count <= 24 * 1024,
                  let event = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any],
                  let type = event["type"] as? String, ["authenticated", "output", "exit", "error"].contains(type) else {
                fail()
                return
            }
            if type == "exit" || type == "error" { receivedTerminalEvent = true }
            events.append(event)
        }
        guard incoming.count <= 24 * 1024 else { fail(); return }
        if events.isEmpty { readNext() }
        else { onEvents?(events) { [weak self] in self?.readNext() } }
    }

    func send(_ fields: [String: Any]) {
        guard !stopped, let packet = try? JSONSerialization.data(withJSONObject: fields) else { return }
        guard pending.count + packet.count + 1 <= 128 * 1024 else { fail(); return }
        pending.append(packet)
        pending.append(10)
        flush()
    }

    private func flush() {
        guard !stopped, !pending.isEmpty else { return }
        let fd = input.fileHandleForWriting.fileDescriptor
        let written = pending.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        if written > 0 { pending.removeFirst(written) }
        else if written < 0 && errno != EAGAIN && errno != EINTR { fail(); return }
        if !pending.isEmpty && !retryScheduled {
            retryScheduled = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.01) { [weak self] in
                guard let self else { return }
                self.retryScheduled = false
                self.flush()
            }
        }
    }

    private func fail() {
        onEvents?([["type": "error", "message": "The terminal connection could not keep up. Reconnect to try again."]], {})
        stop()
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        pending.removeAll()
        // EOF is the watchdog: it also covers an abrupt exit of the panel.
        try? input.fileHandleForWriting.close()
        // A read may be in flight. It returns when the worker closes its pipe.
    }
}

@MainActor
final class TerminalWindow: NSObject, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate {
    private struct Tab {
        var session: TerminalSession
        var worker: TerminalWorker?
        var size: (cols: Int, rows: Int)?
    }

    private let root: URL
    private let helper: URL
    private let data: URL
    private let app: URL
    private let loopbackOnly = Bundle.main.object(forInfoDictionaryKey: "HopHarborTerminalLoopbackOnly") as? Bool == true
    private var browser: WKWebView?
    private var tabs: [String: Tab] = [:]
    private var workers: [ObjectIdentifier: TerminalWorker] = [:]
    private var replacements: [String: TerminalWorker] = [:]
    private var pendingOpens: [String] = []
    private var ready = false
    private var shown = false
    private var asleep = false
    private var theme = "dark"
    private var deliveries: [() -> Void] = []
    private var delivering = false
    var onCountChanged: ((Int) -> Void)?
    var onExpand: ((Bool) -> Void)?
    var onLoadFailure: (() -> Void)?
    private let maxTabs = 8

    static var available: Bool {
        guard let root = Bundle.main.resourceURL else { return false }
        return FileManager.default.fileExists(atPath: root.appendingPathComponent("terminal/index.html").path)
            && FileManager.default.fileExists(atPath: root.appendingPathComponent("terminal_pty.py").path)
    }

    init(data: URL, app: URL) {
        let resources = Bundle.main.resourceURL!
        self.root = resources.appendingPathComponent("terminal", isDirectory: true)
        self.helper = resources.appendingPathComponent("terminal_pty.py")
        self.data = data
        self.app = app
        super.init()
        let center = NSWorkspace.shared.notificationCenter
        center.addObserver(self, selector: #selector(prepareForSleep),
                           name: NSWorkspace.willSleepNotification, object: nil)
        center.addObserver(self, selector: #selector(resumeAfterSleep),
                           name: NSWorkspace.didWakeNotification, object: nil)
    }

    @objc private func prepareForSleep(_ notification: Notification) {
        asleep = true
        deliver([["type": "suspend"]])
    }

    @objc private func resumeAfterSleep(_ notification: Notification) {
        // Let OpenSSH keepalive and the PTY exit stream decide connection state.
        // Never restart a shell or send a command to test it after a wake.
        asleep = false
        var inputIDs: [String: String] = [:]
        for (id, tab) in tabs {
            guard let worker = tab.worker else { continue }
            worker.inputID = UUID().uuidString
            inputIDs[id] = worker.inputID
        }
        deliver([["type": "resume", "inputIDs": inputIDs]])
    }

    static func validID(_ id: String) -> Bool {
        id.range(of: "\\A[A-Za-z0-9_-]{1,64}\\z", options: .regularExpression) != nil
    }

    private func sessions() -> [TerminalSession] {
        let url = data.appendingPathComponent("config.json")
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: url.path),
              attributes[.type] as? FileAttributeType == .typeRegular,
              (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
              let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue, mode & 0o077 == 0,
              let size = (attributes[.size] as? NSNumber)?.intValue, size <= 1024 * 1024,
              let bytes = try? Data(contentsOf: url), bytes.count <= 1024 * 1024,
              let config = try? JSONDecoder().decode(TerminalConfiguration.self, from: bytes),
              config.servers.count <= 100 else { return [] }
        return config.servers.filter { Self.validID($0.id) }
    }

    var count: Int { tabs.count }

    var isFocused: Bool {
        guard shown, let browser, let responder = browser.window?.firstResponder as? NSView else { return false }
        return responder === browser || responder.isDescendant(of: browser)
    }

    func show(open serverId: String? = nil) {
        if browser == nil { build() }
        guard shown, let serverId else { return }
        if ready {
            open(serverId)
        } else if pendingOpens.count < maxTabs {
            pendingOpens.append(serverId)
        }
    }

    func place(in parent: NSView, above panel: NSView, frame: NSRect, theme newTheme: String) {
        show()
        guard let browser else { return }
        if browser.superview !== parent {
            parent.addSubview(browser, positioned: .above, relativeTo: panel)
        }
        browser.frame = frame
        browser.isHidden = false
        let wasShown = shown
        let themeChanged = theme != newTheme
        shown = true
        theme = newTheme
        if !wasShown {
            restoreFocus()
        } else if themeChanged {
            deliver([["type": "theme", "theme": theme]])
        }
    }

    func hide(returnFocusTo panel: NSView? = nil, detach: Bool = false) {
        let hadFocus = isFocused
        if shown { deliver([["type": "suspend"]]) }
        shown = false
        pendingOpens.removeAll()
        browser?.isHidden = true
        if detach { browser?.removeFromSuperview() }
        if hadFocus, let panel { panel.window?.makeFirstResponder(panel) }
    }

    private func restoreFocus() {
        guard shown, let browser else { return }
        browser.window?.makeFirstResponder(browser)
        let expanded = browser.frame.minX == 0 && browser.frame.height == browser.superview?.bounds.height
        deliver([["type": "theme", "theme": theme], ["type": "focus", "expanded": expanded]], if: { [weak self] in
            self?.shown == true
        })
    }

    private func build() {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        configuration.setURLSchemeHandler(TerminalResources(root: root), forURLScheme: "hopharbor-terminal")
        configuration.userContentController.add(self, name: "terminal")
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.isHidden = true
        view.navigationDelegate = self
        view.uiDelegate = self
        view.allowsBackForwardNavigationGestures = false
        view.allowsLinkPreview = false
        browser = view

        // The only allowed resource URLs use the bundle scheme. No user page,
        // local HTTP helper, connection to the panel, or remote asset loads here.
        let rules = """
        [{"trigger":{"url-filter":".*"},"action":{"type":"block"}},
         {"trigger":{"url-filter":"^hopharbor-terminal://bundle/"},"action":{"type":"ignore-previous-rules"}}]
        """
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "HopHarborTerminalOffline-v1",
                                                               encodedContentRuleList: rules) { [weak self, weak view] list, _ in
            DispatchQueue.main.async {
                guard let self, let view, view === self.browser else { return }
                guard let list else {
                    self.shutdown()
                    self.onLoadFailure?()
                    return
                }
                view.configuration.userContentController.add(list)
                view.load(URLRequest(url: terminalURL))
            }
        }
    }

    private func deliver(_ events: [[String: Any]], if stillCurrent: @escaping () -> Bool = { true },
                         then completion: @escaping () -> Void = {}) {
        guard ready, let browser else { completion(); return }
        deliveries.append { [weak self, weak browser] in
            guard let self else { completion(); return }
            guard let browser, browser === self.browser, stillCurrent() else {
                completion()
                self.finishDelivery()
                return
            }
            browser.callAsyncJavaScript("for (const event of events) await window.hopTerminal.receive(event);",
                                        arguments: ["events": events], in: nil, in: .page) { [weak self] _ in
                completion()
                self?.finishDelivery()
            }
        }
        drainDeliveries()
    }

    private func drainDeliveries() {
        guard !delivering, !deliveries.isEmpty else { return }
        delivering = true
        deliveries.removeFirst()()
    }

    private func finishDelivery() {
        delivering = false
        drainDeliveries()
    }

    private func sendSessions() {
        deliver([["type": "sessions", "sessions": sessions().map(\.event)]])
    }

    private func open(_ serverId: String, existing id: String? = nil) {
        let previous = id.flatMap { tabs[$0]?.worker }
        if let id, replacements[id] != nil { return }
        let failureType = previous == nil ? "error" : "notice"
        guard let session = sessions().first(where: { $0.id == serverId }) else {
            sendError("This saved Session is no longer available.", id: id, type: failureType)
            return
        }
        guard id != nil || tabs.count < maxTabs else {
            sendError("Close one of the eight terminal tabs before opening another.")
            return
        }
        guard workers.count < maxTabs + 2 else {
            sendError("Some SSH connections are still closing. Try again in a moment.", id: id, type: failureType)
            return
        }
        let tabId = id ?? UUID().uuidString
        do {
            let worker = try TerminalWorker(helper: helper, data: data, app: app,
                                            serverId: session.id, loopbackOnly: loopbackOnly)
            let workerID = ObjectIdentifier(worker)
            workers[workerID] = worker
            worker.onProcessExit = { [weak self, weak worker] in
                guard let self else { return }
                self.workers.removeValue(forKey: workerID)
                if let worker, self.replacements[tabId] === worker {
                    self.rejectReplacement(tabId, worker: worker)
                }
            }
            if previous != nil {
                stageReplacement(worker, for: tabId, session: session)
            } else {
                attach(worker, to: tabId, session: session)
            }
            if id == nil { onCountChanged?(count) }
        } catch {
            sendError("Unable to start SSH for this Session.", id: id, type: failureType)
        }
    }

    private func stageReplacement(_ worker: TerminalWorker, for id: String, session: TerminalSession) {
        replacements[id] = worker
        if let size = tabs[id]?.size {
            worker.send(["action": "resize", "cols": size.cols, "rows": size.rows])
        }
        worker.onEvents = { [weak self, weak worker] events, completion in
            guard let self, let worker, self.replacements[id] === worker else { return }
            guard !events.contains(where: Self.endsWorker) else {
                self.rejectReplacement(id, worker: worker)
                return
            }
            // Only the local worker can attest to authentication. Remote text,
            // including a login banner, is never sufficient to replace a PTY.
            guard events.contains(where: { $0["type"] as? String == "authenticated" }) else {
                completion()
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self, weak worker] in
                guard let self, let worker, self.replacements[id] === worker else { return }
                self.replacements.removeValue(forKey: id)
                self.attach(worker, to: id, session: session, initialEvents: events)
            }
        }
        worker.readNext()
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self, weak worker] in
            guard let self, let worker, self.replacements[id] === worker else { return }
            self.rejectReplacement(id, worker: worker)
        }
    }

    private func rejectReplacement(_ id: String, worker: TerminalWorker) {
        guard replacements[id] === worker else { return }
        replacements.removeValue(forKey: id)
        worker.stop()
        if tabs[id]?.worker != nil {
            sendError("The replacement SSH connection could not start. This tab is still connected.", id: id, type: "notice")
        } else {
            sendError("The replacement SSH connection could not start.", id: id)
        }
    }

    private static func endsWorker(_ event: [String: Any]) -> Bool {
        ["exit", "error"].contains(event["type"] as? String ?? "")
    }

    private func attach(_ worker: TerminalWorker, to id: String, session: TerminalSession,
                        initialEvents: [[String: Any]] = []) {
        let previous = tabs[id]?.worker
        tabs[id] = Tab(session: session, worker: worker, size: tabs[id]?.size)
        previous?.stop()
        worker.onEvents = { [weak self, weak worker] events, completion in
            guard let self, let worker, self.tabs[id]?.worker === worker else { completion(); return }
            let exited = events.contains(where: Self.endsWorker)
            self.deliver(self.tag(events, with: id), if: { [weak self, weak worker] in
                guard let self, let worker, self.tabs[id]?.worker === worker else { return false }
                // A fast Reconnect after the exit event cannot race the old EOF.
                if exited { self.tabs[id]?.worker = nil }
                return true
            }) {
                if exited { worker.stop() }
                completion()
            }
        }
        let opened: [String: Any] = ["type": "opened", "id": id, "serverId": session.id, "inputID": worker.inputID,
                                     "name": session.name, "color": session.color ?? ""]
        deliver([opened] + tag(initialEvents, with: id), if: { [weak self, weak worker] in
            guard let self, let worker else { return false }
            return self.tabs[id]?.worker === worker
        }) { [weak worker] in
            worker?.readNext()
        }
    }

    private func tag(_ events: [[String: Any]], with id: String) -> [[String: Any]] {
        events.map { event in
            var value = event
            value["id"] = id
            return value
        }
    }

    private func sendError(_ message: String, id: String? = nil, type: String = "error") {
        var event = ["type": type, "message": message]
        event["id"] = id
        deliver([event])
    }

    private func integer(_ value: Any?) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue == Double(number.intValue) else { return nil }
        return number.intValue
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        let origin = message.frameInfo.securityOrigin
        guard message.name == "terminal", message.webView === browser,
              message.frameInfo.isMainFrame, message.frameInfo.request.url == terminalURL,
              origin.protocol == terminalURL.scheme, origin.host == terminalURL.host, origin.port == 0,
              let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        if action == "ready", body.count == 1, !ready {
            ready = true
            sendSessions()
            onCountChanged?(count)
            restoreFocus()
            let opens = pendingOpens
            pendingOpens.removeAll()
            if shown { for id in opens { open(id) } }
            return
        }
        guard ready, shown else { return }
        if action == "expand", body.count == 2, let value = body["expanded"] as? NSNumber,
           CFGetTypeID(value) == CFBooleanGetTypeID() {
            onExpand?(value.boolValue)
            return
        }
        if action == "sessions", body.count == 1 { sendSessions(); return }
        if action == "open", body.count == 2, let serverId = body["serverId"] as? String, Self.validID(serverId) {
            open(serverId)
            return
        }
        guard let id = body["id"] as? String, let tab = tabs[id] else { return }
        switch action {
        case "input" where body.count == 4:
            if !asleep, replacements[id] == nil, let worker = tab.worker,
               let inputID = body["inputID"] as? String, inputID == worker.inputID,
               let data = body["data"] as? String, data.utf8.count <= 32 * 1024,
               let bytes = Data(base64Encoded: data), !bytes.isEmpty, bytes.count <= 8192 {
                worker.send(["action": "input", "data": data])
            }
        case "resize" where body.count == 4:
            if let cols = integer(body["cols"]), let rows = integer(body["rows"]),
               (2...512).contains(cols), (2...300).contains(rows) {
                tabs[id]?.size = (cols, rows)
                let resize: [String: Any] = ["action": "resize", "cols": cols, "rows": rows]
                tab.worker?.send(resize)
                replacements[id]?.send(resize)
            }
        case "close" where body.count == 2:
            replacements.removeValue(forKey: id)?.stop()
            tabs.removeValue(forKey: id)?.worker?.stop()
            deliver([["type": "closed", "id": id]])
            onCountChanged?(count)
        case "duplicate" where body.count == 2:
            open(tab.session.id)
        case "disconnect" where body.count == 2:
            replacements.removeValue(forKey: id)?.stop()
            tabs[id]?.worker = nil
            tab.worker?.stop()
            deliver([["type": "disconnected", "id": id]])
        case "connect" where body.count == 2:
            if tab.worker == nil { open(tab.session.id, existing: id) }
        case "reconnect" where body.count == 2:
            open(tab.session.id, existing: id)
        default:
            break
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(webView === browser && !ready && action.targetFrame?.isMainFrame == true
                        && action.request.url == terminalURL && action.navigationType == .other ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? { nil }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        guard webView === browser else { return }
        shutdown()
        onLoadFailure?()
    }

#if HOPHARBOR_TERMINAL_TESTING
    var testingBrowser: WKWebView? { browser }
    var testingReady: Bool { ready }
    var testingWorkerCount: Int { workers.count }
    var testingInputIDs: [String: String] {
        tabs.compactMapValues { $0.worker?.inputID }
    }
    func testingSleep() { prepareForSleep(Notification(name: NSWorkspace.willSleepNotification)) }
    func testingWake() { resumeAfterSleep(Notification(name: NSWorkspace.didWakeNotification)) }
#endif

    func shutdown() {
        replacements.values.forEach { $0.stop() }
        replacements.removeAll()
        tabs.values.forEach { $0.worker?.stop() }
        tabs.removeAll()
        pendingOpens.removeAll()
        deliveries.removeAll()
        ready = false
        hide(detach: true)
        browser?.configuration.userContentController.removeScriptMessageHandler(forName: "terminal")
        browser?.stopLoading()
        browser = nil
        onCountChanged?(count)
    }
}
