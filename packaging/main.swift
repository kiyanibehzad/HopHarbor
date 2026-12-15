import AppKit
import CoreFoundation
import CoreServices
import Foundation
import WebKit

private struct PanelControl: Decodable {
    let port: Int
    let token: String
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler, WKUIDelegate {
    private var statusItem: NSStatusItem!
    private var panelCloseMonitor: Any?
    private var window: NSWindow!
    private var rootView: NSView!
    private var webView: WKWebView?
    private var activePort: Int?
    private var fileDialogActive = false
    private var allowTermination = false
    private var recoveryPolicy = PanelRecoveryPolicy()
    private var recoveryWork: DispatchWorkItem?
    private var pageGeneration = 0
    private var panelAuthenticated = false
    private struct TerminalLayout {
        let rect: NSRect
        let theme: String
    }

    private var terminalRequestCount = 0
    private var terminalWindow: TerminalWindow?
    private var terminalLayout: TerminalLayout?
    private var terminalLayoutEpoch = 0
    private var terminalLayoutVerified = false
    private var terminalMenuPending = false
    private var needsReauthentication = false
#if HOPHARBOR_LOCAL_TERMINAL_PREVIEW
    private var fixtureProcess: Process?
    private var fixtureInput: Pipe?
#endif
#if HOPHARBOR_PANEL_TESTING
    private let testingWebsiteDataStore = WKWebsiteDataStore.nonPersistent()
    private var blockedFrameNavigations = 0
    private var lastMainFrameNavigation: WKNavigationAction?
#endif

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let iconURL = Bundle.main.url(forResource: "HopHarbor", withExtension: "icns"),
           let icon = NSImage(contentsOf: iconURL) {
            NSApp.applicationIconImage = icon
        }
        buildMenu()
        buildWindow()
        buildApplicationMenu()
        panelCloseMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            if let self, self.window.isKeyWindow, self.window.attachedSheet == nil,
               event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command,
               event.charactersIgnoringModifiers?.lowercased() == "w" {
                if let terminal = self.terminalWindow, terminal.isFocused, terminal.count > 0 {
                    return event // The terminal document handles Command-W for its selected tab.
                }
                self.window.performClose(nil)
                return nil
            }
            return event
        }
#if HOPHARBOR_LOCAL_TERMINAL_PREVIEW
        startPrivateFixture()
#else
        showPanel(nil)
#endif
    }

#if HOPHARBOR_LOCAL_TERMINAL_PREVIEW
    private func startPrivateFixture() {
        guard let script = Bundle.main.object(forInfoDictionaryKey: "HopHarborPreviewFixtureScript") as? String else {
            showPanel(nil)
            return
        }
        let process = Process()
        let input = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-I", "-B", script, "serve", "--owned"]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            fixtureProcess = process
            fixtureInput = input
            waitForPrivateFixture(attempt: 0)
        } catch {
            showPanel(nil)
        }
    }

    private func waitForPrivateFixture(attempt: Int) {
        guard let process = fixtureProcess, process.isRunning, attempt < 50 else {
            showPanel(nil)
            return
        }
        let ready = controlURL().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("fixture-process.json")
        if let data = try? Data(contentsOf: ready),
           let state = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           state["pid"] as? Int == Int(process.processIdentifier), state["app_owned"] as? Bool == true {
            showPanel(nil)
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.waitForPrivateFixture(attempt: attempt + 1)
            }
        }
    }
#endif

    private func buildMenu() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = statusItem.button {
            button.image = makeMenuBarIcon()
            button.setAccessibilityLabel("HopHarbor")
            button.toolTip = "HopHarbor — connections run independently of the panel"
        }
        let menu = NSMenu()
        let show = NSMenuItem(title: "Open HopHarbor", action: #selector(showPanel(_:)), keyEquivalent: "o")
        show.target = self
        menu.addItem(show)
        let reload = NSMenuItem(title: "Reload Panel", action: #selector(reloadPanel(_:)), keyEquivalent: "r")
        reload.target = self
        menu.addItem(reload)
        if TerminalWindow.available { menu.addItem(terminalMenuItem()) }
        menu.addItem(.separator())
        let hint = NSMenuItem(title: "Closing this panel keeps connections running", action: nil, keyEquivalent: "")
        hint.isEnabled = false
        menu.addItem(hint)
        let keep = NSMenuItem(title: "Keep in Menu Bar", action: #selector(keepInMenuBar(_:)), keyEquivalent: "q")
        keep.target = self
        menu.addItem(keep)
        let quit = NSMenuItem(title: "Quit Menu Bar App", action: #selector(quitMenuBarApp(_:)), keyEquivalent: "")
        quit.target = self
        menu.addItem(quit)
        statusItem.menu = menu
    }

    private func makeMenuBarIcon() -> NSImage {
        // The app icon's H glyph, without its colored tile. macOS tints the alpha mask.
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
            NSColor.black.setStroke()
            NSColor.black.setFill()
            let piers = NSBezierPath()
            piers.lineWidth = 2.4375
            piers.lineCapStyle = .round
            for x in [CGFloat(3), CGFloat(15)] {
                piers.move(to: NSPoint(x: x, y: 2.875))
                piers.line(to: NSPoint(x: x, y: 15.125))
            }
            piers.stroke()
            let bridge = NSBezierPath()
            bridge.lineWidth = 2.25
            bridge.lineCapStyle = .round
            bridge.move(to: NSPoint(x: 3, y: 7.8125))
            bridge.curve(to: NSPoint(x: 15, y: 7.8125),
                         controlPoint1: NSPoint(x: 6.125, y: 11.5625),
                         controlPoint2: NSPoint(x: 11.875, y: 11.5625))
            bridge.stroke()
            for x in [CGFloat(3), CGFloat(15)] {
                for y in [CGFloat(2.875), CGFloat(15.125)] {
                    NSBezierPath(ovalIn: NSRect(x: x - 1.6875, y: y - 1.6875,
                                               width: 3.375, height: 3.375)).fill()
                }
            }
            return true
        }
        image.isTemplate = true
        return image
    }

    private func buildWindow() {
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1120, height: 760),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "HopHarbor"
        window.minSize = NSSize(width: 780, height: 560)
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        rootView = NSView(frame: window.contentLayoutRect)
        rootView.wantsLayer = true
        rootView.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor
        window.contentView = rootView
    }

    private func buildApplicationMenu() {
        let bar = NSMenu()
        let appMenu = NSMenu(title: "HopHarbor")
        let keep = NSMenuItem(title: "Keep in Menu Bar", action: #selector(keepInMenuBar(_:)), keyEquivalent: "q")
        keep.target = self
        appMenu.addItem(keep)
        let appItem = NSMenuItem()
        appItem.submenu = appMenu
        bar.addItem(appItem)

        let editMenu = NSMenu(title: "Edit")
        for (title, action, key) in [
            ("Cut", "cut:", "x"), ("Copy", "copy:", "c"),
            ("Paste", "paste:", "v"), ("Select All", "selectAll:", "a")
        ] {
            editMenu.addItem(NSMenuItem(title: title, action: Selector(action), keyEquivalent: key))
        }
        let editItem = NSMenuItem(title: "Edit", action: nil, keyEquivalent: "")
        editItem.submenu = editMenu
        bar.addItem(editItem)

        let windowMenu = NSMenu(title: "Window")
        // The offline terminal owns Command-W for closing its active tab.
        windowMenu.addItem(NSMenuItem(title: "Close Window", action: #selector(NSWindow.performClose(_:)), keyEquivalent: ""))
        if TerminalWindow.available { windowMenu.addItem(terminalMenuItem()) }
        let windowItem = NSMenuItem(title: "Window", action: nil, keyEquivalent: "")
        windowItem.submenu = windowMenu
        bar.addItem(windowItem)
        NSApp.mainMenu = bar
        NSApp.windowsMenu = windowMenu
    }

    private func terminalMenuItem() -> NSMenuItem {
        let item = NSMenuItem(title: "Open Terminal", action: #selector(showTerminal(_:)), keyEquivalent: "")
        item.target = self
        return item
    }

    private func terminal() -> TerminalWindow? {
        guard TerminalWindow.available else { return nil }
        if terminalWindow == nil {
            let data = controlURL().deletingLastPathComponent()
            let app = (Bundle.main.object(forInfoDictionaryKey: "HopHarborRuntimeDirectory") as? String)
                .map { URL(fileURLWithPath: $0, isDirectory: true) } ?? data.appendingPathComponent("app", isDirectory: true)
            let terminal = TerminalWindow(data: data, app: app)
            terminal.onCountChanged = { [weak self] count in self?.publishTerminalCount(count) }
            terminal.onExpand = { [weak self] expanded in self?.expandTerminal(expanded) }
            terminal.onLoadFailure = { [weak self] in self?.terminalFailed() }
            terminalWindow = terminal
        }
        return terminalWindow
    }

    @objc private func showTerminal(_ sender: Any?) {
        guard TerminalWindow.available else { return }
        terminalMenuPending = true
        showPanel(sender)
        openTerminalWorkspaceIfReady()
    }

    private func openTerminalWorkspaceIfReady() {
        guard terminalMenuPending, panelAuthenticated, !needsReauthentication, let browser = webView else { return }
        terminalMenuPending = false
        browser.evaluateJavaScript("window.hopTerminalPanel?.show()")
    }

    private func publishTerminalCount(_ count: Int) {
        guard panelAuthenticated, !needsReauthentication, let browser = webView else { return }
        browser.callAsyncJavaScript("window.hopTerminalPanel?.count(count)",
                                    arguments: ["count": count], in: nil, in: .page, completionHandler: nil)
    }

    private func expandTerminal(_ expanded: Bool) {
        guard panelAuthenticated, terminalLayoutVerified, terminalLayout != nil, let browser = webView else { return }
        browser.callAsyncJavaScript("window.hopTerminalPanel?.expand(expanded)",
                                    arguments: ["expanded": expanded], in: nil, in: .page, completionHandler: nil)
    }

    private func terminalFailed() {
        hideTerminal()
        guard window.isVisible else { return }
        let alert = NSAlert()
        alert.messageText = "The offline terminal could not be loaded."
        alert.informativeText = "Open the Terminal workspace again to retry."
        if window.attachedSheet == nil { alert.beginSheetModal(for: window) }
    }

    private func hideTerminal(detach: Bool = false) {
        terminalLayout = nil
        terminalLayoutEpoch += 1
        terminalLayoutVerified = false
        terminalWindow?.hide(returnFocusTo: webView, detach: detach)
    }

    private func terminalNumber(_ value: Any?, in range: ClosedRange<Int>) -> CGFloat? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              range.contains(number.intValue), number.doubleValue == Double(number.intValue) else { return nil }
        return CGFloat(number.intValue)
    }

    private func terminalFrame(_ layout: TerminalLayout, in browser: WKWebView) -> NSRect {
        let visible = rootView.convert(browser.bounds, from: browser).intersection(rootView.bounds)
        let viewport = rootView.convert(browser.bounds, from: browser)
        let scale = browser.pageZoom * browser.magnification
        let rect = layout.rect
        let y = rootView.isFlipped ? viewport.minY + rect.minY * scale : viewport.maxY - rect.maxY * scale
        return NSRect(x: viewport.minX + rect.minX * scale, y: y,
                      width: rect.width * scale, height: rect.height * scale).intersection(visible)
    }

    private func placeTerminal() {
        guard panelAuthenticated, !needsReauthentication, terminalLayoutVerified,
              let layout = terminalLayout, let browser = webView, window.isVisible else { return }
        let frame = terminalFrame(layout, in: browser)
        guard !frame.isEmpty else {
            terminalWindow?.hide(returnFocusTo: browser)
            return
        }
        terminal()?.place(in: rootView, above: browser, frame: frame, theme: layout.theme)
    }

    private func updateTerminalLayout(_ body: [String: Any], browser: WKWebView) {
        guard let visible = body["visible"] as? NSNumber, CFGetTypeID(visible) == CFBooleanGetTypeID() else { return }
        if !visible.boolValue {
            if body.count == 2 { hideTerminal() }
            return
        }
        guard panelAuthenticated, !needsReauthentication, TerminalWindow.available, body.count == 7,
              let x = terminalNumber(body["x"], in: -16_384...16_384),
              let y = terminalNumber(body["y"], in: -16_384...16_384),
              let width = terminalNumber(body["width"], in: 1...16_384),
              let height = terminalNumber(body["height"], in: 1...16_384),
              let theme = body["theme"] as? String, ["light", "dark"].contains(theme) else { return }
        let isFirstLayout = terminalLayout == nil
        terminalLayout = TerminalLayout(rect: NSRect(x: x, y: y, width: width, height: height), theme: theme)
        if terminalLayoutVerified {
            placeTerminal()
        } else if isFirstLayout {
            verifyTerminalAccess(browser: browser) { [weak self] authorized in
                guard let self else { return }
                guard authorized else { self.hideTerminal(); return }
                self.terminalLayoutVerified = true
                self.placeTerminal()
            }
        }
    }

    private func verifyTerminalAccess(browser: WKWebView, serverID: String? = nil,
                                      completion: @escaping (Bool) -> Void) {
        let generation = pageGeneration
        let layoutEpoch = terminalLayoutEpoch
        let proof = """
        const cancel = new AbortController();
        const timer = setTimeout(() => cancel.abort(), 5000);
        try {
            const result = await fetch('/api/state', {credentials: 'same-origin', cache: 'no-store',
                                                     redirect: 'error', signal: cancel.signal});
            if (!result.ok) return false;
            return id === null || (await result.json()).servers.some(server => server.id === id);
        } finally {
            clearTimeout(timer);
        }
        """
        browser.callAsyncJavaScript(proof, arguments: ["id": serverID as Any? ?? NSNull()],
                                    in: nil, in: .defaultClient) { [weak self, weak browser] result in
            guard let self, let browser, browser === self.webView, generation == self.pageGeneration else { return }
            if serverID != nil { self.terminalRequestCount -= 1 }
            guard layoutEpoch == self.terminalLayoutEpoch, self.terminalLayout != nil,
                  self.panelAuthenticated, !self.needsReauthentication else { return }
            completion((try? result.get()) as? Bool == true)
        }
    }

    @objc private func showPanel(_ sender: Any?) {
        NSApp.setActivationPolicy(.regular)
        if webView == nil || needsReauthentication { loadPanel() }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func reloadPanel(_ sender: Any?) {
        discardPage()
        showPanel(sender)
    }

    @objc private func keepInMenuBar(_ sender: Any?) {
        discardPage()
        window.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
    }

    @objc private func quitMenuBarApp(_ sender: Any?) {
        allowTermination = true
        NSApp.terminate(nil)
    }

    private func isSystemQuitEvent(_ event: NSAppleEventDescriptor?) -> Bool {
        guard let event = event,
              event.eventClass == AEEventClass(kCoreEventClass),
              event.eventID == AEEventID(kAEQuitApplication),
              let reason = event.paramDescriptor(forKeyword: AEKeyword(kAEQuitReason))?.enumCodeValue else {
            return false
        }
        return [OSType(kAEQuitAll), OSType(kAEShutDown), OSType(kAERestart),
                OSType(kAEReallyLogOut), OSType(kAELogOut)].contains(reason)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // System session termination must never be vetoed by the menu bar behavior.
        if allowTermination || isSystemQuitEvent(NSAppleEventManager.shared().currentAppleEvent) {
            terminalWindow?.shutdown()
#if HOPHARBOR_LOCAL_TERMINAL_PREVIEW
            try? fixtureInput?.fileHandleForWriting.close()
#endif
            discardPage()
            return .terminateNow
        }
        keepInMenuBar(nil)
        return .terminateCancel
    }

    private func controlURL() -> URL {
        if let location = Bundle.main.infoDictionary?["HopHarborDataDirectory"] as? String,
           location.hasPrefix("/") {
            return URL(fileURLWithPath: location, isDirectory: true)
                .appendingPathComponent("control.json")
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/HopHarbor/control.json")
    }

    private func loadPanel() {
        discardPage()
        removeChildren()
        let control: PanelControl
        do {
            let url = controlURL()
            let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
            let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0
            let size = (attributes[.size] as? NSNumber)?.intValue ?? 0
            guard permissions & 0o077 == 0, size > 0, size <= 16_384 else {
                showError("The panel access file is not ready.", detail: "Start the background service and try again.")
                return
            }
            control = try JSONDecoder().decode(PanelControl.self, from: Data(contentsOf: url))
            guard (1024...65535).contains(control.port), (16...4096).contains(control.token.utf8.count) else {
                showError("The panel connection settings are invalid.", detail: "Check the background service configuration.")
                return
            }
        } catch {
            showError("The background service is not ready.", detail: "Try again once the background service has started.")
            return
        }

        activePort = control.port
        var components = URLComponents()
        components.scheme = "http"
        components.host = "127.0.0.1"
        components.port = control.port
        components.path = "/"
        var permitted = CharacterSet.urlQueryAllowed
        permitted.remove(charactersIn: "&=+#%")
        guard let encoded = control.token.addingPercentEncoding(withAllowedCharacters: permitted) else { return }
        components.percentEncodedFragment = "token=" + encoded
        guard let url = components.url else { return }

        let configuration = WKWebViewConfiguration()
        let version = [
            "version": Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0",
            "build": Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0"
        ]
        if let data = try? JSONSerialization.data(withJSONObject: version, options: [.sortedKeys]),
           let json = String(data: data, encoding: .utf8) {
            let literal = json.replacingOccurrences(of: "\u{2028}", with: "\\u2028")
                .replacingOccurrences(of: "\u{2029}", with: "\\u2029")
            configuration.userContentController.addUserScript(WKUserScript(
                source: "window.HopHarborNativeVersion = " + literal + ";",
                injectionTime: .atDocumentStart, forMainFrameOnly: true
            ))
        }
#if HOPHARBOR_PANEL_TESTING
        configuration.websiteDataStore = testingWebsiteDataStore
#else
        configuration.websiteDataStore = .default()
#endif
        if TerminalWindow.available {
            configuration.userContentController.addUserScript(WKUserScript(
                source: "Object.defineProperty(window, 'HopHarborNativeTerminal', { value: true });",
                injectionTime: .atDocumentStart, forMainFrameOnly: true))
        }
        configuration.userContentController.add(self, name: "hopharborPanel")
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        let browser = WKWebView(frame: .zero, configuration: configuration)
        browser.translatesAutoresizingMaskIntoConstraints = false
        browser.navigationDelegate = self
        browser.uiDelegate = self
        browser.allowsBackForwardNavigationGestures = false
        browser.underPageBackgroundColor = .windowBackgroundColor
        webView = browser
        rootView.addSubview(browser)
        NSLayoutConstraint.activate([
            browser.leadingAnchor.constraint(equalTo: rootView.leadingAnchor),
            browser.trailingAnchor.constraint(equalTo: rootView.trailingAnchor),
            browser.topAnchor.constraint(equalTo: rootView.topAnchor),
            browser.bottomAnchor.constraint(equalTo: rootView.bottomAnchor)
        ])
        browser.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20))
    }

    private func discardPage() {
        // Destroying the page stops its status polling while the panel is closed.
        pageGeneration += 1
        hideTerminal(detach: true)
        panelAuthenticated = false
        terminalRequestCount = 0
        recoveryWork?.cancel()
        recoveryWork = nil
        needsReauthentication = false
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: "hopharborPanel")
        webView?.stopLoading()
        webView?.navigationDelegate = nil
        webView?.uiDelegate = nil
        webView?.loadHTMLString("<html></html>", baseURL: nil)
        webView?.removeFromSuperview()
        webView = nil
        activePort = nil
    }

    private func recoverPanel(_ browser: WKWebView, manual: Bool) {
        guard browser === webView else { return }
        hideTerminal()
        panelAuthenticated = false
        needsReauthentication = true
        guard window.isVisible, !window.isMiniaturized, recoveryWork == nil,
              let delay = recoveryPolicy.delay(manual: manual, now: ProcessInfo.processInfo.systemUptime) else {
            return
        }
        let generation = pageGeneration
        let work = DispatchWorkItem { [weak self, weak browser] in
            guard let self = self, let browser = browser,
                  generation == self.pageGeneration, browser === self.webView else { return }
            self.recoveryWork = nil
            guard self.window.isVisible, !self.window.isMiniaturized else { return }
            // Reread the private access file and bootstrap a fresh page. Never
            // replay the request which failed, especially a modifying request.
            self.loadPanel()
        }
        recoveryWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        let origin = message.frameInfo.securityOrigin
        guard message.name == "hopharborPanel",
              PanelRecoveryPolicy.trustsMessage(
                currentView: message.webView === webView, mainFrame: message.frameInfo.isMainFrame,
                scheme: origin.protocol, host: origin.host, port: origin.port,
                frameURL: message.frameInfo.request.url, activePort: activePort),
              let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        if action == "terminalLayout", let browser = webView {
            updateTerminalLayout(body, browser: browser)
        } else if action == "openTerminal", body.count == 2, panelAuthenticated, !needsReauthentication,
                  terminalLayout != nil, TerminalWindow.available, let browser = webView,
                  let id = body["serverId"] as? String, TerminalWindow.validID(id), terminalRequestCount < 4 {
            terminalRequestCount += 1
            verifyTerminalAccess(browser: browser, serverID: id) { [weak self] authorized in
                guard let self, authorized else { return }
                self.terminalLayoutVerified = true
                self.placeTerminal()
                self.terminalWindow?.show(open: id)
            }
        } else if action == "exportConfiguration", body.count == 2,
           let document = body["document"] as? [String: Any],
           document["format"] as? String == "HopHarbor configuration",
           let data = try? JSONSerialization.data(withJSONObject: document, options: [.prettyPrinted, .sortedKeys]),
           data.count <= 262_144, let browser = webView, !fileDialogActive {
            exportConfiguration(data, name: "HopHarbor-configuration.json", fileType: "json", browser: browser)
        } else if action == "exportOpenSSH", body.count == 2,
                  let text = body["text"] as? String, text.hasPrefix("# HopHarbor OpenSSH interchange"),
                  let data = text.data(using: .utf8), data.count <= 262_144,
                  let browser = webView, !fileDialogActive {
            exportConfiguration(data, name: "HopHarbor-ssh-config.conf", fileType: "conf", browser: browser)
        } else if action == "ready", body.count == 1 {
            recoveryWork?.cancel()
            recoveryWork = nil
            recoveryPolicy.authenticated()
            panelAuthenticated = true
            needsReauthentication = false
            publishTerminalCount(terminalWindow?.count ?? 0)
            openTerminalWorkspaceIfReady()
        } else if action == "reauthenticate", body.count == 2,
                  let reason = body["reason"] as? String,
                  ["authentication", "retry"].contains(reason), let browser = webView {
            recoverPanel(browser, manual: reason == "retry")
        }
    }

    // The page can request a dialog, never a filesystem path. Both dialogs
    // require the current owned main frame and an explicit user selection.
    func webView(_ browser: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping ([URL]?) -> Void) {
        let origin = frame.securityOrigin
        guard PanelRecoveryPolicy.trustsMessage(currentView: browser === webView,
                mainFrame: frame.isMainFrame, scheme: origin.protocol, host: origin.host,
                port: origin.port, frameURL: frame.request.url, activePort: activePort),
              !fileDialogActive else { completionHandler(nil); return }
        fileDialogActive = true
        let generation = pageGeneration
        let panel = NSOpenPanel()
        panel.title = "Select configuration file"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        // OpenSSH's standard config filename has no extension. The controller
        // validates the selected format as data, independent of its extension.
        panel.beginSheetModal(for: window) { [weak self, weak browser] result in
            guard let self = self else { completionHandler(nil); return }
            self.fileDialogActive = false
            guard result == .OK, let url = panel.url, generation == self.pageGeneration,
                  let browser = browser, browser === self.webView else { completionHandler(nil); return }
            guard let attributes = try? FileManager.default.attributesOfItem(atPath: url.path),
                  (attributes[.type] as? FileAttributeType) == .typeRegular,
                  let size = attributes[.size] as? NSNumber, size.intValue <= 262_144 else {
                completionHandler(nil)
                browser.evaluateJavaScript("window.dispatchEvent(new CustomEvent('hopharbor-file-result',{detail:{status:'invalidImport'}}))", completionHandler: nil)
                return
            }
            completionHandler([url])
        }
    }

    private func exportConfiguration(_ data: Data, name: String, fileType: String, browser: WKWebView) {
        fileDialogActive = true
        let generation = pageGeneration
        let panel = NSSavePanel()
        panel.title = "Export HopHarbor configuration"
        panel.nameFieldStringValue = name
        panel.allowedFileTypes = [fileType]
        panel.canCreateDirectories = true
        panel.beginSheetModal(for: window) { [weak self, weak browser] result in
            guard let self = self else { return }
            self.fileDialogActive = false
            guard generation == self.pageGeneration, let browser = browser,
                  browser === self.webView else { return }
            var status = "cancelled"
            if result == .OK, let url = panel.url {
                do {
                    try data.write(to: url, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                    status = "saved"
                } catch { status = "error" }
            }
            // Only fixed status strings enter JavaScript; file paths never do.
            browser.evaluateJavaScript("window.dispatchEvent(new CustomEvent('hopharbor-file-result',{detail:{status:'" + status + "'}}))", completionHandler: nil)
        }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        recoverPanel(webView, manual: false)
    }

    func windowDidDeminiaturize(_ notification: Notification) {
        if needsReauthentication { loadPanel() }
        else { placeTerminal() }
    }

    func windowDidResize(_ notification: Notification) {
        // Keep the sibling clipped until WebKit posts the new placeholder geometry.
        placeTerminal()
    }

    private func removeChildren() {
        rootView.subviews.forEach { $0.removeFromSuperview() }
    }

    private func showError(_ title: String, detail: String) {
        removeChildren()
        let heading = NSTextField(labelWithString: title)
        heading.font = NSFont.systemFont(ofSize: 21, weight: .semibold)
        heading.alignment = .center
        let description = NSTextField(wrappingLabelWithString: detail)
        description.font = NSFont.systemFont(ofSize: 14)
        description.textColor = .secondaryLabelColor
        description.alignment = .center
        let button = NSButton(title: "Try Again", target: self, action: #selector(reloadPanel(_:)))
        button.bezelStyle = .rounded
        let stack = NSStackView(views: [heading, description, button])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 18
        stack.translatesAutoresizingMaskIntoConstraints = false
        rootView.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: rootView.centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: rootView.centerYAnchor),
            stack.widthAnchor.constraint(lessThanOrEqualToConstant: 580),
            stack.leadingAnchor.constraint(greaterThanOrEqualTo: rootView.leadingAnchor, constant: 32),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: rootView.trailingAnchor, constant: -32)
        ])
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        discardPage()
        sender.orderOut(nil)
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showPanel(nil)
        return true
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard webView === self.webView else {
            decisionHandler(.cancel)
            return
        }
        // A same-origin child can call its parent's bridge and appear to be the
        // main frame. The panel needs no child documents or popup windows: stop
        // their navigation before a child script can reach the parent bridge.
        guard navigationAction.targetFrame?.isMainFrame == true else {
#if HOPHARBOR_PANEL_TESTING
            blockedFrameNavigations += 1
#endif
            decisionHandler(.cancel)
            return
        }
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        if navigationAction.navigationType == .linkActivated,
           (url.absoluteString == "https://github.com/kiyanibehzad/HopHarbor" ||
            url.absoluteString == "https://github.com/kiyanibehzad/HopHarbor/releases" ||
            url.absoluteString.range(of: "^https://github\\.com/kiyanibehzad/HopHarbor/releases/tag/v?[0-9]+\\.[0-9]+\\.[0-9]+$", options: .regularExpression) != nil) {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        let isLocal = url.scheme == "http" && url.host == "127.0.0.1" && url.port == activePort
#if HOPHARBOR_PANEL_TESTING
        if isLocal { lastMainFrameNavigation = navigationAction }
#endif
        decisionHandler(isLocal ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        guard webView === self.webView else { return }
        panelAuthenticated = false
        hideTerminal()
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        guard webView === self.webView else { return }
        if (error as NSError).code == NSURLErrorCancelled { return }
        discardPage()
        showError("Unable to connect to the panel.", detail: "Check that the background service is running and try again.")
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        guard webView === self.webView else { return }
        if (error as NSError).code == NSURLErrorCancelled { return }
        discardPage()
        showError("The panel could not be loaded.", detail: "Reload the panel and try again.")
    }
}

#if HOPHARBOR_PANEL_TESTING
// Compiled only by the opt-in, isolated AppKit test bundle. The normal launcher
// has no test controls, environment overrides or externally callable hooks.
extension AppDelegate {
    var testingBrowser: WKWebView? { webView }
    var testingGeneration: Int { pageGeneration }
    var testingRecoveryScheduled: Bool { recoveryWork != nil }
    var testingNeedsReauthentication: Bool { needsReauthentication }
    var testingBlockedFrameNavigations: Int { blockedFrameNavigations }
    var testingMainFrameNavigation: WKNavigationAction? { lastMainFrameNavigation }
    func testingReload() { reloadPanel(nil) }
    func testingHide() { keepInMenuBar(nil) }
    func testingShow() { showPanel(nil) }
    func testingNameWindow() { window.title = "HopHarbor — isolated panel test" }
    func testingPrimeRecoveryCooldown() {
        _ = recoveryPolicy.delay(manual: true, now: ProcessInfo.processInfo.systemUptime)
    }
    func testingQuit() {
        allowTermination = true
        discardPage()
        NSApp.terminate(nil)
    }
}
#endif

#if !HOPHARBOR_PANEL_TESTING
@main
enum ProxyManagerMain {
    @MainActor
    static func main() {
        let application = NSApplication.shared
        let appDelegate = AppDelegate()
        application.delegate = appDelegate
        withExtendedLifetime(appDelegate) { application.run() }
    }
}
#endif
