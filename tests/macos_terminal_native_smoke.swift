import AppKit
import Foundation
import WebKit

@main
enum NativeTerminalSmoke {
    @MainActor static func main() {
        let application = NSApplication.shared
        application.setActivationPolicy(.accessory)
        let args = CommandLine.arguments
        let dataFolder = URL(fileURLWithPath: args[1])
        let terminal = TerminalWindow(data: dataFolder, app: URL(fileURLWithPath: args[2]))
        let bannerOnly = args[3] == "--banner-stub"
        let box = NSRect(x: 0, y: 0, width: 1120, height: 620)
        let window = NSWindow(contentRect: box, styleMask: .borderless, backing: .buffered, defer: false)
        window.alphaValue = 0
        window.orderBack(nil)
        let root = window.contentView!
        let panel = NSView(frame: box)
        root.addSubview(panel)
        terminal.place(in: root, above: panel, frame: box, theme: "dark")
        terminal.show(open: bannerOnly ? "synthetic" : "jump")

        Task { @MainActor in
            do {
                let report: [String: Bool]
                if bannerOnly {
                    report = try await runDelayedBanner(terminal, data: dataFolder)
                } else {
                    report = try await run(terminal: terminal, window: window, root: root, panel: panel,
                                           accepted: URL(fileURLWithPath: args[3]),
                                           wrongKey: URL(fileURLWithPath: args[4]))
                }
                terminal.shutdown()
                let data = try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
                print(String(decoding: data, as: UTF8.self))
                exit(0)
            } catch {
                terminal.shutdown()
                print("Native terminal fixture: \(error)")
                exit(1)
            }
        }
        application.run()
    }

    @MainActor private static func runDelayedBanner(_ terminal: TerminalWindow,
                                                    data: URL) async throws -> [String: Bool] {
        for _ in 0..<100 where !terminal.testingReady {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard let browser = terminal.testingBrowser else { throw CocoaError(.fileReadUnknown) }
        let prepare = """
        const wait = async (f, why) => {
          for (let i = 0; i < 100; i++) {
            if (f()) return;
            await new Promise(resolve => setTimeout(resolve, 50));
          }
          throw Error(why);
        };
        const rows = () => document.querySelector('.screen .xterm-rows')?.textContent || '';
        """
        func check(_ body: String) async throws {
            _ = try await browser.callAsyncJavaScript(prepare + body, arguments: [:], in: nil, contentWorld: .page)
        }
        try await check("await wait(() => rows().includes('ORIGINAL_SCROLLBACK'), 'original worker');")
        let original = terminal.testingInputIDs
        guard original.count == 1 else { throw CocoaError(.fileReadCorruptFile) }
        try await check("""
        document.querySelector('.tab').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,cancelable:true}));
        document.querySelector('#reconnect').click();
        """)
        let banner = data.appendingPathComponent("banner-seen")
        for _ in 0..<80 where !FileManager.default.fileExists(atPath: banner.path) {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        guard FileManager.default.fileExists(atPath: banner.path) else { throw CocoaError(.fileReadUnknown) }
        try await Task.sleep(nanoseconds: 750_000_000)
        guard terminal.testingInputIDs == original else { throw CocoaError(.fileReadCorruptFile) }
        try await check("""
        if (rows().includes('UNAUTHENTICATED_BANNER')) throw Error('candidate banner leaked');
        if (!document.querySelector('#statusText').textContent.includes('Reconnecting')) throw Error('failure was not delayed');
        await wait(() => document.querySelector('#notice').textContent.includes('still connected'), 'failure notice');
        const text = document.querySelector('textarea.xterm-helper-textarea');
        const event = new Event('paste', {bubbles:true,cancelable:true});
        Object.defineProperty(event, 'clipboardData', {value:{getData:()=>'proof'}});
        text.dispatchEvent(event);
        await wait(() => rows().includes('ORIGINAL_ACCEPTED_INPUT'), 'old worker still accepts input');
        """)
        guard terminal.testingInputIDs == original else { throw CocoaError(.fileReadCorruptFile) }
        return ["delayed_banner_preserved_original": true]
    }

    @MainActor private static func run(terminal: TerminalWindow, window: NSWindow, root: NSView, panel: NSView,
                                      accepted: URL, wrongKey: URL) async throws -> [String: Bool] {
        for _ in 0..<100 where !terminal.testingReady {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard terminal.testingReady, let browser = terminal.testingBrowser, browser.window === window else {
            throw CocoaError(.fileReadUnknown)
        }
        let setup = #"""
        const $ = s => document.querySelector(s);
        const tabs = () => [...document.querySelectorAll('.tab')];
        const rows = () => $('.screen:not([hidden]) .xterm-rows')?.textContent || '';
        const wait = async (f, why) => {
          for (let attempt = 0; attempt < 110; attempt++) {
            if (f()) return;
            await new Promise(resolve => setTimeout(resolve, 65));
          }
          throw Error(why);
        };
        const paste = text => {
          const event = new Event('paste', {bubbles:true, cancelable:true});
          Object.defineProperty(event, 'clipboardData', {value:{getData:()=>text}});
          $('.screen:not([hidden]) textarea').dispatchEvent(event);
        };
        const enter = text => {
          paste(text + '\n');
          if (!$('#pasteDialog').open || document.activeElement === $('#pasteConfirm')) throw Error('paste confirmation');
          $('#pasteConfirm').click();
        };
        const action = (tab, kind) => {
          tab.dispatchEvent(new MouseEvent('contextmenu', {bubbles:true, cancelable:true, clientX:20, clientY:22}));
          if ($('#tabMenu').hidden || $('#' + kind).disabled) throw Error('context action ' + kind);
          $('#' + kind).click();
        };
        const state = () => $('#statusText').textContent;
        """#
        func check(_ code: String, arguments: [String: Any] = [:]) async throws {
            let result = try await browser.callAsyncJavaScript(setup + "\n" + code + "\nreturn true;",
                                                              arguments: arguments, in: nil, contentWorld: .page)
            guard result as? Bool == true else { throw CocoaError(.fileReadCorruptFile) }
        }

        try await check(#"""
        await wait(() => state() === 'SSH' && rows().includes('fixture>'), 'authenticated jump shell');
        if (window.webkit.messageHandlers.hopharborPanel) throw Error('offline terminal acquired panel bridge');
        const size = $('#dimensions').textContent.split(' × ').reverse().join(' ');
        enter('size');
        await wait(() => rows().includes('SIZE:' + size), 'initial PTY size');
        enter('echo سلام');
        await wait(() => rows().includes('ECHO:سلام'), 'Unicode input');
        paste('echo never' + String.fromCharCode(27));
        if ($('#pasteDialog').open) throw Error('unsafe control was accepted');
        enter('set original');
        enter('get');
        await wait(() => rows().includes('STATE:original') && !rows().includes('never'), 'control bytes rejected');
        let clipboardCalls = 0;
        Object.defineProperty(navigator, 'clipboard', {configurable:true,
          value:{readText(){clipboardCalls++; throw Error('clipboard read');},
                 writeText(){clipboardCalls++; throw Error('clipboard write');}}});
        enter('clipboard-probe');
        await wait(() => rows().includes('CLIPBOARD_PROBE_DONE'), 'clipboard probe rendered');
        if (clipboardCalls !== 0) throw Error('remote output accessed clipboard');
        paste('echo never-after-sleep\n');
        if (!$('#pasteDialog').open) throw Error('sleep paste guard not open');
        """#)
        let beforeSleep = terminal.testingInputIDs
        guard let id = beforeSleep.keys.first, let token = beforeSleep[id] else {
            throw CocoaError(.fileReadUnknown)
        }
        terminal.testingSleep()
        try await check("await wait(() => !$('#pasteDialog').open, 'sleep clears unconfirmed paste');")
        terminal.testingWake()
        guard terminal.testingInputIDs[id] != token else { throw CocoaError(.fileReadCorruptFile) }
        try await check(#"""
        window.webkit.messageHandlers.terminal.postMessage({
          action:'input', id, inputID:oldToken, data:btoa('echo stale-before-wake\r')});
        enter('echo resumed');
        await wait(() => rows().includes('ECHO:resumed'), 'post-wake new input');
        if (rows().includes('stale-before-wake') || rows().includes('never-after-sleep')) throw Error('stale input reached PTY');
        """#, arguments: ["id": id, "oldToken": token])

        let acceptedKey = try Data(contentsOf: accepted)
        try Data(contentsOf: wrongKey).write(to: accepted, options: .atomic)
        do {
            let current = terminal.testingInputIDs
            try await check(#"""
            action(tabs()[0], 'reconnect');
            await wait(() => $('#notice').textContent.includes('still connected'), 'rejected authenticated replacement');
            if (tabs().length !== 1 || !rows().includes('STATE:original')) throw Error('reconnect replaced live tab');
            enter('get');
            await wait(() => rows().split('STATE:original').length >= 3, 'old worker still accepts input');
            """#)
            guard current == terminal.testingInputIDs else { throw CocoaError(.fileReadCorruptFile) }
        } catch {
            try acceptedKey.write(to: accepted, options: .atomic)
            throw error
        }
        try acceptedKey.write(to: accepted, options: .atomic)

        try await check(#"""
        action(tabs()[0], 'duplicate');
        await wait(() => tabs().length === 2 && state() === 'SSH' && rows().includes('fixture>'), 'duplicate');
        enter('get');
        await wait(() => rows().includes('STATE:<empty>'), 'duplicate independent state');
        action(tabs()[1], 'disconnect');
        await wait(() => state() === 'Disconnected', 'disconnect keeps tab');
        action(tabs()[1], 'connect');
        await wait(() => state() === 'SSH' && rows().includes('fixture>'), 'connect same tab');
        action(tabs()[1], 'reconnect');
        await wait(() => state() === 'SSH' && rows().includes('fixture>'), 'authenticated reconnect');
        """#)
        terminal.hide(returnFocusTo: panel, detach: true)
        terminal.place(in: root, above: panel, frame: NSRect(x: 0, y: 0, width: 620, height: 485), theme: "light")
        try await check(#"""
        await wait(() => document.documentElement.dataset.theme === 'light', 'restore theme');
        for (let count = 3; count <= 8; count++) {
          action(tabs().at(-1), 'duplicate');
          await wait(() => tabs().length === count && state() === 'SSH' && rows().includes('fixture>'), 'fill tab strip');
        }
        await wait(() => !$('#scrollLeft').hidden && !$('#scrollLeft').disabled, 'overflow arrows');
        const strip = $('#tabs');
        const scrollBefore = strip.scrollLeft;
        const wheel = new WheelEvent('wheel', {bubbles:true,cancelable:true,deltaY:-180});
        strip.dispatchEvent(wheel);
        if (!wheel.defaultPrevented || strip.scrollLeft >= scrollBefore) throw Error('overflow wheel');
        while (!$('#scrollLeft').disabled) $('#scrollLeft').click();
        const a = tabs()[0], b = tabs()[1];
        const start = a.getBoundingClientRect(), finish = b.getBoundingClientRect();
        // Synthetic PointerEvents have no OS pointer capture. Gesture geometry,
        // ordering, DOM and terminal selection still use the production handlers.
        const capture = strip.setPointerCapture;
        strip.setPointerCapture = () => {};
        const pointer = (type, x) => new PointerEvent(type, {bubbles:true, button:0,
                       pointerId:1, isPrimary:true, pointerType:'mouse', clientX:x});
        a.querySelector('.label').dispatchEvent(pointer('pointerdown', start.left + 10));
        window.dispatchEvent(pointer('pointermove', finish.right - 3));
        window.dispatchEvent(pointer('pointerup', finish.right - 3));
        strip.setPointerCapture = capture;
        if (tabs()[0] !== b || tabs()[1] !== a) throw Error('drag and drop did not reorder');
        a.querySelector('.label').click();
        enter('get');
        await wait(() => rows().includes('STATE:original'), 'reorder preserved original terminal');
        for (const tab of [...tabs()].reverse()) tab.querySelector('.tab-close').click();
        await wait(() => tabs().length === 0, 'close all tabs');
        """#)
        for _ in 0..<60 where terminal.testingWorkerCount != 0 {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        guard terminal.count == 0, terminal.testingWorkerCount == 0 else { throw CocoaError(.fileReadCorruptFile) }
        return ["embedded": true, "authenticated_input": true, "native_jump": true, "initial_size": true,
                "unicode_input": true, "unsafe_paste_blocked": true, "output_cannot_access_clipboard": true,
                "wake_stale_input_blocked": true, "rejected_banner_preserves_worker": true,
                "duplicate_and_tab_actions": true, "overflow_and_drag_order": true, "workers_reaped": true]
    }
}
