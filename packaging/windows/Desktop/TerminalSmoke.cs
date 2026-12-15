using System.Text.Json;

namespace HopHarbor.Desktop;

internal sealed partial class PanelForm
{
    private readonly Dictionary<string, int> terminalEvents = new();
    private int? lastWorkerExit;

    private void CountTerminalEvent(string name)
    {
        if (terminalFixture) terminalEvents[name] = terminalEvents.GetValueOrDefault(name) + 1;
    }

    private static async Task UntilTerminalAsync(Func<bool> predicate, string failure)
    {
        for (int i = 0; i < 300; i++)
        {
            if (predicate()) return;
            await Task.Delay(100);
        }
        throw new InvalidOperationException(failure);
    }

    private async Task RunTerminalSmokeAsync()
    {
        var checks = new List<string>();
        string path = Path.Combine(data, "terminal-smoke.json");
        string stage = "panel";
        var stages = new List<string>();
        void Report(string current, bool ok = false)
        {
            stage = current;
            if (stages.Count == 0 || stages[^1] != current) stages.Add(current);
            // A timeout leaves the most recent completed write for the driver.
            var report = new { ok, stage, stages, checks, terminalEvents, lastWorkerExit, panelReady, terminalReady, terminalVerified,
                workers = liveWorkers, tabs = tabs.Count,
                authenticated = tabs.Values.Count(t => t.Worker?.Authenticated == true),
                replacements = tabs.Values.Count(t => t.Replacement != null) };
            File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(report));
            File.Move(path + ".tmp", path, true);
        }
        try
        {
            Report("panel");
            await WaitForPanelAsync();
            await UntilTerminalAsync(() => panelReady, "Panel bootstrap");
            await EvaluateAsync("goView('servers');true");
            // Use the actual saved Session button, including panel authorization
            // and the workspace geometry/visibility messages in the real page.
            Report("saved-session");
            bool clicked = (await EvaluateAsync("""
                (() => {const b = document.querySelector('button[data-action="open-terminal"][data-id^="term_edge_"]');
                  if (!b) return false; b.click(); return true;})()
                """)).GetBoolean();
            Require(clicked, "Saved Session button");
            Report("authenticate");
            await UntilTerminalAsync(() => TerminalInteractive && tabs.Count == 1 && tabs.Values.First().Worker?.Authenticated == true, "ConPTY SSH authentication");
            checks.Add("Saved Session opened in the production panel and authenticated through its Firewall");
            var (id, tab) = tabs.Single();
            var core = terminalView!.CoreWebView2;
            async Task<string> Script(string expression) => await core.ExecuteScriptAsync(expression);
            Report("render-authenticated");
            for (int i = 0; ; i++)
            {
                if (await Script("""Boolean(document.querySelector('.tab-state[data-state="live"]') && document.querySelector('.xterm-helper-textarea'))""") == "true") break;
                Require(i < 299, "Authenticated terminal did not render");
                await Task.Delay(100);
            }
            Report("paste");
            await Script("""
                (() => {const box = document.querySelector('.xterm-helper-textarea');
                const d = new DataTransfer(); d.setData('text/plain','first\nsecond');
                box.dispatchEvent(new ClipboardEvent('paste',{clipboardData:d,bubbles:true,cancelable:true}));
                })()
                """);
            Require(await Script("document.getElementById('pasteDialog').open") == "true", "Multiline paste confirmation");
            await Script("document.getElementById('pasteCancel').click()");
            await Script("""
                (() => { const box = document.querySelector('.xterm-helper-textarea');
                const d = new DataTransfer(); d.setData('text/plain','probe\n');
                box.dispatchEvent(new ClipboardEvent('paste',{clipboardData:d,bubbles:true,cancelable:true})); })()
                """);
            Require(await Script("document.getElementById('pasteDialog').open") == "true", "Second paste awaited approval");
            int beforePaste = terminalEvents.GetValueOrDefault("input-forwarded");
            await Script("document.getElementById('pasteConfirm').click()");
            await UntilTerminalAsync(() => terminalEvents.GetValueOrDefault("input-forwarded") > beforePaste, "Confirmed paste reached worker");
            Report("resume");
            string stale = tab.Worker!.InputId;
            TerminalPower(true);
            TerminalPower(false);
            Require(stale != tab.Worker.InputId, "Resume did not rotate inputID");
            HandleTerminalMessage(JsonSerializer.Serialize(new { action = "input", id, inputID = stale, data = "U1RBTEUNCg==" }));
            checks.Add("Cancelled multiline paste and rotated stale terminal input after suspend/resume");
            Report("duplicate");
            await Script("document.dispatchEvent(new KeyboardEvent('keydown',{key:'D',code:'KeyD',ctrlKey:true,shiftKey:true,bubbles:true,cancelable:true}))");
            await UntilTerminalAsync(() => tabs.Count == 2 && tabs.Values.All(t => t.Worker?.Authenticated == true), "Duplicate terminal");
            var duplicate = tabs.Single(t => t.Key != id);
            async Task Action(string action, string tabId)
            {
                string json = JsonSerializer.Serialize(new { action, id = tabId });
                await Script("window.webkit.messageHandlers.terminal.postMessage(" + json + ")");
            }
            Report("reconnect");
            var original = tab.Worker;
            await Action("reconnect", id);
            await UntilTerminalAsync(() => tab.Worker?.Authenticated == true && tab.Worker != original, "Authenticated replacement");
            Report("disconnect");
            await Action("disconnect", duplicate.Key);
            await UntilTerminalAsync(() => duplicate.Value.Worker == null, "Disconnect");
            Report("connect");
            await Action("connect", duplicate.Key);
            await UntilTerminalAsync(() => duplicate.Value.Worker?.Authenticated == true, "Connect");
            Report("close-duplicate");
            await Action("close", duplicate.Key);
            await UntilTerminalAsync(() => tabs.Count == 1, "Close duplicate");
            checks.Add("Duplicate, staged reconnect, disconnect, connect and independent tab close");
            Report("hide-reopen");
            var remaining = tab.Worker;
            HidePanel();
            Require(!Visible && !remaining!.HasExited && !TerminalInteractive, "Hide retained SSH");
            await OpenPanelAsync(); await WaitForPanelAsync();
            await UntilTerminalAsync(() => panelReady, "Reopened panel bootstrap");
            await EvaluateAsync("goView('terminal');true");
            await UntilTerminalAsync(() => TerminalInteractive, "Reauthenticated terminal workspace");
            Require(tab.Worker == remaining && !remaining!.HasExited, "Reopen retained the same SSH");
            Report("close-all");
            await Action("close", id);
            await UntilTerminalAsync(() => tabs.Count == 0 && liveWorkers == 0, "Per-tab cleanup");
            checks.Add("Tray round trip preserves live terminal and closing all tabs reaps workers");
            Report("complete", true);
        }
        catch (Exception) { Report(stage); }
        allowClose = true; Close();
    }
}
