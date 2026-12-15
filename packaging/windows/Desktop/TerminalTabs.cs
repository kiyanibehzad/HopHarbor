using System.Text.Json;
using Microsoft.Win32;

namespace HopHarbor.Desktop;

internal sealed partial class PanelForm
{
    private sealed class TerminalTab(Session session)
    {
        internal Session Session = session;
        internal TerminalWorker? Worker, Replacement;
        internal object? Opening;
        internal int Cols = 80, Rows = 24;
    }

    private readonly Dictionary<string, TerminalTab> tabs = new();
    private int liveWorkers;

    private void TerminalPowerChanged(object sender, PowerModeChangedEventArgs args)
    {
        if (!IsHandleCreated || IsDisposed || args.Mode == PowerModes.StatusChange) return;
        try { BeginInvoke(new Action(() => TerminalPower(args.Mode == PowerModes.Suspend))); }
        catch (InvalidOperationException) { }
    }

    private void TerminalPower(bool suspend)
    {
        terminalSleeping = suspend;
        if (suspend) { PostTerminal(new { type = "suspend" }); return; }
        var inputIDs = new Dictionary<string, string>();
        foreach (var (id, tab) in tabs)
            if (tab.Worker is { } worker)
                inputIDs[id] = worker.InputId = Guid.NewGuid().ToString("N");
        PostTerminal(new { type = "resume", inputIDs });
    }

    private bool TerminalInteractive => terminalReady && terminalVerified && terminalView?.Visible == true && PanelCanOpen();

    private async Task SendSessionsAsync()
    {
        var view = terminalView;
        var sessions = await VerifiedSessionsAsync();
        if (view == terminalView && TerminalInteractive)
            PostTerminal(new { type = "sessions", sessions = sessions ?? [] });
    }

    private void HandleTerminalMessage(string json)
    {
        if (json.Length > 16000) return;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var msg = doc.RootElement;
            if (msg.ValueKind != JsonValueKind.Object) return;
            string? action = Field(msg, "action");
            if (action == "ready" && !terminalReady && Shape(msg, "action"))
            {
                terminalReady = true;
                PlaceTerminal();
                PostTerminal(new { type = "focus", expanded = terminalLayout?.Left == 0 });
                _ = SendSessionsAsync();
                DrainPendingOpens();
                return;
            }
            if (action == "ack" && Shape(msg, "action", "ack") && Field(msg, "ack") is string token
                && acknowledgements.Remove(token, out var ack)) { ack.TrySetResult(); return; }
            if (!TerminalInteractive) return;
            if (action == "sessions" && Shape(msg, "action")) { _ = SendSessionsAsync(); return; }
            if (action == "expand" && Shape(msg, "action", "expanded"))
            {
                bool expand = msg.GetProperty("expanded").GetBoolean();
                _ = PanelScriptAsync("window.hopTerminalPanel?.expand(" + (expand ? "true" : "false") + ")");
                return;
            }
            if (action == "open" && Shape(msg, "action", "serverId") && Field(msg, "serverId") is string server && ServerId(server))
            { _ = OpenTerminalAsync(server); return; }
            if (Field(msg, "id") is not string id || !tabs.TryGetValue(id, out var tab)) return;
            switch (action)
            {
                case "input" when Shape(msg, "action", "id", "inputID", "data"):
                    if (!terminalSleeping && tab.Opening == null && tab.Replacement == null && tab.Worker is { Authenticated: true } worker
                        && Field(msg, "inputID") == worker.InputId && Field(msg, "data") is string bytes && bytes.Length <= 10924
                        && Convert.FromBase64String(bytes).Length is > 0 and <= 8192)
                    {
                        worker.Send(new { action, data = bytes });
                        CountTerminalEvent("input-forwarded");
                    }
                    break;
                case "resize" when Shape(msg, "action", "id", "cols", "rows"):
                    int cols = msg.GetProperty("cols").GetInt32(), rows = msg.GetProperty("rows").GetInt32();
                    if (cols is < 2 or > 512 || rows is < 2 or > 300) break;
                    tab.Cols = cols; tab.Rows = rows;
                    if (tab.Worker is { Authenticated: true } active)
                        active.Send(new { action, cols, rows });
                    break;
                case "close" or "disconnect" when Shape(msg, "action", "id"):
                    tab.Worker?.Stop();
                    tab.Replacement?.Stop();
                    tab.Worker = tab.Replacement = null;
                    tab.Opening = null;
                    if (action == "close") { tabs.Remove(id); PublishCount(); }
                    PostTerminal(new { type = action == "close" ? "closed" : "disconnected", id });
                    break;
                case "duplicate" when Shape(msg, "action", "id"): _ = OpenTerminalAsync(tab.Session.id); break;
                case "connect" when tab.Worker == null && Shape(msg, "action", "id"):
                case "reconnect" when Shape(msg, "action", "id"):
                    _ = OpenTerminalAsync(tab.Session.id, id);
                    break;
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException) { }
    }

    private void DrainPendingOpens()
    {
        while (TerminalInteractive && pendingOpens.TryDequeue(out string? server))
            _ = OpenTerminalAsync(server);
    }

    private async Task OpenTerminalAsync(string server, string? existing = null)
    {
        TerminalTab? tab = null;
        if (!TerminalInteractive) return;
        if (terminalSleeping)
        {
            PostTerminal(new { type = "notice", id = existing, message = "Reconnect after Windows resumes." });
            return;
        }
        if (existing != null && (!tabs.TryGetValue(existing, out tab) || tab.Opening != null || tab.Replacement != null)) return;
        var request = new object();
        if (tab != null) tab.Opening = request;
        var view = terminalView;
        try
        {
            var sessions = await VerifiedSessionsAsync();
            if (view != terminalView || (existing != null && (!tabs.TryGetValue(existing, out var current) || current != tab || tab!.Opening != request))) return;
            Session? session = sessions?.Find(s => s.id == server);
            if (!TerminalInteractive || terminalSleeping || session == null || liveWorkers >= 10 || (existing == null && tabs.Count >= 8))
            {
                PostTerminal(new { type = tab?.Worker == null ? "error" : "notice", id = existing,
                    message = session == null ? "This saved Session is unavailable. Reopen Terminal and try again."
                    : "Close a terminal or wait for the current operation to finish." });
                return;
            }
            string id = existing ?? Guid.NewGuid().ToString("N");
            var worker = new TerminalWorker(app, data, server, loopbackOnly: smokeTest);
            liveWorkers++;
            tab ??= new TerminalTab(session);
            tabs[id] = tab;
            tab.Session = session;
            CountTerminalEvent("worker-started");
            if (tab.Worker == null)
            {
                tab.Worker = worker;
                Opened(id, tab, worker);
            }
            else tab.Replacement = worker;
            PublishCount();
            _ = PumpWorkerAsync(id, tab, worker);
        }
        catch (Exception)
        {
            CountTerminalEvent("worker-start-error");
            PostTerminal(new { type = tab?.Worker == null ? "error" : "notice", id = existing, message = "Unable to start SSH for this Session." });
        }
        finally { if (tab?.Opening == request) tab.Opening = null; }
    }

    private void Opened(string id, TerminalTab tab, TerminalWorker worker)
        => PostTerminal(new { type = "opened", id, serverId = tab.Session.id, inputID = worker.InputId, tab.Session.name, tab.Session.color });

    private async Task DeliverOutputAsync(string id, string data)
    {
        string token = Guid.NewGuid().ToString("N");
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        acknowledgements.Add(token, completion);
        try
        {
            PostTerminal(new { type = "output", id, data }, token);
            await completion.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally { acknowledgements.Remove(token); }
    }

    private async Task PumpWorkerAsync(string id, TerminalTab tab, TerminalWorker worker)
    {
        int? code = null;
        try
        {
            while (await worker.ReadAsync() is string line && line.Length <= 16384)
            {
                if (tab.Worker != worker && tab.Replacement != worker) break;
                using var doc = JsonDocument.Parse(line);
                var ev = doc.RootElement;
                string? type = Field(ev, "type");
                if (type == "stage" && terminalFixture && Field(ev, "name") is string stage
                    && stage is "data-validated" or "route-validated" or "identity-validated" or "pins-read"
                        or "identity-alias-matched" or "scope-ready" or "child-started" or "relay-stopped")
                {
                    CountTerminalEvent(stage);
                    continue;
                }
                if (type == "exit") { code = ev.GetProperty("code").GetInt32(); CountTerminalEvent("ssh-exit"); break; }
                if (type == "error") { CountTerminalEvent("worker-error"); break; }
                if (type == "authenticated" && !worker.Authenticated)
                {
                    if (tab.Replacement == worker)
                    {
                        await Task.Delay(500);
                        if (tab.Replacement != worker || worker.HasExited) break;
                        tab.Worker?.Stop();
                        tab.Replacement = null;
                        tab.Worker = worker;
                        Opened(id, tab, worker);
                    }
                    worker.Authenticated = true;
                    worker.Send(new { action = "resize", cols = tab.Cols, rows = tab.Rows });
                    CountTerminalEvent("authenticated");
                    PostTerminal(new { type = "authenticated", id });
                }
                else if (type == "output" && worker.Authenticated && tab.Worker == worker && Field(ev, "data") is string output)
                {
                    await DeliverOutputAsync(id, output);
                    CountTerminalEvent("output-ack");
                }
            }
        }
        catch (JsonException) { CountTerminalEvent("invalid-frame"); }
        catch (TimeoutException) { CountTerminalEvent("ack-timeout"); }
        catch (Exception) { CountTerminalEvent("pump-error"); }
        finally
        {
            if (tabs.GetValueOrDefault(id) == tab && tab.Replacement == worker)
            {
                tab.Replacement = null;
                PostTerminal(new { type = tab.Worker != null ? "notice" : "error", id, message = tab.Worker != null
                    ? "The replacement SSH connection failed. Your previous terminal is still connected."
                    : "The replacement SSH connection failed." });
            }
            else if (tabs.GetValueOrDefault(id) == tab && tab.Worker == worker)
            {
                tab.Worker = null;
                if (worker.Authenticated && code.HasValue) PostTerminal(new { type = "exit", id, code });
                else PostTerminal(new { type = "error", id, message = "SSH closed. Check the Session, verified host key and Firewall route." });
            }
            worker.Stop();
            try { await worker.Stopped; }
            finally
            {
                liveWorkers--;
                CountTerminalEvent("worker-reaped");
                if (terminalFixture) lastWorkerExit = worker.ExitCode;
            }
        }
    }
}
