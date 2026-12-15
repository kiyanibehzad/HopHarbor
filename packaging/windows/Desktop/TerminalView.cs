using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace HopHarbor.Desktop;

internal sealed partial class PanelForm
{
    private const string TerminalOrigin = "https://terminal.hopharbor.invalid/";
    private const string TerminalPage = TerminalOrigin + "index.html";
    private static readonly HashSet<string> TerminalAssets = new(StringComparer.Ordinal)
    {
        "index.html", "terminal.js", "terminal.css", "vendor/xterm.css", "vendor/xterm.js", "vendor/addon-fit.js"
    };
    private sealed record Session(string id, string name, string color);
    private WebView2? terminalView;
    private Rectangle? terminalLayout;
    private string terminalTheme = "dark";
    private bool terminalReady, terminalVerified, panelReady, terminalSleeping;
    private int terminalEpoch, terminalRequests;
    private readonly Queue<string> pendingOpens = new();
    private readonly Dictionary<string, TaskCompletionSource> acknowledgements = new();

    private bool PanelCanOpen() => panelReady && !needsRecovery && Visible && browser != null
        && CurrentDocument(browser, viewGeneration, browser.CoreWebView2.Source);

    private static string? Field(JsonElement message, string key)
        => message.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool Shape(JsonElement obj, params string[] names)
    {
        if (obj.ValueKind != JsonValueKind.Object) return false;
        var keys = new HashSet<string>(names, StringComparer.Ordinal);
        foreach (var item in obj.EnumerateObject()) if (!keys.Remove(item.Name)) return false;
        return keys.Count == 0;
    }

    private static bool ServerId(string? value) => value != null && Regex.IsMatch(value, @"\A[A-Za-z0-9_-]{1,64}\z");

    private async Task<List<Session>?> VerifiedSessionsAsync()
    {
        var panel = browser;
        long generation = viewGeneration;
        int epoch = terminalEpoch;
        if (panel == null || !PanelCanOpen() || terminalLayout == null || terminalRequests >= 4) return null;
        terminalRequests++;
        try
        {
            // Verify the current document's authenticated controller session,
            // and project only display fields into the isolated terminal view.
            var endpoint = new Uri($"http://127.0.0.1:{activePort}/api/state");
            var cookies = await panel.CoreWebView2.CookieManager.GetCookiesAsync(endpoint.AbsoluteUri);
            var session = cookies.SingleOrDefault(c => c.Name == "pm_session" && c.IsHttpOnly);
            if (session == null) return null;
            using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
            handler.CookieContainer.Add(endpoint, new Cookie("pm_session", session.Value, "/"));
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5), MaxResponseContentBufferSize = 8 * 1024 * 1024 };
            using var result = await client.GetAsync(endpoint);
            if (!result.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync());
            var rows = doc.RootElement.GetProperty("servers");
            if (rows.ValueKind != JsonValueKind.Array || rows.GetArrayLength() > 100) return null;
            var sessions = new List<Session>();
            foreach (var row in rows.EnumerateArray())
            {
                string? id = Field(row, "id");
                if (ServerId(id)) sessions.Add(new Session(id!, Field(row, "name") ?? id!, Field(row, "color") ?? ""));
            }
            return generation == viewGeneration && epoch == terminalEpoch && PanelCanOpen()
                && observedControlStamp == ReadControlStamp() ? sessions : null;
        }
        catch (Exception) { return null; }
        finally { terminalRequests--; }
    }

    private void HideTerminal()
    {
        terminalEpoch++;
        terminalVerified = false;
        terminalLayout = null;
        pendingOpens.Clear();
        if (terminalView != null)
        {
            if (terminalView.Visible) PostTerminal(new { type = "suspend" });
            terminalView.Hide();
        }
    }

    private void CloseTerminalView()
    {
        HideTerminal();
        terminalReady = false;
        var old = terminalView;
        terminalView = null;
        foreach (var tab in tabs.Values) { tab.Worker?.Stop(); tab.Replacement?.Stop(); }
        tabs.Clear();
        foreach (var ack in acknowledgements.Values) ack.TrySetCanceled();
        acknowledgements.Clear();
        if (old != null) { Controls.Remove(old); old.Dispose(); }
        PublishCount();
    }

    private void PlaceTerminal()
    {
        if (!terminalVerified || !PanelCanOpen() || terminalLayout is not Rectangle r || browser == null || terminalView == null) return;
        double scale = browser.DeviceDpi / 96.0 * browser.ZoomFactor;
        var bounds = Rectangle.FromLTRB((int)Math.Round(r.Left * scale), (int)Math.Round(r.Top * scale),
                                        (int)Math.Round(r.Right * scale), (int)Math.Round(r.Bottom * scale));
        var visible = Rectangle.Intersect(bounds, browser.ClientRectangle);
        if (visible.IsEmpty || visible.Width <= 0 || visible.Height <= 0) { HideTerminal(); return; }
        bool focus = !terminalView.Visible;
        terminalView.Bounds = visible;
        terminalView.Show();
        terminalView.BringToFront();
        PostTerminal(new { type = "theme", theme = terminalTheme });
        if (focus)
        {
            terminalView.Focus();
            PostTerminal(new { type = "focus", expanded = visible.Left == 0 });
        }
    }

    private async Task LayoutTerminalAsync()
    {
        int epoch = terminalEpoch;
        if (!terminalVerified)
        {
            var sessions = await VerifiedSessionsAsync();
            if (epoch != terminalEpoch) return;
            if (sessions == null) { HideTerminal(); return; }
            terminalVerified = true;
        }
        if (terminalView == null) await CreateTerminalAsync();
        PlaceTerminal();
        DrainPendingOpens();
    }

    private void HandleWorkspaceMessage(WebView2 panel, long generation, string source, string json)
    {
        if (!PanelCanOpen() || json.Length > 6 * PanelFilePolicy.MaxBytes + 128) return;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var msg = doc.RootElement;
            if (msg.ValueKind != JsonValueKind.Object) return;
            string? action = Field(msg, "action");
            if (action == "exportOpenSSH" && Shape(msg, "action", "text") && Field(msg, "text") is string text
                && text.StartsWith("# HopHarbor OpenSSH interchange", StringComparison.Ordinal) && !text.Contains('\0')
                && Encoding.UTF8.GetByteCount(text) <= PanelFilePolicy.MaxBytes)
                ExportConfiguration(panel, generation, source, Encoding.UTF8.GetBytes(text), openSsh: true);
            if (action == "openTerminal" && terminalLayout != null && Shape(msg, "action", "serverId")
                && Field(msg, "serverId") is string id && ServerId(id))
            {
                if (terminalReady && terminalVerified) _ = OpenTerminalAsync(id);
                else if (pendingOpens.Count < 8) pendingOpens.Enqueue(id);
            }
            if (action != "terminalLayout" || !msg.TryGetProperty("visible", out var vis)) return;
            if (vis.ValueKind == JsonValueKind.False && Shape(msg, "action", "visible")) { HideTerminal(); return; }
            if (vis.ValueKind != JsonValueKind.True || !Shape(msg, "action", "visible", "x", "y", "width", "height", "theme")
                || Field(msg, "theme") is not ("dark" or "light")) return;
            int x = msg.GetProperty("x").GetInt32(), y = msg.GetProperty("y").GetInt32();
            int w = msg.GetProperty("width").GetInt32(), h = msg.GetProperty("height").GetInt32();
            if (x is < -16384 or > 16384 || y is < -16384 or > 16384 || w is < 1 or > 16384 || h is < 1 or > 16384) return;
            bool first = terminalLayout == null;
            terminalLayout = new Rectangle(x, y, w, h);
            terminalTheme = Field(msg, "theme")!;
            if (first) _ = LayoutTerminalAsync();
            else PlaceTerminal();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException) { }
    }

    private async Task CreateTerminalAsync()
    {
        var view = new WebView2 { Visible = false, DefaultBackgroundColor = BackColor };
        terminalView = view;
        Controls.Add(view);
        try
        {
            var env = browser!.CoreWebView2.Environment;
            var options = env.CreateCoreWebView2ControllerOptions();
            options.ProfileName = "HopHarborTerminal";
            options.IsInPrivateModeEnabled = true;
            await view.EnsureCoreWebView2Async(env, options);
            if (view != terminalView) return;
            var core = view.CoreWebView2;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreBrowserAcceleratorKeysEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            view.KeyDown += (_, key) =>
            {
                if (key.Modifiers != (Keys.Control | Keys.Shift) || key.KeyCode is not (Keys.C or Keys.V)
                    || !TerminalInteractive || !view.ContainsFocus) return;
                key.Handled = key.SuppressKeyPress = true;
                string command = key.KeyCode == Keys.C ? "Copy" : "Paste";
                // Leave the synchronous accelerator callback first. Chromium
                // dispatches its normal clipboard event in this focused view.
                BeginInvoke(new Action(async () =>
                {
                    if (view != terminalView || !TerminalInteractive || !view.ContainsFocus || terminalSleeping) return;
                    try
                    {
                        await core.CallDevToolsProtocolMethodAsync("Input.dispatchKeyEvent",
                            JsonSerializer.Serialize(new { type = "rawKeyDown", commands = new[] { command } }));
                    }
                    catch (Exception) { }
                }));
            };
            core.Settings.IsSwipeNavigationEnabled = false;
            core.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
            core.NewWindowRequested += (_, e) => e.Handled = true;
            core.DownloadStarting += (_, e) => e.Cancel = true;
            core.FrameNavigationStarting += (_, e) => e.Cancel = true;
            core.FrameCreated += (_, _) =>
            {
                core.Settings.IsWebMessageEnabled = false;
                BeginInvoke(new Action(() => { if (view == terminalView) CloseTerminalView(); }));
            };
            core.ProcessFailed += (_, _) => BeginInvoke(new Action(() => { if (view == terminalView) CloseTerminalView(); }));
            bool firstNavigation = true;
            core.NavigationStarting += (_, e) =>
            {
                e.Cancel = !firstNavigation || e.IsRedirected || e.Uri != TerminalPage;
                firstNavigation = false;
            };
            core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
            core.WebResourceRequested += (_, e) =>
            {
                string uri = e.Request.Uri;
                if (e.Request.Method == "GET" && uri.StartsWith(TerminalOrigin, StringComparison.Ordinal))
                {
                    string name = uri[TerminalOrigin.Length..];
                    if (TerminalAssets.Contains(name))
                    {
                        byte[] bytes;
                        try { bytes = File.ReadAllBytes(Path.Combine(app, "packaging", "terminal", name)); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            e.Response = env.CreateWebResourceResponse(null, 404, "Unavailable", "");
                            return;
                        }
                        string mime = Path.GetExtension(name) switch { ".js" => "application/javascript", ".css" => "text/css", _ => "text/html" };
                        e.Response = env.CreateWebResourceResponse(new MemoryStream(bytes), 200, "OK",
                            "Content-Type: " + mime + "; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff");
                        return;
                    }
                }
                e.Response = env.CreateWebResourceResponse(null, 403, "Blocked", "");
            };
            core.WebMessageReceived += (_, e) =>
            {
                if (view == terminalView && core.Settings.IsWebMessageEnabled && e.Source == TerminalPage && core.Source == TerminalPage)
                    HandleTerminalMessage(e.WebMessageAsJson);
            };
            await core.AddScriptToExecuteOnDocumentCreatedAsync(TerminalAdapter);
            if (view == terminalView) core.Navigate(TerminalPage);
        }
        catch (Exception) { if (view == terminalView) CloseTerminalView(); }
    }

    // Keep the exact offline UI and route its existing bridge through WebView2.
    // Acknowledge output after xterm consumes it to bound each worker's backlog.
    private const string TerminalAdapter = """
        if (location.href === 'https://terminal.hopharbor.invalid/index.html' && window === top) {
          window.HopHarborTerminalPlatform = 'win32';
          const bridge = window.chrome.webview;
          window.webkit = {messageHandlers:{terminal:{postMessage:m => bridge.postMessage(m)}}};
          let pending = Promise.resolve();
          bridge.addEventListener('message', ({data}) => {
            pending = pending.then(async () => {
              await window.hopTerminal.receive(data.event);
              if (data.ack) bridge.postMessage({action:'ack', ack:data.ack});
            }).catch(() => {});
          });
        }
        """;

    private void PostTerminal(object value, string? ack = null)
    {
        if (terminalReady && terminalView?.CoreWebView2 is { } core && core.Source == TerminalPage)
            core.PostWebMessageAsJson(JsonSerializer.Serialize(new { @event = value, ack }));
    }

    private async Task PanelScriptAsync(string script)
    {
        if (!PanelCanOpen()) return;
        try { await browser!.CoreWebView2.ExecuteScriptAsync(script); }
        catch (Exception) { }
    }

    private void PublishCount() => _ = PanelScriptAsync("window.hopTerminalPanel?.count(" + tabs.Count + ")");
}
