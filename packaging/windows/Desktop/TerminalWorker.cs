using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace HopHarbor.Desktop;

internal sealed class TerminalWorker
{
    private readonly Process process;
    private readonly Channel<string> input = Channel.CreateBounded<string>(32);
    private bool stopping;
    internal int? ExitCode { get; private set; }
    internal bool Authenticated { get; set; }
    internal string InputId { get; set; } = Guid.NewGuid().ToString("N");
    internal bool HasExited => stopping || process.HasExited;
    internal Task Stopped { get; private set; } = Task.CompletedTask;

    internal TerminalWorker(string app, string data, string server, bool loopbackOnly)
    {
        var start = new ProcessStartInfo(Path.Combine(app, "runtime", "python.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = app,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
        };
        foreach (string arg in new[] { "-B", Path.Combine(app, "windows_terminal.py"), data, server })
            start.ArgumentList.Add(arg);
        if (loopbackOnly) start.ArgumentList.Add("--loopback-only");
        process = Process.Start(start) ?? throw new IOException("Unable to start terminal.");
        // Diagnostics never reach the terminal or application logs.
        _ = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
        _ = WriteAsync();
    }

    internal Task<string?> ReadAsync() => process.StandardOutput.ReadLineAsync();

    internal void Send(object message)
    {
        if (!stopping && !input.Writer.TryWrite(JsonSerializer.Serialize(message))) Stop();
    }

    private async Task WriteAsync()
    {
        try
        {
            await foreach (string line in input.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                if (Volatile.Read(ref stopping)) break;
                await process.StandardInput.WriteLineAsync(line).ConfigureAwait(false);
                await process.StandardInput.FlushAsync().ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException) { }
        finally
        {
            try { process.StandardInput.Close(); } catch (Exception) { }
        }
    }

    internal void Stop()
    {
        if (stopping) return;
        Volatile.Write(ref stopping, true);
        input.Writer.TryComplete();
        Stopped = ReapAsync();
    }

    private async Task ReapAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                if (!process.HasExited) process.Kill();
                await process.WaitForExitAsync().ConfigureAwait(false);
            }
        }
        catch (InvalidOperationException) { }
        finally
        {
            if (process.HasExited) ExitCode = process.ExitCode;
            process.Dispose();
        }
    }
}
