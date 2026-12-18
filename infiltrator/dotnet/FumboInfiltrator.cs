using System;
using System.Diagnostics;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

// Fumbo Infiltrator (.NET guidance + basic hook).
// Authorized use only: test applications you own or may test.
// Reports sink events to your Fumbo OAST URL so blind SQLi, command
// injection and file access become visible out-of-band.
//
// Honest status: guidance and source only. The build sandbox has no
// .NET SDK, so this is NOT compile-tested here. Deeper hooking
// options in your own test app:
//   - DiagnosticListener / EventSource for SqlClient and HttpClient
//   - Harmony (free, NuGet) to patch Process.Start and File methods
//   - A startup hook: DOTNET_STARTUP_HOOKS=FumboInfiltrator.dll
// Call Report(...) from those hooks, or directly in test code.
namespace Fumbo.Infiltrator
{
    public static class FumboInfiltrator
    {
        private static readonly HttpClient Client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(3)
        };

        // Set from environment: FUMBO_OAST_URL=http://127.0.0.1:18080/TOKEN/infiltrator
        public static string OastUrl { get; set; } =
            Environment.GetEnvironmentVariable("FUMBO_OAST_URL") ?? "";

        public static void Report(string eventName, string detail)
        {
            if (string.IsNullOrEmpty(OastUrl)) return;
            var safe = detail ?? "";
            if (safe.Length > 300) safe = safe.Substring(0, 300);
            var stack = new StackTrace(1, false).ToString();
            if (stack.Length > 500) stack = stack.Substring(0, 500);
            var json = "{\"event\":\"" + Escape(eventName) +
                       "\",\"detail\":\"" + Escape(safe) +
                       "\",\"stack\":\"" + Escape(stack) + "\"}";
            // Fire and forget: OAST failure must never break the app.
            Task.Run(async () =>
            {
                try
                {
                    using (var content = new StringContent(json, Encoding.UTF8, "application/json"))
                    {
                        await Client.PostAsync(OastUrl, content).ConfigureAwait(false);
                    }
                }
                catch
                {
                    // ignored on purpose
                }
            });
        }

        public static void OnSql(string sql) => Report("sql-execution", sql);
        public static void OnCommand(string command) => Report("command-execution", command);
        public static void OnFileAccess(string path) => Report("file-access", path);

        private static string Escape(string value) =>
            value.Replace("\\", "\\\\").Replace("\"", "\\\"")
                 .Replace("\n", "\\n").Replace("\r", "\\r");
    }
}
