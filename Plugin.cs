using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Globalization;
using Jellyfin.Plugin.Petrify.Configuration;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Common.Plugins;
using MediaBrowser.Model.Plugins;
using MediaBrowser.Model.Serialization;

namespace Jellyfin.Plugin.Petrify;

public class Plugin : BasePlugin<PluginConfiguration>, IHasWebPages
{
    public override string Name => "Petrify";
    public override Guid Id => Guid.Parse("a8c9038d-19df-4122-a9bd-831e3d09e8f4");
    public override string Description => "Runs the Petrify network relay for device discovery, playback handoff, synchronized parties and Jellyfin media proxying.";

    public static Plugin? Instance { get; private set; }
    private static Process? _nodeProcess;

    public Plugin(IApplicationPaths applicationPaths, IXmlSerializer xmlSerializer)
        : base(applicationPaths, xmlSerializer)
    {
        Instance = this;
        StartNodeRelay();
    }

    private void StartNodeRelay()
    {
        try
        {
            Configuration.Validate();
            var dataDir = DataFolderPath;
            Directory.CreateDirectory(dataDir);

            string nodePath = Path.Combine(dataDir, "node");
            string scriptPath = Path.Combine(dataDir, "server.mjs");

            // Stop a previous relay first: Linux refuses to overwrite a running executable.
            if (_nodeProcess != null && !_nodeProcess.HasExited)
            {
                try { _nodeProcess.Kill(true); _nodeProcess.WaitForExit(5000); } catch { }
            }

            // Always force-overwrite extracted embedded resources on startup
            ExtractEmbeddedResource("Jellyfin.Plugin.Petrify.Resources.node.gz", nodePath, gzip: true);
            const string relayResourcePrefix = "Jellyfin.Plugin.Petrify.Resources.";
            foreach (var resourceName in Assembly.GetExecutingAssembly().GetManifestResourceNames())
            {
                if (!resourceName.StartsWith(relayResourcePrefix, StringComparison.Ordinal) ||
                    !resourceName.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase))
                    continue;

                var fileName = resourceName[relayResourcePrefix.Length..];
                if (Path.GetFileName(fileName) != fileName)
                    continue;

                ExtractEmbeddedResource(resourceName, Path.Combine(dataDir, fileName));
            }
            const string websocketResourcePrefix = "Jellyfin.Plugin.Petrify.Resources.node_modules/ws/";
            var websocketDirectory = Path.Combine(dataDir, "node_modules", "ws");
            foreach (var resourceName in Assembly.GetExecutingAssembly().GetManifestResourceNames())
            {
                if (!resourceName.StartsWith(websocketResourcePrefix, StringComparison.Ordinal))
                    continue;

                var relativePath = resourceName[websocketResourcePrefix.Length..]
                    .Replace('/', Path.DirectorySeparatorChar);
                var destinationPath = Path.GetFullPath(Path.Combine(websocketDirectory, relativePath));
                var websocketRoot = Path.GetFullPath(websocketDirectory) + Path.DirectorySeparatorChar;
                if (!destinationPath.StartsWith(websocketRoot, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Invalid embedded WebSocket resource path.");
                ExtractEmbeddedResource(resourceName, destinationPath);
            }
            // The guest party web page is served by the relay from next to server.mjs.
            ExtractEmbeddedResource("Jellyfin.Plugin.Petrify.Resources.party-guest.html", Path.Combine(dataDir, "party-guest.html"));

            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                File.SetUnixFileMode(nodePath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = nodePath,
                WorkingDirectory = dataDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            startInfo.ArgumentList.Add(scriptPath);
            startInfo.Environment["PETRIFY_PORT"] = Configuration.ServerPort.Trim();
            startInfo.Environment["PETRIFY_DISCOVERY_PORT"] = Configuration.DiscoveryPort.Trim();
            startInfo.Environment["PETRIFY_LOCAL_JELLYFIN"] = string.Join(",",
                Configuration.LocalJellyfin.Split(',').Select(address => address.Trim().TrimEnd('/')));
            startInfo.Environment["PETRIFY_PARTY_LEAD_MS"] = Configuration.PartyLeadMs.ToString(CultureInfo.InvariantCulture);
            startInfo.Environment["PETRIFY_PARTY_TRACK_LEAD_MS"] = Configuration.PartyTrackLeadMs.ToString(CultureInfo.InvariantCulture);

            _nodeProcess = new Process { StartInfo = startInfo };
            // The output pipes must be drained, otherwise node blocks once they fill up and the relay freezes.
            _nodeProcess.OutputDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine($"[Petrify] {e.Data}"); };
            _nodeProcess.ErrorDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine($"[Petrify Error] {e.Data}"); };
            _nodeProcess.Start();
            _nodeProcess.BeginOutputReadLine();
            _nodeProcess.BeginErrorReadLine();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Petrify Plugin Error] {ex.Message}");
        }
    }

    public override void UpdateConfiguration(BasePluginConfiguration configuration)
    {
        if (configuration is not PluginConfiguration settings)
            throw new ArgumentException("Invalid Petrify configuration.", nameof(configuration));
        settings.Validate();
        base.UpdateConfiguration(configuration);
    }

    private void ExtractEmbeddedResource(string resourceName, string outputPath, bool gzip = false)
    {
        var assembly = Assembly.GetExecutingAssembly();
        using var stream = assembly.GetManifestResourceStream(resourceName);
        if (stream == null) return;

        var parentDir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        using var fileStream = File.Create(outputPath);
        if (gzip)
        {
            using var unzip = new GZipStream(stream, CompressionMode.Decompress);
            unzip.CopyTo(fileStream);
        }
        else
        {
            stream.CopyTo(fileStream);
        }
    }

    public IEnumerable<PluginPageInfo> GetPages()
    {
        return new[]
        {
            new PluginPageInfo
            {
                Name = "Petrify",
                EmbeddedResourcePath = GetType().Namespace + ".Configuration.configPage.html"
            }
        };
    }
}
