using System;
using System.Diagnostics;
using System.IO;
using Tizen.Applications;
using Tizen.NUI;
using Tizen.NUI.BaseComponents;

namespace WireGuardTizen
{
    /// <summary>
    /// Minimaler Tizen-.NET-Wrapper (analog zu tailscale/tailscale-tizen):
    /// Startet das gebündelte Userspace-WireGuard-Go-Binary als Subprozess
    /// und zeigt eine kompakte Status-/Setup-Anzeige.
    ///
    /// TODO (auf echtem TV prüfen):
    /// 1. Executable-Berechtigung (chmod +x) im TV-Dateisystem beim ersten Start testen.
    /// 2. Optional die HTML-UI aus tizen-web/ direkt in Tizen.NUI.WebView laden,
    ///    sobald das TV-Target (Tizen 5 vs. Tizen 6/7/8) feststeht.
    /// 3. Verhalten beim App-Wechsel / Hintergrund testen (ggf. Tizen ServiceApp).
    /// </summary>
    public class Program : NUIApplication
    {
        private Process _daemonProcess;

        protected override void OnCreate()
        {
            base.OnCreate();
            StartDaemon();
            BuildMinimalUI();
        }

        private void StartDaemon()
        {
            try
            {
                string resDir = Application.Current.DirectoryInfo.SharedResource;
                string dataDir = Application.Current.DirectoryInfo.Data;
                string binaryPath = Path.Combine(resDir, "wg-tizen-daemon");

                if (!File.Exists(binaryPath))
                {
                    Tizen.Log.Error("WG_TIZEN", $"Daemon-Binary fehlt: {binaryPath}");
                    return;
                }

                // Sicherheitshalber Ausführungsrechte setzen (auf manchen Tizen-Builds nötig)
                try
                {
                    Process.Start("/bin/chmod", $"+x \"{binaryPath}\"")?.WaitForExit(3000);
                }
                catch { }

                var psi = new ProcessStartInfo
                {
                    FileName = binaryPath,
                    Arguments = $"-data-dir \"{dataDir}\" -listen :8787 -http-proxy 127.0.0.1:8080 -socks-proxy 127.0.0.1:1080",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };

                _daemonProcess = Process.Start(psi);
                Tizen.Log.Info("WG_TIZEN", "Userspace-WireGuard-Daemon gestartet.");
            }
            catch (Exception ex)
            {
                Tizen.Log.Error("WG_TIZEN", $"Daemon-Start fehlgeschlagen: {ex}");
            }
        }

        private void BuildMinimalUI()
        {
            Window window = Window.Instance;
            window.BackgroundColor = new Color(0.03f, 0.04f, 0.06f, 1.0f);

            var label = new TextLabel
            {
                Text = "WireGuard TV Daemon aktiv\nHandy-Setup: http://<TV-IP>:8787/setup\nHTTP-Proxy: 127.0.0.1:8080 | SOCKS5: 127.0.0.1:1080",
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                MultiLine = true,
                PointSize = 26,
                TextColor = Color.White,
                WidthResizePolicy = ResizePolicyType.FillToParent,
                HeightResizePolicy = ResizePolicyType.FillToParent
            };

            window.Add(label);
            window.KeyEvent += (s, e) =>
            {
                if (e.Key.State == Key.StateType.Down && e.Key.KeyPressedName == "XF86Back")
                {
                    Exit();
                }
            };
        }

        protected override void OnTerminate()
        {
            try
            {
                if (_daemonProcess != null && !_daemonProcess.HasExited)
                {
                    _daemonProcess.Kill();
                    _daemonProcess.Dispose();
                }
            }
            catch { }
            base.OnTerminate();
        }

        static void Main(string[] args)
        {
            var app = new Program();
            app.Run(args);
        }
    }
}
