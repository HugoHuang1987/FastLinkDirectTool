using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using FastLinkDirectTool.Modes;
using Microsoft.Win32;

namespace FastLinkDirectTool.Tests
{
    // No form, system event subscriptions, adapter discovery, real user profile,
    // listener, network commands or probing. Only fake samples + temporary files.
    internal static class DualObservationTests
    {
        private static void Assert(bool value, string reason)
        {
            if (!value) throw new InvalidOperationException(reason);
        }
        private static bool Inline(WaitCallback callback) { callback(null); return true; }
        private static void Lifecycle()
        {
            var rows = new List<Dictionary<string, object>>();
            var now = new DateTime(2026, 12, 16, 0, 0, 0, DateTimeKind.Utc);
            int samples = 0;
            var observer = new DualObservation(v =>
            {
                samples++;
                bool first = samples == 1;
                return new DualObservation.Sample
                {
                    NetworkHash = first ? "oldNet" : "newNet", ProfileHash = first ? "old" : "new",
                    ProfileRead = "read", SavedRequestHash = first ? "old" : "new",
                    CorporateUp = first, InternetUp = true, CpuMs = 100 + samples, PrivateBytes = 4096, Threads = 12
                };
            }, rows.Add, () => now, Inline);
            var idle = new DualObservation.View { Mode = 3, State = "Idle", Minimized = true, Paused = true,
                Corporate = 50, Internet = 1, CorporateId = "SECRET-CORP-ID", InternetId = "SECRET-NET-ID" };
            observer.Record(idle, "opened", "runtime");
            Assert(rows.Count == 1 && rows[0]["saved_matches_applied"] == null && rows[0]["probe_success"] == null,
                "idle was treated as verified");
            Assert((int)rows[0]["rule_count"] == 51 && (int)rows[0]["threads"] == 12, "missing counts");
            now = now.AddSeconds(59);
            for (int i = 0; i < 500; i++) observer.Tick(idle);
            Assert(rows.Count == 1 && samples == 1, "idle polling too frequent");
            now = now.AddSeconds(1); observer.Tick(idle);
            var change = rows.Last();
            Assert(samples == 2 && (bool)change["network_changed"] && (bool)change["profile_changed"] &&
                (bool)change["before_corporate_up"] && !(bool)change["corporate_up"] && (string)change["source"] == "unknown",
                "paused monitor missed change or guessed who made it");
            for (int i = 0; i < 100; i++) observer.AddressSignal();
            observer.Tick(idle);
            Assert(samples == 2, "notification burst bypassed sample rate limit");
            now = now.AddSeconds(10); observer.Tick(idle); observer.Tick(idle);
            Assert(samples == 3 && rows.Last()["address_signal_utc"] != null && !(bool)rows.Last()["network_changed"],
                "notifications should coalesce, never imply a change");
            observer.Signal("lock"); observer.Signal("unlock"); observer.Signal("power_suspend"); observer.Signal("power_resume");
            Assert(rows.Count(r => (string)r["source"] == "system") == 4, "session/power history missing");
            observer.Record(idle, "action", "launch", "start");
            var live = new DualObservation.View { Mode = 3, State = "Running", Running = true, Armed = true,
                DnsRunning = true, Generation = 7, AppliedHash = "old", CheckKind = "validate",
                CheckOutcome = "deferred", CheckUtc = now, LastCapture = DualObservation.Captured.From(
                    new NetworkSnapshot { TunnelActive = true, TunnelOwnsDefaultRoute = null, ExternalDefaultPreferred = false }, "before_probe") };
            observer.Record(live, "result", "runtime", "start", "ok", true);
            Assert((bool)rows.Last()["probe_success"] && (string)rows.Last()["last_action_source"] == "launch", "launch attribution");
            now = now.AddSeconds(10); observer.Tick(live);
            Assert((bool)rows.Last()["tunnel_active"] && rows.Last()["tunnel_default"] == null &&
                !(bool)rows.Last()["external_default_preferred"] && (string)rows.Last()["capture_phase"] == "before_probe",
                "snapshot assumed unverified egress");
            Assert(!(bool)rows.Last()["saved_matches_applied"] && rows.Last()["probe_success"] == null &&
                (string)rows.Last()["check_outcome"] == "deferred", "probe reused or drift hidden");
            var paused = new DualObservation.View { Mode = 3, State = "InternetProtected", Running = false, Paused = true,
                Failure = new DualRuntimeFailure(now, 7, "validate_capture", "worker_timeout:send", "SECRET-content", false) };
            observer.Tick(paused);
            Assert((string)rows.Last()["event"] == "state" && (string)rows.Last()["last_failure_code"] == "worker_timeout:send" &&
                rows.Last()["applied_hash"] == null, "failure evidence missing");
            observer.Record(new DualObservation.View { State = "SECRET-state",
                Failure = new DualRuntimeFailure(now, 7, "SECRET-stage", "worker_SECRET", "SECRET-details", false) },
                "action", "SECRET-source", "SECRET-raw");
            observer.Close(paused);
            var count = rows.Count;
            observer.Tick(idle); observer.Signal("lock"); observer.Dispose();
            Assert(rows.Count == count && (string)rows.Last()["event"] == "closed", "emission after close");
            Assert(!new JavaScriptSerializer().Serialize(rows).Contains("SECRET"), "unexpected raw metadata");
            Assert(rows.Select(r => r["session_id"]).Distinct().Count() == 1, "identity drift");
        }

        private static void ShutdownHistory()
        {
            var rows = new List<Dictionary<string, object>>();
            var view = new DualObservation.View { Mode = 3, State = "Running", Generation = 41, Running = true };
            var now = new DateTime(2026, 12, 17, 2, 0, 0, DateTimeKind.Utc);
            int samples = 0;
            var monitor = new DualObservation(v => { samples++; return new DualObservation.Sample(); }, rows.Add, () => now, Inline);
            monitor.Record(view, "opened", "runtime");
            monitor.Record(view, "action", "ui", "exit");
            // Exercise the actual callbacks with fake arguments, no SystemEvents subscriptions.
            var logoff = new SessionEndingEventArgs(SessionEndReasons.Logoff) { Cancel = true };
            var shutdown = new SessionEndingEventArgs(SessionEndReasons.SystemShutdown);
            monitor.OnSessionEnding(null, logoff);
            monitor.OnSessionEnded(null, new SessionEndedEventArgs(SessionEndReasons.Logoff));
            monitor.OnSessionEnding(null, shutdown);
            monitor.Signal("windows_close_requested");
            monitor.OnSessionEnded(null, new SessionEndedEventArgs(SessionEndReasons.SystemShutdown));
            Assert(logoff.Cancel && !shutdown.Cancel, "observer changed Windows cancellation");
            var events = new[] { "session_ending_logoff", "session_ended_logoff", "session_ending_shutdown",
                "windows_close_requested", "session_ended_shutdown" };
            Assert(rows.Count == 2 + events.Length, "missing Windows notifications");
            for (int i = 0; i < events.Length; i++)
            {
                var row = rows[i + 2];
                Assert((string)row["event"] == events[i] && (string)row["source"] == "system" &&
                    (string)row["last_system_event"] == events[i] && (string)row["last_system_utc"] == now.ToString("o"),
                    "wrong Windows event or attribution");
            }
            var stages = new[] { "begin", "journal", "nrpt_removed", "nrpt_verified", "listener_checked",
                "listener_stopped", "routes_removed", "routes_verified", "metrics_restored", "priority_kept", "finished", "interrupted" };
            foreach (string stage in stages)
            {
                now = now.AddSeconds(1);
                monitor.CleanupProgress(stage, 42);
                var row = rows.Last();
                Assert((string)row["event"] == "cleanup_progress" && (string)row["source"] == "runtime" &&
                    (string)row["cleanup_stage"] == stage && (string)row["cleanup_utc"] == now.ToString("o") &&
                    (long)row["cleanup_generation"] == 42 && (long)row["generation"] == 41 &&
                    (string)row["state"] == "Running" && (string)row["last_action"] == "exit" &&
                    (string)row["last_system_event"] == "session_ended_shutdown", "cleanup improperly changed the UI snapshot");
            }
            int count = rows.Count;
            foreach (string invalid in new[] { null, "", "unknown", "SECRET", "begin journal", "session_ending_shutdown SECRET",
                "cleanup_progress", "action", "begin\nSECRET", "SECRET" + new string('x', 1024) })
            {
                monitor.CleanupProgress(invalid, 99);
                monitor.Signal(invalid);
            }
            Assert(rows.Count == count && samples == 1, "invalid signal or extra sample");
            monitor.Signal("lock");
            now = now.AddMinutes(1);
            monitor.Tick(view);
            var heartbeat = rows.Last();
            Assert(samples == 2 && (string)heartbeat["event"] == "heartbeat" &&
                (string)heartbeat["cleanup_stage"] == "interrupted" && (long)heartbeat["cleanup_generation"] == 42 &&
                (string)heartbeat["last_system_event"] == "session_ended_shutdown" &&
                !(bool)heartbeat["watching_session_ending"] && !(bool)heartbeat["watching_session_ended"],
                "stale or false shutdown evidence");
            Assert(!new JavaScriptSerializer().Serialize(rows).Contains("SECRET"), "unsafe shutdown metadata");
            monitor.Dispose();
            count = rows.Count;
            monitor.OnSessionEnding(null, shutdown);
            monitor.OnSessionEnded(null, new SessionEndedEventArgs(SessionEndReasons.SystemShutdown));
            monitor.Signal("windows_close_requested");
            monitor.CleanupProgress("finished", 42);
            Assert(rows.Count == count, "post-disposal callback");
        }

        private static void DeferredShutdownEvidence()
        {
            var rows = new List<Dictionary<string, object>>();
            var view = new DualObservation.View { Mode = 3, State = "Running", Generation = 7 };
            var now = new DateTime(2026, 12, 17, 3, 0, 0, DateTimeKind.Utc);
            int queued = 0, samples = 0;
            WaitCallback held = null;
            using (var monitor = new DualObservation(v => { samples++; return new DualObservation.Sample(); },
                rows.Add, () => now, cb => { queued++; held = cb; return true; }))
            {
                monitor.Record(view, "opened", "runtime");
                held(null);
                monitor.CleanupProgress("begin", 8);
                var first = now;
                now = now.AddSeconds(1);
                monitor.Signal("session_ending_shutdown");
                now = now.AddSeconds(1);
                monitor.Signal("windows_close_requested");
                var systemUtc = now;
                now = now.AddSeconds(1);
                monitor.CleanupProgress("journal", 8);
                now = now.AddSeconds(1);
                monitor.CleanupProgress("nrpt_verified", 9);
                var progressUtc = now;
                Assert(queued == 2 && rows.Count == 1 && samples == 1, "shutdown queued a backlog");
                held(null);
                Assert((string)rows.Last()["cleanup_stage"] == "begin" && (long)rows.Last()["cleanup_generation"] == 8 &&
                    (string)rows.Last()["cleanup_utc"] == first.ToString("o") && !rows.Last().ContainsKey("last_system_event"),
                    "late callback mixed evidence from different events");
                now = now.AddMinutes(1);
                monitor.Tick(view);
                held(null);
                var row = rows.Last();
                Assert((long)row["dropped_total"] == 4 && (string)row["event"] == "heartbeat" &&
                    (string)row["last_system_event"] == "windows_close_requested" && (string)row["last_system_utc"] == systemUtc.ToString("o") &&
                    (string)row["cleanup_stage"] == "nrpt_verified" && (string)row["cleanup_utc"] == progressUtc.ToString("o") &&
                    (long)row["cleanup_generation"] == 9 && (long)row["generation"] == 7 && samples == 2,
                    "lost, mixed or retimed shutdown evidence after blocked writer");
            }
        }

        private static void SupersededCleanup()
        {
            // Simulate a callback overtaken during clock capture, deterministically.
            var rows = new List<Dictionary<string, object>>();
            var view = new DualObservation.View { State = "Running", Generation = 4 };
            var now = new DateTime(2026, 12, 17, 4, 0, 0, DateTimeKind.Utc);
            Action overtake = null;
            using (var monitor = new DualObservation(v => new DualObservation.Sample(), rows.Add,
                () => { var next = overtake; overtake = null; if (next != null) next(); return now; }, Inline))
            {
                monitor.Record(view, "opened", "runtime");
                overtake = () => monitor.CleanupProgress("finished", 6);
                monitor.CleanupProgress("begin", 5);
                monitor.Record(view, "result", "runtime", "cleanup", "ok");
                Assert(rows.Count == 3 && (long)rows.Last()["dropped_total"] == 1 &&
                    (long)rows.Last()["cleanup_generation"] == 6 && (string)rows.Last()["cleanup_stage"] == "finished",
                    "a delayed callback overwrote newer progress");
            }
        }

        private static void Bounded()
        {
            var rows = new List<Dictionary<string, object>>();
            var view = new DualObservation.View { Mode = 3, State = "Idle" };
            WaitCallback held = null;
            int submitted = 0;
            var monitor = new DualObservation(v => new DualObservation.Sample(), rows.Add, () => DateTime.UtcNow,
                cb => { submitted++; held = cb; return true; });
            monitor.Record(view, "opened", "runtime");
            for (int i = 0; i < 10000; i++) monitor.Record(view, "action", "ui", "save");
            monitor.Record(view, "result", "runtime", "save", "ok");
            Assert(submitted == 1 && rows.Count == 0, "queued a backlog");
            held(null); monitor.Signal("lock"); held(null);
            Assert((long)rows.Last()["dropped_total"] == 10001 && (string)rows.Last()["last_result_action"] == "save",
                "dropped count or action metadata lost");
            monitor.Dispose();
            bool block = true;
            using (var entered = new ManualResetEvent(false))
            using (var release = new ManualResetEvent(false))
            using (var done = new ManualResetEvent(false))
            using (var asyncMonitor = new DualObservation(v => new DualObservation.Sample(), row =>
            {
                if (block) { entered.Set(); release.WaitOne(5000); }
                rows.Add(row);
            }, () => DateTime.UtcNow, cb => ThreadPool.QueueUserWorkItem(_ => { cb(null); done.Set(); })))
            {
                asyncMonitor.Record(view, "opened", "runtime");
                Assert(entered.WaitOne(3000), "blocked sink not entered");
                var elapsed = Stopwatch.StartNew();
                try { for (int i = 0; i < 1000; i++) asyncMonitor.Record(view, "action", "ui", "stop"); }
                finally { release.Set(); }
                Assert(elapsed.ElapsedMilliseconds < 1000, "UI blocked on sink");
                Assert(done.WaitOne(3000), "blocked writer did not recover");
                done.Reset(); block = false; asyncMonitor.Signal("unlock");
                Assert(done.WaitOne(3000) && (long)rows.Last()["dropped_total"] == 1000, "concurrent drop mismatch");
            }
            int attempts = 0;
            using (var failed = new DualObservation(v => { throw new IOException(); },
                row => { if (attempts == 2) throw new IOException(); rows.Add(row); }, () => DateTime.UtcNow,
                cb => ++attempts != 1 && Inline(cb)))
            {
                failed.Record(view, "opened", "runtime");
                failed.Record(view, "opened", "runtime");
                failed.Record(view, "opened", "runtime");
                Assert((long)rows.Last()["dropped_total"] == 2 && rows.Last()["cpu_ms"] == null &&
                    rows.Last()["corporate_up"] == null, "unknown sample or submission failure masked");
            }
        }

        private static void Files()
        {
            string root = Path.GetDirectoryName(typeof(DualObservationTests).Assembly.Location);
            string path = Path.Combine(root, "observation-test-" + Guid.NewGuid().ToString("N"));
            string profilePath = path + ".json";
            var profile = new DualModeProfile { Mode = WorkMode.WifiCorporateWiredInternet };
            for (int i = 0; i < 51; i++) profile.Rules.Add(new ModeRule { Target = RuleTarget.Corporate, Pattern = i + ".invalid" });
            string applied = DualObservation.RequestHash(profile.ToRequest());
            var json = new JavaScriptSerializer();
            File.WriteAllText(profilePath, json.Serialize(profile), Encoding.UTF8);
            var read = new DualObservation.Sample();
            DualObservation.ReadProfile(read, profilePath);
            Assert(read.SavedRequestHash == applied && applied != null, "identical profile");
            profile.Rules[50].Target = RuleTarget.Internet;
            profilePath = path + "-edited.json";
            File.WriteAllText(profilePath, json.Serialize(profile));
            read = new DualObservation.Sample(); DualObservation.ReadProfile(read, profilePath);
            Assert(read.SavedRequestHash != applied && read.SavedRequestHash != null, "same count rule drift missed");
            profilePath = path + "-broken.json";
            File.WriteAllText(profilePath, "{broken");
            read = new DualObservation.Sample(); DualObservation.ReadProfile(read, profilePath);
            Assert(read.SavedRequestHash == null && read.ProfileRead == "unparsed", "malformed profile");
            profilePath = path + "-large.json";
            using (var file = File.OpenWrite(profilePath)) file.SetLength(1024 * 1024 + 1);
            read = new DualObservation.Sample(); DualObservation.ReadProfile(read, profilePath);
            Assert(read.ProfileRead == "oversize" && read.ProfileHash == null, "unbounded profile");
            // Simulate another reader opening without share-write. A locked
            // sink loses this event, and a later event reports the omission.
            string locked = path + "-locked.jsonl";
            using (var monitor = new DualObservation(v => new DualObservation.Sample(),
                row => DualObservation.Append(locked, row, 16384), () => DateTime.UtcNow, Inline))
            {
                var view = new DualObservation.View { State = "Idle" };
                using (var file = File.Open(locked, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                {
                    monitor.Record(view, "action", "ui", "save");
                    Assert(file.Length == 0, "overwrote locked file");
                }
                Assert(SpinWait.SpinUntil(() =>
                {
                    monitor.Record(view, "result", "runtime", "save", "ok");
                    return new FileInfo(locked).Length > 0;
                }, 1000), "sink failed to recover after unlock");
                var recovered = json.Deserialize<Dictionary<string, object>>(File.ReadAllLines(locked).Single());
                Assert(Convert.ToInt32(recovered["dropped_total"]) >= 1, "locked sink loss not counted");
            }
            int written = 0, seq = 0;
            // Multiple real rotations. On a Windows scanner sharing violation
            // only, send a fresh event (no replays or retries in production).
            for (; written < 20 && seq < 40; seq++)
            {
                try
                {
                    DualObservation.Append(path, new Dictionary<string, object> { { "seq", seq } }, 64);
                    written++;
                }
                catch (IOException error)
                {
                    if ((error.HResult & 65535) != 32) throw;
                    Thread.Sleep(20);
                }
            }
            Assert(written == 20, "persistent writer failure");
            foreach (string name in new[] { path, path + ".old" })
            {
                Assert(new FileInfo(name).Length <= 64, "rotation size limit");
                foreach (string line in File.ReadAllLines(name)) Assert(json.DeserializeObject(line) != null, "malformed JSONL");
            }
            Assert(File.ReadAllLines(path).Last() == json.Serialize(new { seq = seq - 1 }), "did not retain newest record");
        }

        private static void Flows()
        {
            var flows = new DualPassiveFlows();
            flows.Remember("r", RuleTarget.Corporate, 8, 60, 0);
            flows.Remember("n", RuleTarget.Internet, 8, 60, 0);
            flows.Remember("skip", RuleTarget.Internet, 8, 0, 0);
            Assert(flows.Read(7, 1).Count == 0, "prior generation leaked");
            var targets = flows.Read(8, 1);
            var local = new Dictionary<string, RuleTarget> { { "wifi", RuleTarget.Corporate }, { "lan", RuleTarget.Internet } };
            Assert(targets.Count == 2, "zero TTL hint included");
            int[] counts = new int[4];
            DualPassiveFlows.Count(targets, local, counts, "r", "wifi");
            DualPassiveFlows.Count(targets, local, counts, "n", "lan");
            DualPassiveFlows.Count(targets, local, counts, "n", "wifi");
            DualPassiveFlows.Count(targets, local, counts, "n", "other");
            DualPassiveFlows.Count(targets, local, counts, "unrelated", "other");
            Assert(counts.All(x => x == 1), "incorrect source attribution");
            flows.Remember("n", RuleTarget.Corporate, 8, 60, 0);
            Assert(flows.Read(8, 1)["n"] == RuleTarget.Review, "ambiguous target accepted");
            Assert(flows.Read(8, 60 * Stopwatch.Frequency).Count == 0, "expired answers retained");
            for (int i=0;i<500;i++) flows.Remember("item"+i, RuleTarget.Internet, 8, 1, 0);
            Assert(flows.Read(8, 1).Count == 256, "unbounded hints");
        }

        public static int Main()
        {
            try { Lifecycle(); ShutdownHistory(); DeferredShutdownEvidence(); SupersededCleanup(); Bounded(); Files(); Flows(); }
            catch (Exception error)
            {
                Console.Error.WriteLine("DualObservation FAILED " + error.GetType().Name + " " + error.Message);
                return 1;
            }
            Console.WriteLine("DualObservation PASS lifecycle, shutdown signals, cleanup progress, attribution, pause/minimize, bounded writes, drops, drift, rotation, passive TCP");
            return 0;
        }
    }
}
