using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace FastLinkDirectTool.Modes
{
    // Correlate recent verified A answers with existing TCP connections only.
    // A match does not identify a particular web site, user or application.
    // No metadata leaves this process apart from four aggregate counts.
    internal sealed class DualPassiveFlows
    {
        internal static readonly DualPassiveFlows Current = new DualPassiveFlows();
        private sealed class Hint
        {
            internal string Address;
            internal RuleTarget Role;
            internal long Generation, Start, Lifetime;
        }
        private readonly Hint[] recent = new Hint[256];
        private int cursor;
        internal void Remember(string address, RuleTarget role, long generation, uint ttl, long now)
        {
            if (ttl == 0 || string.IsNullOrEmpty(address)) return;
            var next = new Hint { Address = address, Role = role, Generation = generation, Start = now,
                Lifetime = Stopwatch.Frequency * (long)Math.Min(ttl, 60u) };
            Interlocked.Exchange(ref recent[Interlocked.Increment(ref cursor) & 255], next);
        }
        internal Dictionary<string, RuleTarget> Read(long generation, long now)
        {
            Dictionary<string, RuleTarget> result = new Dictionary<string, RuleTarget>(StringComparer.Ordinal);
            for (int i = 0; i < recent.Length; i++)
            {
                var h = Volatile.Read(ref recent[i]);
                if (h == null) continue;
                if (now - h.Start >= h.Lifetime)
                {
                    Interlocked.CompareExchange(ref recent[i], null, h);
                    continue;
                }
                if (h.Generation != generation || now < h.Start) continue;
                RuleTarget existing;
                result[h.Address] = result.TryGetValue(h.Address, out existing) && existing != h.Role
                    ? RuleTarget.Review : h.Role;
            }
            return result;
        }
        internal static void Count(Dictionary<string, RuleTarget> targets, Dictionary<string, RuleTarget> sources,
            int[] counts, string remote, string local)
        {
            RuleTarget expected, actual;
            if (!targets.TryGetValue(remote, out expected)) return;
            if (expected == RuleTarget.Review || !sources.TryGetValue(local, out actual) || actual == RuleTarget.Review)
                counts[3]++;
            else if (expected != actual) counts[2]++;
            else counts[expected == RuleTarget.Corporate ? 0 : 1]++;
        }
    }

    // Passive observer for the lifetime of the dual-mode window. No platform,
    // runtime/journal, sockets, UI objects, PowerShell, or recovery callbacks
    // are accessible to the worker. Measurements never change runtime gates.
    internal sealed class DualObservation : IDisposable
    {
        // Hand off a new, immutable-by-convention metadata snapshot on the UI
        // thread. IDs are ONLY used for matching local adapters, never logged.
        internal sealed class Captured
        {
            internal DateTime Utc;
            internal string Phase;
            internal bool Proxy, Tunnel, OtherDns, ExternalPreferred;
            internal bool? TunnelDefault;
            internal static Captured From(NetworkSnapshot value, string phase)
            {
                if (value == null) return null;
                return new Captured { Utc = DateTime.UtcNow, Phase = phase, Proxy = value.SystemProxyActive,
                    Tunnel = value.TunnelActive, TunnelDefault = value.TunnelOwnsDefaultRoute,
                    OtherDns = value.OtherDnsPolicyPresent, ExternalPreferred = value.ExternalDefaultPreferred };
            }
        }
        internal sealed class View
        {
            internal int Mode, Corporate, Internet, Review;
            internal long Generation;
            internal bool Running, Armed, DnsRunning, Busy, Paused, Minimized;
            internal string State, CorporateId, InternetId, AppliedHash;
            internal string CheckKind, CheckOutcome;
            internal Captured LastCapture;
            internal DateTime StateUtc = DateTime.UtcNow;
            internal DateTime? CheckUtc;
            internal DualRuntimeFailure Failure;

            internal bool ChangedFrom(View other)
            {
                return other == null || State != other.State || Mode != other.Mode || Running != other.Running ||
                    Armed != other.Armed || DnsRunning != other.DnsRunning || Generation != other.Generation ||
                    Paused != other.Paused || Minimized != other.Minimized || AppliedHash != other.AppliedHash ||
                    Busy != other.Busy || (LastCapture == null) != (other.LastCapture == null) ||
                    (LastCapture != null && other.LastCapture != null && (LastCapture.Proxy != other.LastCapture.Proxy ||
                     LastCapture.Tunnel != other.LastCapture.Tunnel || LastCapture.TunnelDefault != other.LastCapture.TunnelDefault ||
                     LastCapture.OtherDns != other.LastCapture.OtherDns || LastCapture.ExternalPreferred != other.LastCapture.ExternalPreferred)) ||
                    Corporate != other.Corporate || Internet != other.Internet || Review != other.Review ||
                    CheckKind != other.CheckKind || CheckOutcome != other.CheckOutcome ||
                    (Failure == null ? null : Failure.Code) != (other.Failure == null ? null : other.Failure.Code);
            }
        }

        internal sealed class Sample
        {
            internal long? CpuMs, PrivateBytes, WorkingSetBytes;
            internal int? Handles, Threads;
            internal int[] Flows;
            internal bool? CorporateUp, InternetUp;
            internal string ProfileHash, SavedRequestHash, NetworkHash;
            internal string ProfileRead = "unavailable";
        }

        private const string Stages = "operation explicit_recovery dns_answer_validation dns_read_deferral_expired dns_cached_route_read dns_covering_route_read dns_capture dns_topology dns_route_write prepared_read_deferral_expired validate_read_deferral_expired validate_capture prepared_identity_metric_read validate_topology validate_route_read validate_deferred_dns_route";
        private const string Codes =
            "worker_command:request_limit worker_command:request_identity worker_command:script_limit worker_command:output_limit " +
            "worker_command:interface_identity_changed worker_command:physical_identity_unverified worker_command:interface_disconnected " +
            "worker_command:interface_address_changed worker_command:interface_gateway_changed worker_command:interface_dns_changed " +
            "worker_command:ambiguous_ip_interface worker_command:metric_concurrent_change worker_command:ambiguous_exact_route " +
            "worker_command:conflicting_destination_route worker_command:existing_route_not_owned worker_command:route_concurrent_change " +
            "worker_command:ambiguous_nrpt_namespace worker_command:existing_nrpt_not_claimed worker_command:nrpt_ownership_conflict " +
            "worker_command:ipv4_route_interface_unknown worker_command:ipv6_route_interface_unknown worker_command:ipv6_route_metric_unknown " +
            "worker_timeout:startup worker_timeout:send worker_timeout:response worker_cleanup_pending read_verification_deadline route_readback_changed resource_ownership_changed resource_readback_mismatch topology_changed InvalidOperationException TimeoutException IOException UnauthorizedAccessException";
        private readonly Func<View, Sample> collect;
        private readonly Action<Dictionary<string, object>> write;
        private readonly Func<DateTime> utcNow;
        private readonly Func<WaitCallback, bool> submit;
        private readonly string sessionId = Guid.NewGuid().ToString("N");
        private readonly int pid;
        private volatile View latest, published;
        private Sample previous;
        private long sequence, dropped, nextSample, retryAfter, addressSignal;
        private int inFlight, disposed;
        private bool watchingPower, watchingSession, watchingNetwork, watchingEnding, watchingEnded;
        private const string EndSignals = "session_ending_logoff session_ending_shutdown session_ended_logoff session_ended_shutdown windows_close_requested";
        private const string Signals = "power_suspend power_resume lock unlock remote_connect remote_disconnect " + EndSignals;
        private const string CleanupStages = "begin journal nrpt_removed nrpt_verified listener_checked listener_stopped routes_removed routes_verified metrics_restored priority_kept finished interrupted";

        // UI, Windows and runtime callbacks can overlap. Publish each related
        // group of fields as a single reference so readers never mix two events.
        private sealed class Activity
        {
            internal string Action, Source, Outcome;
            internal DateTime Utc;
            internal bool? Probe;
        }
        private volatile Activity lastAction, lastResult;

        private sealed class Marker
        {
            internal readonly long Sequence, Generation;
            internal readonly string Code;
            internal readonly DateTime Utc;
            internal Marker(long sequence, string code, long generation, DateTime utc)
            { Sequence = sequence; Code = code; Generation = generation; Utc = utc; }
        }
        private Marker lastCleanup, lastSystem;

        private static bool Remember(ref Marker slot, Marker value)
        {
            // A preempted older callback must not replace a newer signal.
            Marker prior;
            do
            {
                prior = Volatile.Read(ref slot);
                if (prior != null && prior.Sequence >= value.Sequence) return false;
            } while (Interlocked.CompareExchange(ref slot, value, prior) != prior);
            return true;
        }

        internal DualObservation() : this(Collect, row => Append(
            Path.Combine(DualProfileStore.DirectoryPath, "dual-observations.jsonl"), row, 5 * 1024 * 1024),
            () => DateTime.UtcNow, callback => ThreadPool.QueueUserWorkItem(callback)) { }

        internal DualObservation(Func<View, Sample> sample, Action<Dictionary<string, object>> sink,
            Func<DateTime> now, Func<WaitCallback, bool> schedule)
        {
            collect = sample; write = sink; utcNow = now; submit = schedule;
            using (Process process = Process.GetCurrentProcess()) pid = process.Id;
        }

        internal void Watch()
        {
            if (disposed != 0) return;
            try { if (!watchingPower) { SystemEvents.PowerModeChanged += OnPower; watchingPower = true; } } catch { }
            try { if (!watchingSession) { SystemEvents.SessionSwitch += OnSession; watchingSession = true; } } catch { }
            try { if (!watchingEnding) { SystemEvents.SessionEnding += OnSessionEnding; watchingEnding = true; } } catch { }
            try { if (!watchingEnded) { SystemEvents.SessionEnded += OnSessionEnded; watchingEnded = true; } } catch { }
            try { if (!watchingNetwork) { NetworkChange.NetworkAddressChanged += OnNetwork; watchingNetwork = true; } } catch { }
        }

        private void OnPower(object sender, PowerModeChangedEventArgs args)
        {
            if (args.Mode == PowerModes.Resume) Signal("power_resume");
            if (args.Mode == PowerModes.Suspend) Signal("power_suspend");
        }
        private void OnSession(object sender, SessionSwitchEventArgs args)
        {
            if (args.Reason == SessionSwitchReason.SessionLock) Signal("lock");
            if (args.Reason == SessionSwitchReason.SessionUnlock) Signal("unlock");
            if (args.Reason == SessionSwitchReason.RemoteConnect) Signal("remote_connect");
            if (args.Reason == SessionSwitchReason.RemoteDisconnect) Signal("remote_disconnect");
        }
        // Observation only. An ending request can be cancelled by others.
        internal void OnSessionEnding(object sender, SessionEndingEventArgs args)
        {
            if (args.Reason == SessionEndReasons.Logoff) Signal("session_ending_logoff");
            if (args.Reason == SessionEndReasons.SystemShutdown) Signal("session_ending_shutdown");
        }
        internal void OnSessionEnded(object sender, SessionEndedEventArgs args)
        {
            if (args.Reason == SessionEndReasons.Logoff) Signal("session_ended_logoff");
            if (args.Reason == SessionEndReasons.SystemShutdown) Signal("session_ended_shutdown");
        }
        // Coalesce Windows notification bursts. An OS notification does not tell
        // us WHO made a change or whether the selected network actually changed.
        private void OnNetwork(object sender, EventArgs args) { AddressSignal(); }
        internal void AddressSignal()
        {
            try { Interlocked.CompareExchange(ref addressSignal, utcNow().Ticks, 0); } catch { }
        }

        internal void Signal(string kind)
        {
            if (Volatile.Read(ref disposed) != 0 || kind == null || Code(kind, Signals) == "unknown") return;
            if (kind == "power_resume" || kind == "unlock") Interlocked.Exchange(ref nextSample, 0);
            Publish(latest, kind, "system", null, null, null, false);
        }

        internal void CleanupProgress(string stage, long generation)
        {
            if (Volatile.Read(ref disposed) != 0 || stage == null || Code(stage, CleanupStages) == "unknown") return;
            Publish(latest, "cleanup_progress", "runtime", null, null, null, false, stage, generation);
        }

        // Called by the existing UI timer, including while minimized or paused.
        // A delayed timer is a gap in evidence, never evidence of a healthy link.
        internal void Tick(View view)
        {
            latest = view;
            DateTime now = utcNow();
            if (Volatile.Read(ref inFlight) != 0) return; // coalesce a still-pending periodic snapshot
            long after = Interlocked.Read(ref retryAfter);
            bool canSample = now.Ticks >= after || after - now.Ticks > TimeSpan.FromMinutes(5).Ticks;
            if (canSample && (Interlocked.Read(ref addressSignal) != 0 || now.Ticks >= Interlocked.Read(ref nextSample)))
                Publish(view, "heartbeat", "runtime", null, null, null, true);
            else if (view.ChangedFrom(published))
                Publish(view, "state", "runtime", null, null, null, false);
        }

        internal void Record(View view, string kind, string source, string action = null, string outcome = null, bool? probe = null)
        {
            latest = view;
            if (kind == "action")
            {
                lastAction = new Activity { Action = action, Source = source, Utc = utcNow() };
            }
            if (kind == "result")
            {
                lastResult = new Activity { Action = action, Outcome = outcome, Utc = utcNow(), Probe = probe };
                if (action == "save" || action == "start" || action == "resume" || action == "arm")
                    Interlocked.Exchange(ref nextSample, 0);
            }
            Publish(view, Code(kind, "opened closed state heartbeat action result"), source, action, outcome, probe, kind == "opened");
        }

        // One publication total (queued OR writing). A stuck OS call / slow disk
        // can lose observations, never enqueue work or block a network change.
        // Consecutive clicks/results are also echoed by the next successful row.
        private void Publish(View view, string kind, string source, string action, string outcome, bool? probe, bool sample,
            string cleanupStage = null, long generation = 0)
        {
            if (Volatile.Read(ref disposed) != 0) return;
            long seq = Interlocked.Increment(ref sequence);
            Marker signal = null;
            if (cleanupStage != null || (kind != null && Code(kind, EndSignals) != "unknown"))
            {
                try
                {
                    signal = new Marker(seq, cleanupStage ?? kind, generation, utcNow());
                    if (!(cleanupStage != null ? Remember(ref lastCleanup, signal) : Remember(ref lastSystem, signal)))
                    { Interlocked.Increment(ref dropped); return; }
                }
                catch { Interlocked.Increment(ref dropped); return; }
            }
            if (view == null || Interlocked.CompareExchange(ref inFlight, 1, 0) != 0)
            { Interlocked.Increment(ref dropped); return; }
            try
            {
                Marker cleanup = Volatile.Read(ref lastCleanup), system = Volatile.Read(ref lastSystem);
                if (Volatile.Read(ref disposed) != 0 || (signal != null && signal != cleanup && signal != system))
                {
                    Interlocked.Increment(ref dropped);
                    Volatile.Write(ref inFlight, 0);
                    return;
                }
                DateTime timestamp = signal == null ? utcNow() : signal.Utc;
                var row = Row(view, timestamp, seq, kind, source, action, outcome, probe);
                // The UI view can predate cleanup. Only these dedicated fields
                // describe progress, including when a write was already in flight.
                if (cleanup != null)
                {
                    row["cleanup_stage"] = cleanup.Code;
                    row["cleanup_utc"] = Utc(cleanup.Utc);
                    row["cleanup_generation"] = cleanup.Generation;
                }
                if (system != null)
                {
                    row["last_system_event"] = system.Code;
                    row["last_system_utc"] = Utc(system.Utc);
                }
                if (submit(delegate
                {
                    try
                    {
                        Sample current = sample ? AddSample(row, view) : null;
                        write(row);
                        if (current != null) previous = current;
                        if (signal == null) published = view;
                    }
                    catch { Interlocked.Increment(ref dropped); }
                    finally { Volatile.Write(ref inFlight, 0); }
                })) return;
            }
            catch { }
            Interlocked.Increment(ref dropped);
            Volatile.Write(ref inFlight, 0);
        }

        private static string Code(string value, string allowed)
        {
            return value == null ? null : value.Length > 0 && value.Length <= 64 &&
                value.IndexOf(' ') < 0 && (" " + allowed + " ").Contains(" " + value + " ") ? value : "unknown";
        }

        private static string Utc(DateTime? time)
        { return time.HasValue ? time.Value.ToString("o", CultureInfo.InvariantCulture) : null; }

        private Dictionary<string, object> Row(View v, DateTime time, long seq, string kind,
            string source, string action, string outcome, bool? probe)
        {
            var failure = v.Failure; var capture = v.LastCapture;
            Activity click = lastAction, result = lastResult;
            const string actions = "start resume arm save stop exit handoff check review archive add_rule delete_rule edit_rule select_mode select_adapter minimize restore settings cleanup";
            const string sources = "ui runtime launch system unknown";
            const string outcomes = "ok failed pending deferred unknown skipped cancelled rejected";
            return new Dictionary<string, object> {
                { "schema", 1 }, { "timestamp_utc", Utc(time) }, { "process_id", pid }, { "session_id", sessionId },
                { "seq", seq }, { "dropped_total", Interlocked.Read(ref dropped) },
                { "event", Code(kind, "opened closed heartbeat state action result cleanup_progress " + Signals) },
                { "source", Code(source, sources) }, { "action", Code(action, actions) }, { "outcome", Code(outcome, outcomes) },
                { "mode", v.Mode }, { "state", Code(v.State, "Idle Running Armed Prepared WaitingForCorporate RecoveryRequired InternetProtected CleanupPending PreparedInvalidated Preparing Starting") },
                { "state_utc", Utc(v.StateUtc) }, { "capture_utc", capture == null ? null : Utc(capture.Utc) },
                { "capture_phase", capture == null ? null : Code(capture.Phase, "idle prepared before_probe after_probe") },
                { "proxy_active", capture == null ? (bool?)null : capture.Proxy },
                { "tunnel_active", capture == null ? (bool?)null : capture.Tunnel },
                { "tunnel_default", capture == null ? null : capture.TunnelDefault },
                { "other_dns_policy", capture == null ? (bool?)null : capture.OtherDns },
                { "external_default_preferred", capture == null ? (bool?)null : capture.ExternalPreferred },
                { "running", v.Running }, { "armed", v.Armed }, { "dns_running", v.DnsRunning },
                { "busy", v.Busy }, { "checks_paused", v.Paused }, { "minimized", v.Minimized }, { "generation", v.Generation },
                { "rule_count", v.Corporate + v.Internet + v.Review }, { "corporate_rules", v.Corporate },
                { "internet_rules", v.Internet }, { "review_rules", v.Review }, { "applied_hash", v.Running ? v.AppliedHash : null },
                { "probe_success", probe }, { "check_kind", Code(v.CheckKind, "capture validate") },
                { "check_outcome", Code(v.CheckOutcome, outcomes) }, { "check_utc", Utc(v.CheckUtc) },
                { "last_failure_stage", failure == null ? null : Code(failure.Stage, Stages) },
                { "last_failure_code", failure == null ? null : Code(failure.Code, Codes) },
                { "last_failure_utc", failure == null ? null : Utc(failure.Utc) },
                { "last_action", click == null ? null : Code(click.Action, actions) },
                { "last_action_source", click == null ? null : Code(click.Source, sources) },
                { "last_action_utc", click == null ? null : Utc(click.Utc) },
                { "last_result_action", result == null ? null : Code(result.Action, actions) },
                { "last_result", result == null ? null : Code(result.Outcome, outcomes) },
                { "last_result_utc", result == null ? null : Utc(result.Utc) },
                { "last_result_probe_success", result == null ? (bool?)null : result.Probe }
            };
        }

        private Sample AddSample(Dictionary<string, object> row, View view)
        {
            long signal = Interlocked.Exchange(ref addressSignal, 0);
            var watch = Stopwatch.StartNew();
            Sample value;
            try { value = collect(view) ?? new Sample(); }
            catch { value = new Sample(); }
            var end = utcNow();
            Interlocked.Exchange(ref nextSample, end.AddMinutes(1).Ticks);
            // Back off slow local reads. A busy event stream cannot force a
            // rescan faster than the UI's ten-second cadence.
            Interlocked.Exchange(ref retryAfter, end.AddSeconds(watch.ElapsedMilliseconds > 2000 ? 300 : 10).Ticks);
            row["sample_utc"] = Utc(end);
            row["sample_ms"] = watch.ElapsedMilliseconds;
            DualDnsCounters.AddTo(row);
            if (value.Flows != null)
            {
                row["tcp_match_corporate"] = value.Flows[0]; row["tcp_match_internet"] = value.Flows[1];
                row["tcp_source_differs"] = value.Flows[2]; row["tcp_source_unknown"] = value.Flows[3];
            }
            row["cpu_ms"] = value.CpuMs; row["private_bytes"] = value.PrivateBytes;
            row["working_set_bytes"] = value.WorkingSetBytes; row["handles"] = value.Handles; row["threads"] = value.Threads;
            row["corporate_up"] = value.CorporateUp; row["internet_up"] = value.InternetUp;
            row["network_hash"] = value.NetworkHash; row["profile_hash"] = value.ProfileHash;
            row["profile_read"] = value.ProfileRead; row["saved_request_hash"] = value.SavedRequestHash;
            row["saved_matches_applied"] = view.Running && view.AppliedHash != null && value.SavedRequestHash != null
                ? (bool?)(view.AppliedHash == value.SavedRequestHash) : null;
            row["address_signal_utc"] = signal == 0 ? null : Utc(new DateTime(signal, DateTimeKind.Utc));
            row["watching_network"] = watchingNetwork; row["watching_power"] = watchingPower; row["watching_session"] = watchingSession;
            row["watching_session_ending"] = watchingEnding; row["watching_session_ended"] = watchingEnded;
            bool? networkChanged = previous == null || previous.NetworkHash == null || value.NetworkHash == null
                ? (bool?)null : previous.NetworkHash != value.NetworkHash;
            bool? profileChanged = previous == null || previous.ProfileRead == "unavailable" || value.ProfileRead == "unavailable"
                ? (bool?)null : previous.ProfileHash != value.ProfileHash || previous.ProfileRead != value.ProfileRead;
            row["network_changed"] = networkChanged;
            row["profile_changed"] = profileChanged;
            if (networkChanged == true || profileChanged == true)
            {
                row["source"] = "unknown";
                row["event"] = networkChanged == true ? "network_changed" : "profile_changed";
                row["before_network_hash"] = previous.NetworkHash; row["before_profile_hash"] = previous.ProfileHash;
                row["before_corporate_up"] = previous.CorporateUp; row["before_internet_up"] = previous.InternetUp;
            }
            return value;
        }

        private static Sample Collect(View view)
        {
            Sample value = new Sample();
            try
            {
                using (Process process = Process.GetCurrentProcess())
                {
                    value.CpuMs = (long)process.TotalProcessorTime.TotalMilliseconds;
                    value.PrivateBytes = process.PrivateMemorySize64;
                    value.WorkingSetBytes = process.WorkingSet64;
                    value.Handles = process.HandleCount;
                    value.Threads = process.Threads.Count;
                }
            }
            catch { }
            ReadProfile(value, DualProfileStore.PathName);
            try
            {
                // OS metadata only. Include non-selected adapters in the digest
                // to detect virtual/VPN changes. No names, addresses or SSIDs in logs.
                NetworkInterface[] adapters = NetworkInterface.GetAllNetworkInterfaces();
                if (adapters.Length > 128) return value;
                var sources = new Dictionary<string, RuleTarget>(StringComparer.Ordinal);
                List<string> data = new List<string>();
                foreach (NetworkInterface adapter in adapters)
                {
                    bool up = adapter.OperationalStatus == OperationalStatus.Up;
                    bool? connected = adapter.OperationalStatus == OperationalStatus.Unknown ? (bool?)null : up;
                    Guid id, chosen;
                    if (Guid.TryParse(adapter.Id, out id))
                    {
                        if (Guid.TryParse(view.CorporateId, out chosen) && id == chosen) value.CorporateUp = connected;
                        if (Guid.TryParse(view.InternetId, out chosen) && id == chosen) value.InternetUp = connected;
                    }
                    data.Add(adapter.Id + ":" + adapter.OperationalStatus);
                    if (!up) continue;
                    var properties = adapter.GetIPProperties();
                    foreach (var entry in properties.UnicastAddresses)
                    {
                        data.Add(adapter.Id + ":ip:" + entry.Address + "/" + entry.PrefixLength);
                        var local = entry.Address.ToString();
                        RuleTarget role = RuleTarget.Review;
                        if (id != Guid.Empty && Guid.TryParse(view.CorporateId, out chosen) && chosen == id) role = RuleTarget.Corporate;
                        if (id != Guid.Empty && Guid.TryParse(view.InternetId, out chosen) && chosen == id) role = RuleTarget.Internet;
                        sources[local] = sources.ContainsKey(local) ? RuleTarget.Review : role;
                    }
                    foreach (var entry in properties.GatewayAddresses) data.Add(adapter.Id + ":gw:" + entry.Address);
                    int dnsOrder = 0;
                    foreach (var entry in properties.DnsAddresses) data.Add(adapter.Id + ":dns:" + dnsOrder++ + ":" + entry);
                    if (data.Count > 2048) return value;
                }
                data.Sort(StringComparer.Ordinal);
                value.NetworkHash = Hash(Encoding.UTF8.GetBytes(string.Join("|", data)));
                var hints = DualPassiveFlows.Current.Read(view.Generation, Stopwatch.GetTimestamp());
                if (view.Running && !view.Busy && view.Mode == 3 && hints.Count != 0)
                {
                    var connections = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
                    if (connections.Length > 8192) return value;
                    var counts = new int[4];
                    foreach (var flow in connections)
                        if (flow.State == TcpState.Established && flow.RemoteEndPoint.Port == 443)
                            DualPassiveFlows.Count(hints, sources, counts, flow.RemoteEndPoint.Address.ToString(),
                                flow.LocalEndPoint.Address.ToString());
                    value.Flows = counts;
                }
            }
            catch { }
            return value;
        }

        internal static void ReadProfile(Sample sample, string path)
        {
            try
            {
                byte[] data;
                using (FileStream input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (input.Length > 1024 * 1024) { sample.ProfileRead = "oversize"; return; }
                    data = new byte[(int)input.Length];
                    int offset = 0;
                    while (offset < data.Length)
                    {
                        int received = input.Read(data, offset, data.Length - offset);
                        if (received == 0) return;
                        offset += received;
                    }
                    if (input.Length != offset) return;
                }
                sample.ProfileHash = Hash(data);
                sample.ProfileRead = "unparsed";
                var profile = new JavaScriptSerializer().Deserialize<DualModeProfile>(
                    Encoding.UTF8.GetString(data).TrimStart('\uFEFF'));
                if (profile == null || profile.Rules == null || profile.Rules.Count > 1000) return;
                sample.SavedRequestHash = RequestHash(profile.ToRequest());
                if (sample.SavedRequestHash != null) sample.ProfileRead = "read";
            }
            catch (FileNotFoundException) { sample.ProfileRead = "missing"; }
            catch (DirectoryNotFoundException) { sample.ProfileRead = "missing"; }
            catch { }
        }

        // Hash the exact ordered inputs. An equal digest only compares requests;
        // it says nothing about OS application, DNS answers or business success.
        internal static string RequestHash(ModeRequest request)
        {
            if (request == null) return null;
            try { return Hash(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(request))); }
            catch { return null; }
        }
        private static string Hash(byte[] data)
        {
            using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
        }

        internal static void Append(string path, Dictionary<string, object> row, int limit)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(row) + "\n");
            if (bytes.Length > Math.Min(16384, limit)) throw new InvalidDataException();
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            FileInfo file = new FileInfo(path);
            if (file.Exists && file.Length > limit - bytes.Length)
            {
                if (File.Exists(path + ".old")) File.Replace(path, path + ".old", null);
                else File.Move(path, path + ".old");
            }
            using (var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read | FileShare.Delete))
                stream.Write(bytes, 0, bytes.Length);
        }

        internal void Close(View view)
        {
            // Only after the form has closed, never in Stop/cleanup. Bound even
            // the final flush; do not hold the application open for a slow sink.
            try
            {
                SpinWait.SpinUntil(() => Volatile.Read(ref inFlight) == 0, 50);
                Record(view, "closed", "runtime");
                SpinWait.SpinUntil(() => Volatile.Read(ref inFlight) == 0, 50);
            }
            finally { Dispose(); }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            if (watchingPower) try { SystemEvents.PowerModeChanged -= OnPower; } catch { }
            if (watchingSession) try { SystemEvents.SessionSwitch -= OnSession; } catch { }
            if (watchingEnding) try { SystemEvents.SessionEnding -= OnSessionEnding; } catch { }
            if (watchingEnded) try { SystemEvents.SessionEnded -= OnSessionEnded; } catch { }
            if (watchingNetwork) try { NetworkChange.NetworkAddressChanged -= OnNetwork; } catch { }
        }
    }
}
