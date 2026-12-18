using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace FastLinkDirectTool.Modes
{
    public sealed class DualCommandResult
    {
        public int ExitCode { get; set; }
        public bool TimedOut { get; set; }
        public string Output { get; set; }
        public string ErrorCode { get; set; }
    }

    internal sealed class DualAdapterData
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public int Index { get; set; }
        public string Kind { get; set; }
        public bool IsUp { get; set; }
        public bool IsPhysical { get; set; }
        public string Address { get; set; }
        public int PrefixLength { get; set; }
        public string Gateway { get; set; }
        public List<string> DnsServers { get; set; }
        public string Ipv4RouteSignature { get; set; }
        public bool HasIpv6Default { get; set; }
        public string Ipv6RouteSignature { get; set; }
        public int Metric { get; set; }
        public int Automatic { get; set; }
    }

    internal sealed class DualDefaultData
    {
        public string Id { get; set; }
        public long Cost { get; set; }
    }

    internal sealed class RouteReadback
    {
        public string Destination { get; set; }
        public int Index { get; set; }
        public int Metric { get; set; }
        public string NextHop { get; set; }
    }

    internal sealed class DualCaptureData
    {
        public List<RouteReadback> Readback { get; set; }
        public string PolicyProof { get; set; }
        public List<DualAdapterData> Adapters { get; set; }
        public List<DualDefaultData> Defaults { get; set; }
        public bool SystemProxyActive { get; set; }
        public bool TunnelActive { get; set; }
        // Nullable: null = "not established". A capture that never got as far as
        // inspecting the IPv4 table must not look like "tunnel does not own the
        // default route", so the planner keeps blocking on unknown.
        public bool? TunnelOwnsDefaultRoute { get; set; }
        public bool OtherDnsPolicyPresent { get; set; }
    }

    internal sealed class DualValueData
    {
        public string Value { get; set; }
    }

    internal sealed class DualCaptureException : InvalidOperationException
    {
        internal readonly string Stage;
        internal DualCaptureException(string stage)
            : base("网络快照采集失败，未信任部分结果。 [capture:" + DualCommandTiming.SafeCaptureStage(stage) + "]")
        { Stage = DualCommandTiming.SafeCaptureStage(stage); }
    }

    // At most one queued/in-flight diagnostic write. A stalled log sink drops
    // subsequent diagnostics instead of blocking platform locks or adding workers.
    internal sealed class DualTimingPublisher
    {
        private readonly Action<IDictionary<string, object>> sink;
        private int busy;
        internal DualTimingPublisher(Action<IDictionary<string, object>> sink) { this.sink = sink; }
        internal void Post(IDictionary<string, object> data)
        {
            if (sink == null || Interlocked.CompareExchange(ref busy, 1, 0) != 0) return;
            try
            {
                if (!ThreadPool.QueueUserWorkItem(delegate
                {
                    try { sink(data); } catch { }
                    finally { Interlocked.Exchange(ref busy, 0); }
                })) Interlocked.Exchange(ref busy, 0);
            }
            catch { Interlocked.Exchange(ref busy, 0); }
        }
    }

    // Bounded, metadata-only windows. No scripts, destinations, DNS answers or
    // exception text are retained. Logging failure must not affect networking.
    internal sealed class DualCommandTiming
    {
        private readonly Action<IDictionary<string, object>> publish;
        private readonly Func<long> milliseconds;
        private readonly Dictionary<string, long> counts = new Dictionary<string, long>();
        private readonly Dictionary<string, long> durations = new Dictionary<string, long>();
        private readonly Dictionary<string, long> errors = new Dictionary<string, long>();
        private readonly Dictionary<string, long> timeoutOperations = new Dictionary<string, long>();
        private readonly Dictionary<string, long> networkChanges = new Dictionary<string, long>();
        private readonly Dictionary<string, long> captureFailures = new Dictionary<string, long>();
        private long windowStart, lastPublished, total, maximum;
        private string maximumOperation = "other";
        private int count, failed, timeouts;
        private bool started, published;
        internal DualCommandTiming(Action<IDictionary<string, object>> sink, Func<long> monotonicMilliseconds)
        { publish = sink; milliseconds = monotonicMilliseconds; }
        private static void Increment(Dictionary<string, long> values, string key)
        { long n; values.TryGetValue(key, out n); values[key] = n + 1; }
        internal void ObserveNetworkChanges(IEnumerable<string> fields)
        {
            if (publish == null || fields == null) return;
            try
            {
                foreach (string field in fields.Distinct())
                {
                    switch (field)
                    {
                        case "roles": case "adapter_membership": case "adapter_identity": case "link_state":
                        case "ipv4_address": case "ipv4_gateway": case "dns_servers": case "ipv4_egress":
                        case "ipv6_egress": case "proxy_state": case "tunnel_state": case "dns_policy":
                        case "clock_rollback": Increment(networkChanges, field); break;
                        default: Increment(networkChanges, "other"); break;
                    }
                }
            }
            catch { }
        }
        internal static string SafeCaptureStage(string stage)
        {
            switch (stage)
            {
                case "build_script": case "command": case "decode": case "adapters":
                case "ipv6": case "default_egress": case "topology": case "proof":
                case "physical_adapters": case "hardware_identity": case "all_adapters":
                case "ipv4_interfaces": case "ipv4_routes": case "ipv6_routes": case "ipv6_interfaces":
                case "ipv6_evidence": case "ipv4_addresses": case "dns_servers": case "adapter_fields":
                case "system_proxy": case "tunnel_state": case "nrpt_local": case "nrpt_effective":
                case "dns_policy": case "encode": return stage;
                default: return "other";
            }
        }
        internal void ObserveCaptureFailure(string stage)
        {
            if (publish == null) return;
            try
            {
                Increment(captureFailures, SafeCaptureStage(stage));
            }
            catch { }
        }
        internal void Observe(string operation, long elapsed, bool verified, bool timedOut)
        {
            if (publish == null) return;
            try
            {
                // These are caller-supplied constants, not values from a child.
                switch (operation)
                {
                    case "capture": case "read.Metric4": case "write.Metric4":
                    case "read.Route4": case "cleanup_read.Route4": case "write.Route4": case "remove.Route4":
                    case "read.Nrpt": case "write.Nrpt": case "remove.Nrpt":
                    case "batch_write.Route4": case "batch_readback.Route4": case "batch_remove.Route4":
                    case "batch_verify.Route4": case "batch_recovery.Route4": case "batch_archive.Route4":
                    case "batch_write.Nrpt": case "batch_readback.Nrpt": case "batch_remove.Nrpt":
                    case "batch_verify.Nrpt": case "batch_recovery.Nrpt": case "batch_archive.Nrpt": case "batch_release.Nrpt": case "batch_preflight.Nrpt": break;
                    default: operation = "other"; break;
                }
                long now = milliseconds();
                if (!started) { windowStart = now; started = true; }
                elapsed = Math.Max(0, elapsed);
                count++; total += elapsed;
                if (elapsed >= maximum) { maximum = elapsed; maximumOperation = operation; }
                if (!verified) { failed++; Increment(errors, operation); }
                if (timedOut) { timeouts++; Increment(timeoutOperations, operation); }
                long n; counts.TryGetValue(operation, out n); counts[operation] = n + 1;
                durations.TryGetValue(operation, out n); durations[operation] = n + elapsed;
                bool interval = now - windowStart >= 30000;
                bool failure = !verified && (!published || now - lastPublished >= 5000);
                if (!interval && !failure) return;
                Dictionary<string, object> data = new Dictionary<string, object> {
                    { "window_ms", Math.Max(0, now - windowStart) }, { "command_count", count },
                    { "command_total_ms", total }, { "command_max_ms", maximum },
                    { "command_response_error_count", failed }, { "timeout_count", timeouts },
                    { "operation_counts", new Dictionary<string, long>(counts) },
                    { "operation_total_ms", new Dictionary<string, long>(durations) },
                    { "operation_error_counts", new Dictionary<string, long>(errors) },
                    { "operation_timeout_counts", new Dictionary<string, long>(timeoutOperations) },
                    { "network_change_counts", new Dictionary<string, long>(networkChanges) },
                    { "capture_failure_stage_counts", new Dictionary<string, long>(captureFailures) },
                    { "command_max_operation", maximumOperation }
                };
                // Reset before calling the optional observer, including if it fails.
                count = failed = timeouts = 0; total = maximum = 0; counts.Clear(); durations.Clear(); maximumOperation = "other";
                errors.Clear(); timeoutOperations.Clear(); networkChanges.Clear(); captureFailures.Clear();
                windowStart = lastPublished = now; published = true;
                publish(data);
            }
            catch { /* Diagnostics never changes the command result. */ }
        }
    }

    internal delegate bool DualWorkerRecovery(bool explicitRequest, out string code);

    // Construction is inert. Capture performs bounded reads only. Network writes
    // are exposed solely through the transaction interface and revalidate identity.
    public sealed class DualNetworkWindowsPlatform : IDualNetworkPlatform, IDualRouteAuditCapture, IDualCleanupReadPlatform, IDualBatchNrptPlatform, IDualBatchRoutePlatform, IDualBatchCleanupPlatform, IDualOrphanInspectionPlatform, IDualRecoveryInspectionPlatform, IDualArchiveInspectionPlatform, IDualDnsReleaseInspectionPlatform
    {
        private const string Marker = "DUAL_JSON:";

        private const string OwnerPrefix = "FastLinkDirectTool.DualNetwork:";
        private static class WorkerHolder
        {
            internal static readonly DualPowerShellWorker Worker = new DualPowerShellWorker();
            static WorkerHolder() { AppDomain.CurrentDomain.ProcessExit += delegate { Worker.Dispose(); }; }
        }
        private readonly Func<string, int, DualCommandResult> runner;
        private readonly DualWorkerRecovery workerRecovery;
        private readonly Func<bool> administrator;
        private readonly Func<DateTime> clock;
        private readonly string scope;
        private readonly DualCommandTiming timing;
        private readonly object sync = new object();
        private readonly Dictionary<string, DualAdapterData> bindings = new Dictionary<string, DualAdapterData>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> sessionOwners = new HashSet<string>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> observed = new Dictionary<string, string>(StringComparer.Ordinal);
        private string stableSignature;
        private Dictionary<string, string> stableFields;
        private DateTime stableSince;
        private string verifiedInternetSignature;
        private DateTime internetVerificationExpires;
        private DateTime internetVerificationStarted, lastCaptureAt;
        private bool internetConfirmed, internetVerificationConsumed;

        public bool CorporateAdmissionConfirmed { get; set; }
        public bool DualConnectionConfirmed { get; set; }
        public bool InternetConfirmed
        {
            get { lock (sync) return internetConfirmed; }
            set
            {
                lock (sync)
                {
                    internetConfirmed = value;
                    if (!value) ClearInternetProof();
                }
            }
        }
        // Called only after a source-bound HTTPS probe and unchanged snapshots.
        // The first subsequent Capture must consume it within sixty seconds.
        // It then remains session evidence while the same topology is observed;
        // it is not a promise of continuous Internet reachability. The UI clears
        // it before every explicit Arm/Start and re-probes, never periodically.
        public void ConfirmInternetForCurrentTopology()
        {
            lock (sync)
            {
                if (string.IsNullOrEmpty(stableSignature)) throw new InvalidOperationException("没有可验证的网络快照。");
                verifiedInternetSignature = stableSignature;
                internetVerificationStarted = clock();
                internetVerificationExpires = internetVerificationStarted.AddSeconds(60);
                internetVerificationConsumed = false;
                internetConfirmed = true;
            }
        }
        private void ClearInternetProof()
        {
            verifiedInternetSignature = null;
            internetVerificationStarted = internetVerificationExpires = default(DateTime);
            internetVerificationConsumed = internetConfirmed = false;
        }
        public string CorporateAdapterId { get; set; }
        public string InternetAdapterId { get; set; }
        public bool IsAdministrator { get { return administrator(); } }
        public string ScopeIdentity { get { return scope; } }

        public DualNetworkWindowsPlatform() : this(RunHidden, CurrentAdministrator, delegate { return DateTime.UtcNow; }, CurrentScope(),
            delegate(IDictionary<string, object> data) { HealthEventLogger.Write("dual_command_timing", data); }, RecoverExitedWorker) { }

        public DualNetworkWindowsPlatform(Func<string, int, DualCommandResult> commandRunner,
            Func<bool> isAdministrator, Func<DateTime> utcClock, string scopeIdentity)
            : this(commandRunner, isAdministrator, utcClock, scopeIdentity, null) { }

        internal DualNetworkWindowsPlatform(Func<string, int, DualCommandResult> commandRunner,
            Func<bool> isAdministrator, Func<DateTime> utcClock, string scopeIdentity,
            Action<IDictionary<string, object>> timingSink)
            : this(commandRunner, isAdministrator, utcClock, scopeIdentity, timingSink, null) { }

        internal DualNetworkWindowsPlatform(Func<string, int, DualCommandResult> commandRunner,
            Func<bool> isAdministrator, Func<DateTime> utcClock, string scopeIdentity,
            Action<IDictionary<string, object>> timingSink, DualWorkerRecovery recoverWorker)
        {
            if (commandRunner == null || isAdministrator == null || utcClock == null || string.IsNullOrWhiteSpace(scopeIdentity))
                throw new ArgumentException("Missing platform dependency.");
            runner = commandRunner; workerRecovery = recoverWorker; administrator = isAdministrator; clock = utcClock; scope = scopeIdentity;
            if (timingSink != null)
            {
                var publisher = new DualTimingPublisher(timingSink);
                timing = new DualCommandTiming(publisher.Post,
                    delegate { return (long)(Stopwatch.GetTimestamp() * (1000.0 / Stopwatch.Frequency)); });
            }
        }

        private static bool CurrentAdministrator()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static string CurrentScope()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            using (SHA256 sha = SHA256.Create())
            {
                if (identity.User == null) throw new InvalidOperationException("无法确认当前用户身份。");
                byte[] digest = sha.ComputeHash(Encoding.UTF8.GetBytes(Environment.MachineName + "|" + identity.User.Value));
                return "windows:" + BitConverter.ToString(digest).Replace("-", string.Empty).ToLowerInvariant();
            }
        }

        private static DualCommandResult RunHidden(string script, int timeout)
        {
            return WorkerHolder.Worker.Execute(script, timeout);
        }

        private static bool RecoverExitedWorker(bool explicitRequest, out string code)
        { return WorkerHolder.Worker.TryRecoverExitedWorker(explicitRequest, out code); }

        // Only the UI's explicit recovery of its original paused session calls
        // this. Injected command runners never fall back to the production
        // worker: tests must supply their own inert recovery boundary.
        internal void PrepareExplicitWorkerRecovery(bool explicitRequest, bool pausedSession)
        {
            if (!explicitRequest || !pausedSession)
                throw new InvalidOperationException("仅允许原暂停会话的本次显式恢复请求。[worker_recovery_not_explicit]");
            lock (sync)
            {
                if (!IsAdministrator) throw new InvalidOperationException("恢复执行器需要管理员权限；未自动提权。");
                ClearInternetProof();
                if (workerRecovery == null) throw new InvalidOperationException("未配置显式执行器恢复入口。[worker_recovery_unavailable]");
                string code;
                bool recovered = workerRecovery(true, out code);
                if (!recovered || (code != "worker_ready" && code != "worker_recovered_exited"))
                    throw new InvalidOperationException("原执行器退出或通信收尾尚未核实，保留当前会话。" + SafeCommandCodeSuffix(code));
                if (code == "worker_recovered_exited")
                {
                    // An old successful snapshot/read is not evidence for the
                    // replacement executor. Keep only ownership namespace data.
                    bindings.Clear(); observed.Clear();
                    stableSignature = null; stableFields = null;
                    stableSince = lastCaptureAt = default(DateTime);
                }
            }
        }

        private static string SafeCommandCodeSuffix(string code)
        {
            if (string.IsNullOrEmpty(code) || code.Length > 100 || !code.StartsWith("worker_", StringComparison.Ordinal) ||
                code.Any(c => !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ':' || c == '.')))
                return string.Empty;
            return " [" + code + "]";
        }

        private T Execute<T>(string script, int timeout, bool readOnly = false, string operation = "other")
        {
            Stopwatch timer = timing == null ? null : Stopwatch.StartNew();
            DualCommandResult result = null;
            bool verified = false;
            try
            {
                result = runner(script, timeout);
                T value = Decode<T>(result, readOnly);
                verified = true;
                return value;
            }
            finally
            {
                if (timing != null) timing.Observe(operation, timer.ElapsedMilliseconds, verified, result != null && result.TimedOut);
            }
        }

        private static T Decode<T>(DualCommandResult result, bool readOnly)
        {
            if (readOnly && result != null && result.TimedOut && result.ExitCode == -1 &&
                (result.ErrorCode == "worker_timeout:startup" || result.ErrorCode == "worker_timeout:send" || result.ErrorCode == "worker_timeout:response"))
                throw new DualReadUnavailableException(result.ErrorCode);
            if (result == null || result.TimedOut) throw new InvalidOperationException("双网命令超时；保留事务记录，未假定操作成功。" + SafeCommandCodeSuffix(result == null ? null : result.ErrorCode));
            if (result.ExitCode != 0) throw new InvalidOperationException("双网命令失败；保留事务记录，请检查权限或网络状态。" + SafeCommandCodeSuffix(result.ErrorCode));
            string[] records = (result.Output ?? string.Empty).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Where(line => line.StartsWith(Marker, StringComparison.Ordinal)).ToArray();
            if (records.Length != 1 || records[0].Length > 1024 * 1024) throw new InvalidOperationException("网络命令返回格式不完整，未信任结果。");
            try
            {
                string json = records[0].Substring(Marker.Length);
                JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024, RecursionLimit = 32 };
                Dictionary<string, object> envelope = serializer.DeserializeObject(json) as Dictionary<string, object>;
                if (envelope == null) throw new InvalidOperationException();
                if (typeof(T) == typeof(DualValueData) && (!envelope.ContainsKey("Value") || (envelope["Value"] != null && !(envelope["Value"] is string)))) throw new InvalidOperationException();
                if (typeof(T) == typeof(DualCaptureData))
                {
                    object captureFailure;
                    if (envelope.TryGetValue("CaptureFailureStage", out captureFailure))
                        throw new DualCaptureException(captureFailure as string);
                    foreach (string flag in new[] { "SystemProxyActive", "TunnelActive", "OtherDnsPolicyPresent" })
                        if (!envelope.ContainsKey(flag) || !(envelope[flag] is bool)) throw new InvalidOperationException();
                    object rawAdapters;
                    if (!envelope.TryGetValue("Adapters", out rawAdapters) || !(rawAdapters is object[])) throw new InvalidOperationException();
                    foreach (object raw in (object[])rawAdapters)
                    {
                        Dictionary<string, object> adapter = raw as Dictionary<string, object>;
                        if (adapter == null || !adapter.ContainsKey("HasIpv6Default") || !(adapter["HasIpv6Default"] is bool)) throw new InvalidOperationException();
                        object signature;
                        if (!adapter.TryGetValue("Ipv4RouteSignature", out signature) || !(signature is string) || !ValidIpv4RouteSignature((string)signature)) throw new InvalidOperationException();
                        if (adapter.TryGetValue("Ipv6RouteSignature", out signature) && signature != null && !(signature is string)) throw new InvalidOperationException();
                        if ((bool)adapter["HasIpv6Default"] && !NetworkModePlanner.ValidIpv6RouteSignature(signature as string)) throw new InvalidOperationException();
                        if (!(bool)adapter["HasIpv6Default"] && !string.IsNullOrEmpty(signature as string)) throw new InvalidOperationException();
                    }
                }
                T value = serializer.Deserialize<T>(json);
                if (value == null) throw new InvalidOperationException();
                return value;
            }
            catch (DualCaptureException) { throw; }
            catch (Exception error) { throw new InvalidOperationException("网络命令返回数据无法核验。", error); }
        }

        private static bool ValidIpv4RouteSignature(string signature)
        {
            if (signature.Length == 0) return true;
            foreach (string row in signature.Split(';'))
            {
                string[] parts = row.Split('|'); IPAddress next; long metric;
                if (parts.Length != 3 || (parts[0] != "0.0.0.0/0" && parts[0] != "0.0.0.0/1" && parts[0] != "128.0.0.0/1") ||
                    !IPAddress.TryParse(parts[1], out next) || next.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                    !long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out metric) || metric < 0) return false;
            }
            return true;
        }

        private Dictionary<string, string> TopologyFields(Dictionary<string, DualAdapterData> adapters,
            List<DualDefaultData> defaults, DualCaptureData data)
        {
            string corporate = TryGuid(CorporateAdapterId), internet = TryGuid(InternetAdapterId);
            var defaultIds = new HashSet<string>(defaults.Select(d => CanonicalGuid(d.Id)), StringComparer.OrdinalIgnoreCase);
            // Keep all adapters in the snapshot and command bindings. Only proof
            // stability ignores spectators without a selected role or broad egress.
            DualAdapterData[] relevant = adapters.Values.Where(a =>
                string.Equals(a.Id, corporate, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a.Id, internet, StringComparison.OrdinalIgnoreCase) ||
                defaultIds.Contains(a.Id) || !string.IsNullOrEmpty(a.Ipv4RouteSignature) || a.HasIpv6Default)
                .OrderBy(a => a.Id, StringComparer.Ordinal).ToArray();
            var json = new JavaScriptSerializer();
            return new Dictionary<string, string>(StringComparer.Ordinal) {
                { "roles", json.Serialize(new[] { corporate ?? CorporateAdapterId ?? "", internet ?? InternetAdapterId ?? "" }) },
                { "adapter_membership", json.Serialize(relevant.Select(a => a.Id).ToArray()) },
                { "adapter_identity", json.Serialize(relevant.Select(a => new object[] { a.Id, a.Index, a.IsPhysical, a.Kind }).ToArray()) },
                { "link_state", json.Serialize(relevant.Select(a => new object[] { a.Id, a.IsUp }).ToArray()) },
                { "ipv4_address", json.Serialize(relevant.Select(a => new object[] { a.Id, a.Address, a.PrefixLength }).ToArray()) },
                { "ipv4_gateway", json.Serialize(relevant.Select(a => new object[] { a.Id, a.Gateway }).ToArray()) },
                { "dns_servers", json.Serialize(relevant.Select(a => new object[] { a.Id, a.DnsServers }).ToArray()) },
                // InterfaceMetric is deliberately absent: our own prepare writes
                // change it. Runtime ownership/CAS and ExternalDefaultPreferred
                // still independently check metric drift and winning default exit.
                { "ipv4_egress", json.Serialize(new object[] { defaultIds.OrderBy(id => id, StringComparer.Ordinal).ToArray(),
                    relevant.Select(a => new object[] { a.Id, a.Ipv4RouteSignature ?? "" }).ToArray() }) },
                { "ipv6_egress", json.Serialize(relevant.Select(a => new object[] { a.Id, a.HasIpv6Default, a.Ipv6RouteSignature }).ToArray()) },
                { "proxy_state", data.SystemProxyActive ? "1" : "0" },
                { "tunnel_state", data.TunnelActive ? "1" : "0" },
                { "dns_policy", data.OtherDnsPolicyPresent ? "1" : "0" }
            };
        }

        public NetworkSnapshot Capture()
        {
            bool[] ignored;
            return CaptureForAudit(null, out ignored);
        }

        private static bool[] MatchReadback(DualResource[] known, IList<RouteReadback> rows,
            IDictionary<string, DualAdapterData> fresh)
        {
            if (known == null || rows == null || rows.Count > 1024) return null;
            var map = new Dictionary<string, RouteReadback>(StringComparer.Ordinal);
            foreach (RouteReadback r in rows)
            {
                if (r == null || string.IsNullOrEmpty(r.Destination)) return null;
                // A second row with the same prefix invalidates both, even when
                // only one uses the intended interface and next hop.
                map[r.Destination] = map.ContainsKey(r.Destination) ? null : r;
            }
            var matched = new bool[known.Length];
            for (int i = 0; i < known.Length; ++i)
            {
                DualResource spec = known[i];
                DualAdapterData adapter;
                RouteReadback row;
                matched[i] = fresh.TryGetValue(CanonicalGuid(spec.InterfaceId), out adapter)
                    && adapter.IsUp && adapter.IsPhysical && adapter.Index > 0
                    && fresh.Values.Count(a => a.Index == adapter.Index) == 1
                    && map.TryGetValue(spec.Destination, out row) && row != null
                    && row.Index == adapter.Index && row.Metric == 1 && row.NextHop == spec.NextHop
                    && (spec.NextHop == adapter.Gateway || spec.NextHop == "0.0.0.0");
            }
            return matched;
        }

        public NetworkSnapshot CaptureForAudit(DualResource[] known, out bool[] matched)
        {
            matched = null;
            if (known != null)
            {
                if (known.Length > 512) throw new ArgumentException("路由抽样数量超限。");
                foreach (var r in known)
                {
                    if (r == null || r.Kind != DualResourceKind.Route4) throw new ArgumentException("无效路由抽样。");
                    ValidateResource(r);
                }
            }
            lock (sync)
            {
                Stopwatch timer = timing == null ? null : Stopwatch.StartNew();
                DualCommandResult result = null;
                bool verified = false;
                string stage = "build_script";
                try
                {
                string script = BuildCaptureScript(sessionOwners, known);
                stage = "command";
                result = runner(script, 20000);
                // A worker error belongs to the command stage, while a successful
                // command with an invalid completion envelope belongs to decode.
                if (result != null && !result.TimedOut && result.ExitCode == 0) stage = "decode";
                DualCaptureData data = Decode<DualCaptureData>(result, true);
                stage = "adapters";
                if (data.Adapters == null || data.Defaults == null) throw new InvalidOperationException("网络快照缺少必要字段。");
                Dictionary<string, DualAdapterData> fresh = new Dictionary<string, DualAdapterData>(StringComparer.OrdinalIgnoreCase);
                NetworkSnapshot snapshot = new NetworkSnapshot
                {
                    SystemProxyActive = data.SystemProxyActive, TunnelActive = data.TunnelActive,
                    TunnelOwnsDefaultRoute = data.TunnelOwnsDefaultRoute,
                    OtherDnsPolicyPresent = data.OtherDnsPolicyPresent,
                    OwnedPolicyProof = data.PolicyProof ?? string.Empty,
                    CorporateAdmissionVerified = CorporateAdmissionConfirmed,
                    DualConnectionAllowed = DualConnectionConfirmed,
                    InternetReachabilityVerified = false,
                    Ipv6SafetyVerified = false
                };
                foreach (DualAdapterData a in data.Adapters)
                {
                    if (a == null) throw new InvalidOperationException("网络快照包含空接口。");
                    a.Id = CanonicalGuid(a.Id);
                    if (a.Index <= 0 || fresh.ContainsKey(a.Id)) throw new InvalidOperationException("接口标识重复或无效。");
                    fresh.Add(a.Id, a);
                    LinkKind kind;
                    if (!Enum.TryParse(a.Kind, out kind) || !Enum.IsDefined(typeof(LinkKind), kind)) kind = LinkKind.Other;
                    snapshot.Adapters.Add(new AdapterSnapshot
                    {
                        Id = a.Id, Name = a.Name, Kind = kind, IsUp = a.IsUp, IsPhysical = a.IsPhysical,
                        Address = a.Address, PrefixLength = a.PrefixLength, Gateway = a.Gateway,
                        DnsServers = a.DnsServers == null ? new List<string>() : new List<string>(a.DnsServers),
                        HasIpv6Default = a.HasIpv6Default, Ipv6RouteSignature = a.Ipv6RouteSignature
                    });
                }
                // Keep the exact GUID/index pair used for the latest snapshot. Every
                // later command validates it again before touching an interface.
                bindings.Clear(); foreach (KeyValuePair<string, DualAdapterData> item in fresh) bindings.Add(item.Key, item.Value);
                string internet = TryGuid(InternetAdapterId);
                AdapterSnapshot internetAdapter = snapshot.Adapters.FirstOrDefault(a => string.Equals(a.Id, internet, StringComparison.OrdinalIgnoreCase));
                stage = "ipv6";
                snapshot.Ipv6SafetyVerified = NetworkModePlanner.Ipv6CompatibilityBlocker(new ModeRequest {
                    CorporateAdapterId = CorporateAdapterId, InternetAdapterId = InternetAdapterId,
                    Mode = internetAdapter != null && internetAdapter.Kind == LinkKind.Ethernet ? WorkMode.WifiCorporateWiredInternet : WorkMode.WiredCorporateWifiInternet
                }, snapshot) == null;
                stage = "default_egress";
                if (data.Defaults.Any(d => d == null || d.Cost < 0 || TryGuid(d.Id) == null))
                    throw new InvalidOperationException("默认出口快照包含无效字段。");
                List<DualDefaultData> defaults = data.Defaults;
                // The default exit this tool expects to own unlisted traffic is
                // the corporate (Wi-Fi) link: rules classify the exceptions, and
                // everything else belongs on Wi-Fi.
                string expectedDefault = TryGuid(CorporateAdapterId) ?? internet;
                if (expectedDefault != null && defaults.Any(d => string.Equals(TryGuid(d.Id), expectedDefault, StringComparison.OrdinalIgnoreCase)))
                {
                    long best = defaults.Min(d => d.Cost);
                    // True when the corporate (Wi-Fi) link is (tied for) the lowest-cost default
                    // exit, i.e. unlisted traffic leaves by Wi-Fi as the rules intend.
                    bool corporateIsDefault = defaults.Where(d => d.Cost == best).All(d => string.Equals(TryGuid(d.Id), TryGuid(CorporateAdapterId), StringComparison.OrdinalIgnoreCase));
                    snapshot.DefaultExitVerified = corporateIsDefault;
                    // Retained for callers that still ask about the wired link.
                    snapshot.ExternalDefaultPreferred = internet != null && defaults.Where(d => d.Cost == best).All(d => string.Equals(TryGuid(d.Id), internet, StringComparison.OrdinalIgnoreCase));
                }
                else if (internet != null && defaults.Any(d => string.Equals(TryGuid(d.Id), internet, StringComparison.OrdinalIgnoreCase)))
                {
                    long best = defaults.Min(d => d.Cost);
                    snapshot.ExternalDefaultPreferred = defaults.Where(d => d.Cost == best).All(d => string.Equals(TryGuid(d.Id), internet, StringComparison.OrdinalIgnoreCase));
                    snapshot.DefaultExitVerified = false;
                }
                stage = "topology";
                Dictionary<string, string> fields = TopologyFields(fresh, defaults, data);
                string signature = new JavaScriptSerializer().Serialize(fields.OrderBy(p => p.Key, StringComparer.Ordinal).ToArray());
                DateTime now = clock();
                bool clockMovedBack = lastCaptureAt != default(DateTime) && now < lastCaptureAt;
                if (timing != null)
                {
                    if (stableFields != null) timing.ObserveNetworkChanges(fields.Keys.Where(k => !string.Equals(fields[k], stableFields[k], StringComparison.Ordinal)));
                    if (clockMovedBack || now < stableSince) timing.ObserveNetworkChanges(new[] { "clock_rollback" });
                }
                stableFields = fields;
                lastCaptureAt = now;
                if (!string.Equals(stableSignature, signature, StringComparison.Ordinal) || now < stableSince || clockMovedBack)
                { stableSignature = signature; stableSince = now; }
                snapshot.StableSeconds = (int)Math.Min(int.MaxValue, Math.Max(0, (now - stableSince).TotalSeconds));
                stage = "proof";
                if (verifiedInternetSignature != null)
                {
                    bool valid = internetConfirmed && !clockMovedBack && now >= internetVerificationStarted &&
                        (internetVerificationConsumed || now <= internetVerificationExpires) &&
                        string.Equals(signature, verifiedInternetSignature, StringComparison.Ordinal) &&
                        !snapshot.SystemProxyActive && !snapshot.OtherDnsPolicyPresent &&
                        !(snapshot.TunnelActive && snapshot.TunnelOwnsDefaultRoute != false);
                    if (valid)
                    {
                        internetVerificationConsumed = true;
                        snapshot.InternetReachabilityVerified = true;
                    }
                    else ClearInternetProof(); // A former topology cannot revive old evidence.
                }
                matched = MatchReadback(known, data.Readback, fresh);
                verified = true;
                return snapshot;
                }
                catch (DualReadUnavailableException)
                {
                    if (timing != null) timing.ObserveCaptureFailure(stage);
                    // No network mutation was possible and the worker is gone.
                    // Retain only the previous proof; the next successful
                    // Capture still invalidates it on any topology change.
                    throw;
                }
                catch (DualCaptureException error)
                {
                    if (timing != null) timing.ObserveCaptureFailure(error.Stage);
                    ClearInternetProof();
                    throw;
                }
                catch
                {
                    if (timing != null) timing.ObserveCaptureFailure(stage);
                    ClearInternetProof();
                    throw;
                }
                finally
                {
                    if (timer != null) timing.Observe("capture", timer.ElapsedMilliseconds, verified, result != null && result.TimedOut);
                }
            }
        }

        public string Read(DualResource resource)
        {
            lock (sync)
            {
                ValidateResource(resource);
                if (resource.Kind != DualResourceKind.Nrpt && !bindings.ContainsKey(CanonicalGuid(resource.InterfaceId))) Capture();
                if (resource.Kind == DualResourceKind.Nrpt) sessionOwners.Add(resource.Owner);
                string value = Execute<DualValueData>(BuildResourceScript(resource, "read", null), 20000, true, "read." + resource.Kind).Value;
                observed[ResourceKey(resource)] = value;
                return value;
            }
        }

        // Creates every corporate route in one command. The per-route path costs
        // three round trips each and each carries a physical-identity check, so a
        // 35-entry CIDR plan is what kept startup in the minutes range.
        //
        // Fail closed, and never claim a route this session did not create:
        // a destination that already exists with exactly the wanted tuple is
        // borrowed (left alone on cleanup); one that exists with any other tuple
        // aborts the whole batch before writing anything.
        // Builds the batch script without running it. Used by tests and by the
        // diagnostic dump so escaping problems are readable rather than guessed.
        internal string DebugBuildRouteBatchScript(IList<DualRouteSpec> routes)
        {
            lock (sync) { return BuildRouteBatchScript(routes); }
        }

        private static string RefuseBeforeWrite(string code)
        {
            // Only emit before the first mutating cmdlet of this command. Failed
            // writes and readback failures follow the ordinary uncertainty path.
            return "Write-Output ('DUAL_JSON:'+(@{Value=" + Q("no_write:" + code) +
                "}|ConvertTo-Json -Compress));return;";
        }

        private string BuildRouteBatchScript(IList<DualRouteSpec> routes, bool verifyOnly = false)
        {
            if (!IsAdministrator) throw new InvalidOperationException("双网操作需要管理员权限；不会自动提权。");
            var script = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n$want=@();\n");
            var guarded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var destinations = new HashSet<string>(StringComparer.Ordinal);
            foreach (DualRouteSpec spec in routes)
            {
                DualResource resource = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = spec.InterfaceId,
                    Destination = spec.Destination, NextHop = spec.NextHop };
                ValidateResource(resource);
                if (spec.Metric != 1 || !destinations.Add(spec.Destination))
                    throw new ArgumentException("批量路由的跃点或目标重复，拒绝写入。");
                string id = CanonicalGuid(spec.InterfaceId);
                // Validate every local tuple. Emit expensive live identity/address/
                // gateway guards once per participating adapter.
                string guard = IdentityGuard(resource, true);
                if (guarded.Add(id)) script.Append(guard);
                script.Append("$want+=@{ix=").Append(bindings[id].Index.ToString(CultureInfo.InvariantCulture))
                    .Append(";d=").Append(Q(spec.Destination)).Append(";n=").Append(Q(spec.NextHop)).Append(";m=1};\n");
            }
            // No blind rollback here. If interrupted, the journal is provisional,
            // so an external same-value route cannot be deleted on a later retry.
            script.Append(@"function Read-RouteMap {
 $map=@{};foreach($row in @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop)){
  $key=[string]$row.DestinationPrefix;if($map.ContainsKey($key)){$map[$key]=$null}else{$map[$key]=$row}
 };return $map
};
function Test-Exact($row,$w){
 return ($null -ne $row -and [int]$row.InterfaceIndex -eq $w.ix -and [string]$row.NextHop -ceq $w.n -and [int]$row.RouteMetric -eq $w.m)
};");
            if (verifyOnly)
            {
                script.Append(@"$after=Read-RouteMap;
foreach($w in $want){if(-not (Test-Exact $after[$w.d] $w)){throw 'route_batch_readback_mismatch'}};
$list=$want;");
                return script.ToString();
            }
            script.Append(@"$before=Read-RouteMap;
foreach($w in $want){if($before.ContainsKey($w.d) -and -not (Test-Exact $before[$w.d] $w)){").Append(RefuseBeforeWrite("route_batch_conflict")).Append(@"}};
$receipt='';
foreach($w in $want){
 if($before.ContainsKey($w.d)){$receipt+='B'}else{
  New-NetRoute -AddressFamily IPv4 -InterfaceIndex $w.ix -DestinationPrefix $w.d -NextHop $w.n -RouteMetric $w.m -PolicyStore ActiveStore -ErrorAction Stop | Out-Null;
  $receipt+='C'
 }
};
$after=Read-RouteMap;
foreach($w in $want){if(-not (Test-Exact $after[$w.d] $w)){throw 'route_batch_readback_mismatch'}};
Write-Output ('DUAL_JSON:'+(@{Value=$receipt}|ConvertTo-Json -Compress -Depth 4));");
            return script.ToString();
        }

        public void VerifyRouteBatch(IList<DualRouteSpec> routes)
        {
            lock (sync) CheckBatchCount(BuildRouteBatchScript(routes, true), routes.Count, "batch_readback.Route4", true);
        }

        public IDictionary<string, bool> WriteRouteBatch(IList<DualRouteSpec> routes)
        {
            if (routes == null || routes.Count > 4096) throw new ArgumentException("路由批量数量无效。");
            var created = new Dictionary<string, bool>(StringComparer.Ordinal);
            if (routes.Count == 0) return created;
            lock (sync)
            {
                string script = BuildRouteBatchScript(routes);
                string receipt = Execute<DualValueData>(script, 20000, false, "batch_write.Route4").Value;
                if (receipt == "no_write:route_batch_conflict")
                    throw new DualNoWriteConflictException("路由目标、接口、下一跳或跃点冲突，本批未写入。");
                if (receipt == null || receipt.Length != routes.Count || receipt.Any(c => c != 'C' && c != 'B'))
                    throw new InvalidOperationException("路由批量回执不完整，保留恢复记录。");
                for (int i = 0; i < routes.Count; ++i) created.Add(routes[i].Destination, receipt[i] == 'C');
                return created;
            }
        }

        private const string NrptChecks = @"
function Test-SessionRule($rule,$ns){
 return (@($rule.Namespace).Count -eq 1 -and @($rule.Namespace) -icontains $ns -and
  [string]$rule.Comment -ceq $owner -and @($rule.NameServers).Count -eq 1 -and [string]$rule.NameServers -ceq '127.0.0.1')
}
function Find-Namespace($rows,$ns){
 foreach($r in $rows){if(@($r.Namespace) -icontains $ns){$r}}
}
";
        private const string CountReceipt = @"
Write-Output ('DUAL_JSON:'+(@{Value=('count='+$list.Count)}|ConvertTo-Json -Compress -Depth 4));";

        private void CheckBatchCount(string script, int count, string operation, bool readOnly, bool firstNrptCommand = false)
        {
            string value = Execute<DualValueData>(script + CountReceipt, 20000, readOnly, operation).Value;
            if (firstNrptCommand && value == "no_write:nrpt_ownership_conflict")
                throw new DualNoWriteConflictException("DNS 命名空间归属冲突，本批未写入。");
            if (value != "count=" + count.ToString(CultureInfo.InvariantCulture))
                throw new InvalidOperationException("批量操作回执数量不一致，保留恢复记录。");
        }

        private static StringBuilder NrptCommand(IEnumerable<string> namespaces, string owner)
        {
            var script = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n");
            script.Append("$owner=").Append(Q(owner)).Append(";$list=@(")
                .Append(string.Join(",", namespaces.Select(Q).ToArray())).Append(");\n").Append(NrptChecks);
            return script;
        }

        // Preflight the complete list before any addition. Each bounded write
        // rechecks identity and ownership and reads back a single snapshot.
        // Partial commands are reconciled by the paused journal owner only.
        public void WriteNrptBatch(IList<string> namespaces, string owner)
        {
            if (namespaces == null || namespaces.Count == 0) return;
            if (namespaces.Count > 4096 || namespaces.Distinct(StringComparer.OrdinalIgnoreCase).Count() != namespaces.Count)
                throw new ArgumentException("DNS 命名空间重复或数量过多。");
            ValidateOwner(owner);
            foreach (string ns in namespaces)
                ValidateResource(new DualResource { Kind = DualResourceKind.Nrpt, Namespace = ns, Owner = owner });
            lock (sync)
            {
                if (!IsAdministrator) throw new InvalidOperationException("双网操作需要管理员权限；不会自动提权。");
                string guard = ConnectedRoleGuard(CorporateAdapterId) + ConnectedRoleGuard(InternetAdapterId);
                string preflight = @"
$existing=@(Get-DnsClientNrptRule -ErrorAction Stop);
foreach($ns in $list){
 $hit=@(Find-Namespace $existing $ns);
 if($hit.Count -gt 1 -or ($hit.Count -eq 1 -and -not (Test-SessionRule $hit[0] $ns))){" + RefuseBeforeWrite("nrpt_ownership_conflict") + @"}
};";
                const string verify = @"
$after=@(Get-DnsClientNrptRule -ErrorAction Stop);
foreach($ns in $list){
 $hit=@(Find-Namespace $after $ns);
 if($hit.Count -ne 1 -or -not (Test-SessionRule $hit[0] $ns)){throw 'nrpt_batch_readback_mismatch'}
};";
                const int chunk = 24;
                if (namespaces.Count > chunk)
                    CheckBatchCount(NrptCommand(namespaces, owner).Append(preflight).ToString(), namespaces.Count, "batch_preflight.Nrpt", true, true);
                for (int i = 0; i < namespaces.Count; i += chunk)
                {
                    var part = namespaces.Skip(i).Take(chunk).ToList();
                    var script = NrptCommand(part, owner).Append(guard).Append(preflight).Append(@"
foreach($ns in $list){
 if(@(Find-Namespace $existing $ns).Count -eq 0){
  Add-DnsClientNrptRule -Namespace $ns -NameServers '127.0.0.1' -Comment $owner -DisplayName $owner -ErrorAction Stop | Out-Null
 }
};").Append(verify);
                    CheckBatchCount(script.ToString(), part.Count, "batch_write.Nrpt", false, i == 0);
                }
                if (namespaces.Count > chunk)
                    CheckBatchCount(NrptCommand(namespaces, owner).Append(verify).ToString(), namespaces.Count, "batch_readback.Nrpt", true);
                sessionOwners.Add(owner);
            }
        }

        private string BuildNrptCleanup(IList<DualJournalEntry> entries, string owner, bool verifyOnly)
        {
            var script = NrptCommand(entries.Select(e => e.Resource.Namespace), owner);
            if (!verifyOnly) script.Append(@"
$before=@(Get-DnsClientNrptRule -ErrorAction Stop);
foreach($ns in $list){
 $hit=@(Find-Namespace $before $ns);
 if($hit.Count -eq 0){continue};
 if($hit.Count -ne 1 -or -not (Test-SessionRule $hit[0] $ns)){throw 'nrpt_ownership_conflict'};
 $name=[string]$hit[0].Name;
 if([string]::IsNullOrWhiteSpace($name)){throw 'nrpt_ownership_conflict'};
 $current=@(Get-DnsClientNrptRule -Name $name -ErrorAction Stop);
 if($current.Count -ne 1 -or [string]$current[0].Name -cne $name -or -not (Test-SessionRule $current[0] $ns)){throw 'nrpt_ownership_conflict'};
 Remove-DnsClientNrptRule -Name $name -Force -ErrorAction Stop;
};");
            return script.Append(@"
$after=@(Get-DnsClientNrptRule -ErrorAction Stop);
foreach($ns in $list){if(@(Find-Namespace $after $ns).Count -ne 0){throw 'nrpt_batch_readback_mismatch'}};
").ToString();
        }

        private string BuildRouteCleanup(IList<DualJournalEntry> entries, bool verifyOnly, bool recovery = false)
        {
            var script = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n$list=@();\n");
            var guarded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DualJournalEntry entry in entries)
            {
                DualResource r = entry.Resource;
                string id = CanonicalGuid(r.InterfaceId);
                if (!bindings.ContainsKey(id)) Capture();
                if (guarded.Add(id)) script.Append(IdentityGuard(r, false));
                script.Append("$list+=@{ix=").Append(bindings[id].Index.ToString(CultureInfo.InvariantCulture))
                    .Append(";d=").Append(Q(r.Destination)).Append(";n=").Append(Q(r.NextHop))
                    .Append(";owned=").Append(entry.Applied && !entry.Restored ? "$true" : "$false").Append("};\n");
            }
            if (recovery) return script.Append(@"
$rows=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
foreach($w in $list){
 $hit=@($rows | Where-Object { $_.DestinationPrefix -ceq $w.d });
 if($hit.Count -eq 0){continue};
 if(-not $w.owned -or $hit.Count -ne 1 -or [int]$hit[0].InterfaceIndex -ne $w.ix -or
    [string]$hit[0].NextHop -cne $w.n -or [int]$hit[0].RouteMetric -ne 1){throw 'route_concurrent_change'}
};").ToString();
            script.Append(@"
function Find-ExactRoute($rows,$w){
 foreach($r in $rows){
  if($r.DestinationPrefix -ceq $w.d -and [int]$r.InterfaceIndex -eq $w.ix -and [string]$r.NextHop -ceq $w.n){$r}
 }
};");
            if (!verifyOnly) script.Append(@"
$before=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
foreach($w in $list){
 $hit=@(Find-ExactRoute $before $w);
 if($hit.Count -eq 0){continue};
 if(-not $w.owned -or $hit.Count -ne 1 -or [int]$hit[0].RouteMetric -ne 1){throw 'route_concurrent_change'};
 $current=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $w.d -InterfaceIndex $w.ix -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -ceq $w.d -and [int]$_.InterfaceIndex -eq $w.ix -and [string]$_.NextHop -ceq $w.n });
 if($current.Count -ne 1 -or [int]$current[0].RouteMetric -ne 1){throw 'route_concurrent_change'};
 $current[0] | Remove-NetRoute -Confirm:$false -ErrorAction Stop
};");
            return script.Append(@"
$after=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
foreach($w in $list){if(@(Find-ExactRoute $after $w).Count -ne 0){throw 'route_batch_readback_mismatch'}};
").ToString();
        }

        private static string BuildNrptRecovery(IList<DualJournalEntry> entries, string owner)
        {
            var script = NrptCommand(entries.Select(e => e.Resource.Namespace), owner);
            script.Append("$restored=@(").Append(string.Join(",", entries.Where(e => e.Restored)
                .Select(e => Q(e.Resource.Namespace)).ToArray())).Append(@");
$rows=@(Get-DnsClientNrptRule -ErrorAction Stop);
foreach($ns in $list){
 $hit=@(Find-Namespace $rows $ns);
 if($hit.Count -eq 0){continue};
 if($restored -icontains $ns -or $hit.Count -ne 1 -or -not (Test-SessionRule $hit[0] $ns)){throw 'nrpt_ownership_conflict'}
};");
            return script.ToString();
        }

        // Check all local policies with the exact session marker, even when
        // a crash left no corresponding namespace in the saved journal.
        private const string ArchiveOwnerCheck = @"
$local=@(Get-DnsClientNrptRule -ErrorAction Stop);
foreach($rule in $local){
 if([string]$rule.Comment -ieq $owner){throw 'nrpt_ownership_conflict'}
};";
        public void VerifyArchiveOwnerAbsent(string owner)
        {
            lock (sync)
            {
                ValidateOwner(owner);
                string script = NrptCommand(new string[0], owner).Append(ArchiveOwnerCheck).ToString();
                CheckBatchCount(script, 0, "batch_archive.Nrpt", true);
            }
        }

        // Run immediately before releasing the IPv4 listener. A namespace may
        // have disappeared from the journal, or an unrelated rule may now rely
        // on the same endpoint. Neither case authorizes changing that rule.
        public void VerifyDnsRelease(string owner)
        {
            lock (sync)
            {
                ValidateOwner(owner);
                string script = NrptCommand(new string[0], owner).Append(ArchiveOwnerCheck).Append(@"
foreach($rule in $local){
 if($null -ne $rule.PSObject.Properties['DisplayName'] -and [string]$rule.DisplayName -ieq $owner){throw 'nrpt_ownership_conflict'}
};
$effective=@(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop);
foreach($policy in ($local+$effective)){
 if($null -eq $policy -or $null -eq $policy.PSObject.Properties['NameServers']){throw 'nrpt_ownership_conflict'};
 foreach($raw in @($policy.NameServers)){
  foreach($token in ([string]$raw -split '[,;\s]+')){
   if(!$token){continue};
   [Net.IPAddress]$address=$null;
   if(![Net.IPAddress]::TryParse($token,[ref]$address)){throw 'nrpt_ownership_conflict'};
   if($address.IsIPv4MappedToIPv6){$address=$address.MapToIPv4()};
   if($address.Equals([Net.IPAddress]::Loopback)){throw 'nrpt_ownership_conflict'}
  }
 }
};
Write-Output ('DUAL_JSON:'+(@{Value='dns_release_clear'}|ConvertTo-Json -Compress -Depth 4));").ToString();
                if (Execute<DualValueData>(script, 20000, true, "batch_release.Nrpt").Value != "dns_release_clear")
                    throw new InvalidOperationException("DNS 依赖核对未完成，保留监听和恢复记录。");
            }
        }

        // A cleanup read deliberately ignores competitors. A pre-archive
        // read must instead reject any remaining destination, on either store,
        // and any matching local or effective DNS namespace. Never mutate
        // observed/sessionOwners here, even when the full batch is absent.
        public void VerifyArchiveAbsenceBatch(IList<DualJournalEntry> entries, string owner)
        {
            lock (sync)
            {
                DualResourceKind kind = ValidateDependencyBatch(entries, owner, null);
                string script;
                if (kind == DualResourceKind.Nrpt)
                {
                    script = NrptCommand(entries.Select(e => e.Resource.Namespace), owner).Append(ArchiveOwnerCheck).Append(@"
$effective=@(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop);
foreach($ns in $list){
 if(@(Find-Namespace $local $ns).Count -ne 0 -or @(Find-Namespace $effective $ns).Count -ne 0){throw 'nrpt_ownership_conflict'}
};").ToString();
                }
                else
                {
                    var query = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n");
                    foreach (string id in entries.Select(e => CanonicalGuid(e.Resource.InterfaceId)).Distinct())
                    {
                        if (!bindings.ContainsKey(id)) Capture();
                        query.Append(IdentityGuard(new DualResource { Kind = DualResourceKind.Route4, InterfaceId = id }, false));
                    }
                    query.Append("$list=@(").Append(string.Join(",", entries.Select(e => Q(e.Resource.Destination)).ToArray())).Append(@");
$active=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
$persistent=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction Stop);
foreach($row in ($active+$persistent)){
 if($list -contains [string]$row.DestinationPrefix){throw 'route_concurrent_change'}
};");
                    script = query.ToString();
                }
                CheckBatchCount(script, entries.Count, "batch_archive." + kind, true);
            }
        }

        private static DualResourceKind ValidateDependencyBatch(IList<DualJournalEntry> entries, string owner, bool? expectedRestored)
        {
            ValidateOwner(owner);
            if (entries == null || entries.Count == 0 || entries.Count > 96 || entries[0] == null || entries[0].Resource == null)
                throw new ArgumentException("无效的依赖批次。");
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            DualResourceKind kind = entries[0].Resource.Kind;
            foreach (DualJournalEntry entry in entries)
            {
                DualResource r = entry == null ? null : entry.Resource;
                ValidateResource(r);
                ValidateValue(r, entry.After);
                if (r.Owner != owner || r.Kind != kind || kind == DualResourceKind.Metric4 ||
                    (kind == DualResourceKind.Route4 && entry.After != "metric=1") ||
                    entry.Before != null || (expectedRestored.HasValue && entry.Restored != expectedRestored.Value) || !keys.Add(ResourceKey(r)))
                    throw new InvalidOperationException("资源归属、原值或清理状态不符，保留现状。");
            }
            return kind;
        }

        public void VerifyRecoveryBatch(IList<DualJournalEntry> entries, string owner)
        { ProcessDependencies(entries, owner, true, true); }

        public void CleanupBatch(IList<DualJournalEntry> entries, string owner, bool verifyOnly)
        { ProcessDependencies(entries, owner, verifyOnly, false); }

        private void ProcessDependencies(IList<DualJournalEntry> entries, string owner, bool verifyOnly, bool recovery)
        {
            lock (sync)
            {
                if (!verifyOnly && !IsAdministrator) throw new InvalidOperationException("清理需要管理员权限。");
                DualResourceKind kind = ValidateDependencyBatch(entries, owner, recovery ? (bool?)null : verifyOnly);
                if (recovery)
                {
                    string inspection = kind == DualResourceKind.Nrpt ? BuildNrptRecovery(entries, owner)
                        : BuildRouteCleanup(entries, true, true);
                    CheckBatchCount(inspection, entries.Count, "batch_recovery." + kind, true);
                    return;
                }
                string script = kind == DualResourceKind.Nrpt
                    ? BuildNrptCleanup(entries, owner, verifyOnly) : BuildRouteCleanup(entries, verifyOnly);
                CheckBatchCount(script, entries.Count, (verifyOnly ? "batch_verify." : "batch_remove.") + kind, verifyOnly);
                foreach (DualJournalEntry entry in entries) observed.Remove(ResourceKey(entry.Resource));
                if (kind == DualResourceKind.Nrpt && verifyOnly) sessionOwners.Remove(owner);
            }
        }

        public string ReadForCleanup(DualResource resource)
        {
            lock (sync)
            {
                ValidateResource(resource);
                if (resource.Kind != DualResourceKind.Route4)
                    throw new ArgumentException("清理专用读取只接受精确 IPv4 路由。");
                if (!bindings.ContainsKey(CanonicalGuid(resource.InterfaceId))) Capture();
                // This observes only the original interface/destination/next-hop
                // tuple. A foreign competing tuple is not our resource to remove,
                // and must not prevent verifying our own cleanup. Normal reads,
                // additions and activation checks retain their competition guard.
                string value = Execute<DualValueData>(BuildResourceScriptCore(resource, "read", null, true),
                    20000, true, "cleanup_read.Route4").Value;
                observed[ResourceKey(resource)] = value;
                return value;
            }
        }

        public void Write(DualResource resource, string value)
        {
            lock (sync)
            {
                if (!TryWriteOwnership(resource, value, true))
                    throw new InvalidOperationException("目标已被其他接口占用，未写入。");
            }
        }

        // A product marker alone cannot distinguish a lost journal from a
        // different active session. Report these rules, never remove them.
        public int CountUntrackedNrpt()
        {
            lock (sync)
            {
                string script = "$ErrorActionPreference='Stop';$prefix=" + Q(OwnerPrefix) +
                    ";$rules=@(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { ([string]$_.Comment).StartsWith($prefix) });" +
                    "Write-Output ('DUAL_JSON:'+(@{Value=[string]$rules.Count}|ConvertTo-Json -Compress));";
                int count;
                if (!int.TryParse(Execute<DualValueData>(script, 20000, true, "read.Nrpt").Value,
                    NumberStyles.None, CultureInfo.InvariantCulture, out count))
                    throw new InvalidOperationException("无法确认未登记的 DNS 规则数量。");
                return count;
            }
        }

        public bool TryWriteOwnership(DualResource resource, string value, bool absentBefore)
        {
            lock (sync)
            {
                if (!IsAdministrator) throw new InvalidOperationException("双网操作需要管理员权限；不会自动提权。");
                ValidateResource(resource); ValidateValue(resource, value);
                if (resource.Kind == DualResourceKind.Nrpt) sessionOwners.Add(resource.Owner);
                // One command pays a physical-identity check (two WMI queries,
                // about 2s on this machine), a competing-route scan and a readback.
                // A single write used to allow 20s, which a busy or tunnel-modified
                // route table could exceed; the timeout then surfaced as
                // worker_timeout:send and left the session pending.
                DualValueData result = Execute<DualValueData>(BuildResourceScript(resource, "write", value), 20000, false, "write." + resource.Kind);
                string refusal = resource.Kind == DualResourceKind.Metric4 ? "metric_concurrent_change" :
                    resource.Kind == DualResourceKind.Route4 ? "existing_route_not_owned" : "existing_nrpt_not_claimed";
                if (result.Value == "no_write:" + refusal)
                {
                    observed.Remove(ResourceKey(resource));
                    return false;
                }
                if (!DualNetworkRuntime.ResourceValuesEqual(resource, result.Value, value)) throw new InvalidOperationException("写入后读回不一致，保留恢复记录。");
                observed[ResourceKey(resource)] = result.Value;
                return true;
            }
        }

        public void Remove(DualResource resource)
        {
            lock (sync)
            {
                if (!IsAdministrator) throw new InvalidOperationException("清理双网设置需要管理员权限；不会自动提权。");
                ValidateResource(resource);
                if (resource.Kind == DualResourceKind.Metric4) throw new InvalidOperationException("接口跃点不能删除；必须恢复原值。");
                DualValueData result = Execute<DualValueData>(BuildResourceScript(resource, "remove", null), 20000, false, "remove." + resource.Kind);
                if (result.Value != null) throw new InvalidOperationException("移除后仍有对应设置，保留恢复记录。");
                observed[ResourceKey(resource)] = null;
            }
        }

        private static string TryGuid(string text)
        { Guid value; return Guid.TryParse(text, out value) && value != Guid.Empty ? value.ToString("D") : null; }
        private static string CanonicalGuid(string text)
        { string value = TryGuid(text); if (value == null) throw new ArgumentException("必须提供有效接口 GUID。"); return value; }
        private static string Q(string text) { return "'" + (text ?? "").Replace("'", "''") + "'"; }
        private static string ResourceKey(DualResource resource)
        { return resource.Kind + "|" + (TryGuid(resource.InterfaceId) ?? "") + "|" + resource.Destination + "|" + resource.NextHop + "|" + (resource.Namespace ?? "").ToLowerInvariant() + "|" + resource.Owner; }
        private static string SafeIp(string text)
        {
            uint value; string canonical;
            if (!PlanningValidation.TrySafeIpv4(text, out value, out canonical) || text != canonical) throw new ArgumentException("必须提供规范且安全的 IPv4 地址。");
            return canonical;
        }
        private static void ValidateOwner(string owner)
        {
            if (owner == null || !owner.StartsWith(OwnerPrefix, StringComparison.Ordinal) || TryGuid(owner.Substring(OwnerPrefix.Length)) == null)
                throw new ArgumentException("缺少有效的本次会话所有权标识。");
        }

        private static void ValidateResource(DualResource resource)
        {
            if (resource == null || !Enum.IsDefined(typeof(DualResourceKind), resource.Kind)) throw new ArgumentException("无效资源。");
            if (resource.Kind != DualResourceKind.Nrpt) CanonicalGuid(resource.InterfaceId);
            if (resource.Kind == DualResourceKind.Route4)
            {
                uint first, last; string canonical;
                if (!PlanningValidation.TryCidr(resource.Destination, out first, out last, out canonical) || canonical != resource.Destination)
                    throw new ArgumentException("路由目标必须为规范 IPv4 前缀，禁止默认路由和伪地址。");
                if (resource.NextHop != "0.0.0.0") SafeIp(resource.NextHop);
            }
            if (resource.Kind == DualResourceKind.Nrpt)
            {
                ValidateOwner(resource.Owner);
                string ns = resource.Namespace;
                if (string.IsNullOrEmpty(ns) || ns.Length > 254 || !Regex.IsMatch(ns, @"^\.?[a-z0-9-]+(?:\.[a-z0-9-]+)+$", RegexOptions.IgnoreCase))
                    throw new ArgumentException("NRPT 只接受明确域名或后缀，不接受命令或 URL。");
            }
        }

        private static void ValidateValue(DualResource resource, string value)
        {
            Match match;
            if (resource.Kind == DualResourceKind.Metric4)
            {
                match = Regex.Match(value ?? "", @"^automatic=([01]);metric=([1-9][0-9]{0,4})$");
                if (!match.Success || int.Parse(match.Groups[2].Value, CultureInfo.InvariantCulture) > 9999) throw new ArgumentException("无效接口跃点值。");
            }
            else if (resource.Kind == DualResourceKind.Route4)
            {
                match = Regex.Match(value ?? "", @"^metric=([1-9][0-9]{0,3})$");
                if (!match.Success) throw new ArgumentException("无效路由跃点值。");
            }
            else if (value != "server=127.0.0.1;owner=" + resource.Owner) throw new ArgumentException("NRPT 仅允许指向本地 DNS 和本会话标识。");
        }

        private string IdentityGuard(DualResource resource, bool writing)
        {
            string id = CanonicalGuid(resource.InterfaceId); DualAdapterData bound;
            if (!bindings.TryGetValue(id, out bound) || !bound.IsPhysical) throw new InvalidOperationException("请先读取并确认物理接口快照。");
            if (resource.Kind == DualResourceKind.Route4 && writing)
            {
                if (!bound.IsUp) throw new InvalidOperationException("指定路由接口已离线。");
                if (resource.NextHop == "0.0.0.0")
                {
                    uint address, first, last; string canonical;
                    if (bound.PrefixLength < 1 || bound.PrefixLength > 31 || !PlanningValidation.TryIpv4(bound.Address, out address, out canonical) ||
                        !PlanningValidation.TryCidr(resource.Destination, out first, out last, out canonical)) throw new InvalidOperationException("On-link 路由无法核验。");
                    uint mask = PlanningValidation.Mask(bound.PrefixLength);
                    if ((first & mask) != (address & mask) || (last & mask) != (address & mask)) throw new InvalidOperationException("On-link 路由不在指定接口子网内。");
                }
                else if (resource.NextHop != bound.Gateway) throw new InvalidOperationException("路由下一跳不属于已确认接口。");
            }
            // The WMI cross-check is the expensive part of a command but it is what ties a
            // route or DNS rule to a real physical adapter, so every command keeps it.
            // It is deliberately not cached: a stale entry would let a swapped or
            // virtualised adapter pass the identity check.
            string guard = "$id=" + Q(id) + ";$ix=" + bound.Index.ToString(CultureInfo.InvariantCulture) + ";\n" +
                "$a=@(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.InterfaceGuid.ToString().Trim('{}') -ieq $id });" +
                "if($a.Count -ne 1 -or [int]$a[0].ifIndex -ne $ix){throw 'interface_identity_changed'};" +
                "$hw=@(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' -ErrorAction Stop | Where-Object { $_.GUID -and $_.GUID.Trim('{}') -ieq $id -and [int]$_.InterfaceIndex -eq $ix });" +
                "if($hw.Count -ne 1){throw 'physical_identity_unverified'};\n";
            if (writing && resource.Kind != DualResourceKind.Metric4)
            {
                guard += "if([string]$a[0].Status -ne 'Up'){throw 'interface_disconnected'};" +
                    "$ip=@(Get-NetIPAddress -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.IPAddress -eq " + Q(bound.Address) + " -and [int]$_.PrefixLength -eq " + bound.PrefixLength + " -and $_.AddressState -eq 'Preferred' });if($ip.Count -ne 1){throw 'interface_address_changed'};\n";
                guard += GatewayDnsGuard(bound);
            }
            return guard;
        }

        private string ConnectedRoleGuard(string role)
        {
            string id = CanonicalGuid(role); DualAdapterData bound;
            if (!bindings.TryGetValue(id, out bound) || !bound.IsPhysical || !bound.IsUp) throw new InvalidOperationException("DNS 策略要求两个物理接口已连接。");
            return IdentityGuard(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = id }, false) +
                "if([string]$a[0].Status -ne 'Up'){throw 'interface_disconnected'};" +
                "$ip=@(Get-NetIPAddress -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {$_.IPAddress -eq " + Q(bound.Address) + " -and [int]$_.PrefixLength -eq " + bound.PrefixLength + " -and $_.AddressState -eq 'Preferred'});if($ip.Count -ne 1){throw 'interface_address_changed'};\n" + GatewayDnsGuard(bound);
        }

        private static string GatewayDnsGuard(DualAdapterData bound)
        {
            string expectedDns = string.Join(",", (bound.DnsServers ?? new List<string>()).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToArray());
            return "$gateNow=@(Get-NetRoute -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'} | Sort-Object RouteMetric);" +
                "if($gateNow.Count -lt 1 -or [string]$gateNow[0].NextHop -cne " + Q(bound.Gateway) + "){throw 'interface_gateway_changed'};" +
                "$dnsNow=@(Get-DnsClientServerAddress -InterfaceIndex $ix -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object {$_.ServerAddresses} | Sort-Object -Unique);" +
                "if(($dnsNow -join ',') -cne " + Q(expectedDns) + "){throw 'interface_dns_changed'};\n";
        }

        public string BuildResourceScript(DualResource resource, string operation, string value)
        { return BuildResourceScriptCore(resource, operation, value, false); }

        private string BuildResourceScriptCore(DualResource resource, string operation, string value, bool cleanupRead)
        {
            ValidateResource(resource);
            if (cleanupRead && (resource.Kind != DualResourceKind.Route4 || operation != "read" || value != null))
                throw new ArgumentException("Cleanup observation cannot authorize a different resource or mutation.");
            if (operation != "read" && operation != "write" && operation != "remove") throw new ArgumentException("Unknown operation.");
            if (operation == "write") ValidateValue(resource, value);
            StringBuilder script = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n");
            if (resource.Kind != DualResourceKind.Nrpt) script.Append(IdentityGuard(resource, operation == "write"));
            string expected = null;
            if (operation != "read" && !observed.TryGetValue(ResourceKey(resource), out expected))
                throw new InvalidOperationException("操作前必须读取当前资源；不接受未经核验的写入或删除。");
            if (operation == "write" && resource.Kind != DualResourceKind.Metric4 && expected != null)
                throw new InvalidOperationException("已有资源只能借用，不允许重新认领或覆盖。");
            if (resource.Kind == DualResourceKind.Metric4)
            {
                if (operation == "remove") throw new ArgumentException("Metrics cannot be removed.");
                script.Append("function Read-Current { $p=@(Get-NetIPInterface -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);if($p.Count -ne 1){throw 'ambiguous_ip_interface'};$auto=0;if([string]$p[0].AutomaticMetric -eq 'Enabled'){$auto=1};return ('automatic='+$auto+';metric='+[int]$p[0].InterfaceMetric) };\n");
                if (operation == "write")
                {
                    Match m = Regex.Match(value, @"^automatic=([01]);metric=(\d+)$");
                    script.Append("$before=Read-Current;$expected=").Append(Q(expected)).Append(";if($before -cne $expected -and -not ($before -match '^automatic=1;metric=[1-9][0-9]{0,3}$' -and $expected -match '^automatic=1;metric=[1-9][0-9]{0,3}$')){").Append(RefuseBeforeWrite("metric_concurrent_change")).Append("};Set-NetIPInterface -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore");
                    // Supplying InterfaceMetric itself disables AutomaticMetric.
                    // Restore automatic policy without forcing its old computed
                    // number; the readback comparison already allows recalculation.
                    if (m.Groups[1].Value == "1") script.Append(" -AutomaticMetric Enabled");
                    else script.Append(" -AutomaticMetric Disabled -InterfaceMetric ").Append(m.Groups[2].Value);
                    script.Append(" -ErrorAction Stop;\n");
                }
                script.Append("$v=Read-Current;");
            }
            else if (resource.Kind == DualResourceKind.Route4)
            {
                if (operation == "write") script.Append("$beforeWrite=$true;\n");
                script.Append("$destination=").Append(Q(resource.Destination)).Append(";$next=").Append(Q(resource.NextHop)).Append(";\n")
                    .Append("function Read-Routes { $rows=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq $destination });\n");
                // No destination may exist before creation. The readback still
                // requires an exact tuple and rejects every competing path.
                if (operation == "write") script.Append("if($beforeWrite){return @($rows)};\n");
                if (operation != "remove" && !cleanupRead)
                    script.Append("if(@($rows|Where-Object {$_.InterfaceIndex -ne $ix -or $_.NextHop -ne $next}).Count -gt 0){throw 'conflicting_destination_route'};\n");
                script.Append("return @($rows|Where-Object { $_.InterfaceIndex -eq $ix -and $_.NextHop -eq $next }) };\n");
                if (operation == "remove") script.Append("$r=@(Read-Routes);if($r.Count -gt 1){throw 'ambiguous_exact_route'};\n");
                if (operation == "write")
                {
                    string metric = value.Substring("metric=".Length);
                    script.Append("$r=@(Read-Routes);$beforeWrite=$false;if($r.Count -gt 0){").Append(RefuseBeforeWrite("existing_route_not_owned")).Append("}else{New-NetRoute -AddressFamily IPv4 -InterfaceIndex $ix -DestinationPrefix $destination -NextHop $next -RouteMetric ")
                        .Append(metric).Append(" -PolicyStore ActiveStore -ErrorAction Stop | Out-Null};\n");
                }
                else if (operation == "remove")
                    script.Append("if($r.Count -eq 1){if(('metric='+[int]$r[0].RouteMetric) -cne ").Append(Q(expected)).Append("){throw 'route_concurrent_change'};$r[0] | Remove-NetRoute -Confirm:$false -ErrorAction Stop};\n");
                script.Append("$r=@(Read-Routes);if($r.Count -gt 1){throw 'ambiguous_exact_route'};$v=$null;if($r.Count -eq 1){$v='metric='+[int]$r[0].RouteMetric};");
            }
            else
            {
                script.Append("$ns=").Append(Q(resource.Namespace.ToLowerInvariant())).Append(";$owner=").Append(Q(resource.Owner)).Append(";\n")
                    .Append("function Read-Nrpt { return @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { @($_.Namespace) -icontains $ns }) };\n");
                if (operation == "remove") script.Append("$r=@(Read-Nrpt);if($r.Count -gt 1){throw 'ambiguous_nrpt_namespace'};\n");
                if (operation == "write")
                {
                    foreach (string role in new[] { CorporateAdapterId, InternetAdapterId })
                    {
                        if (TryGuid(role) == null) throw new InvalidOperationException("写入 DNS 策略前必须确认两个物理接口。");
                        script.Append(ConnectedRoleGuard(role));
                    }
                    script.Append("$r=@(Read-Nrpt);if($r.Count -gt 0){").Append(RefuseBeforeWrite("existing_nrpt_not_claimed")).Append("};Add-DnsClientNrptRule -Namespace $ns -NameServers '127.0.0.1' -Comment $owner -DisplayName $owner -ErrorAction Stop | Out-Null;\n");
                }
                else if (operation == "remove")
                    script.Append("if($r.Count -eq 1){if(").Append(Q(expected)).Append(" -cne ('server=127.0.0.1;owner='+$owner) -or $r[0].Comment -cne $owner -or @($r[0].Namespace).Count -ne 1 -or [string]$r[0].NameServers -ne '127.0.0.1'){throw 'nrpt_ownership_conflict'};Remove-DnsClientNrptRule -Name $r[0].Name -Force -ErrorAction Stop};\n");
                script.Append("$r=@(Read-Nrpt);if($r.Count -gt 1){throw 'ambiguous_nrpt_namespace'};$v=$null;if($r.Count -eq 1){$v='server='+(@($r[0].NameServers)-join ',')+';owner='+[string]$r[0].Comment};");
            }
            script.Append("Write-Output ('DUAL_JSON:'+(@{Value=$v}|ConvertTo-Json -Compress -Depth 4));");
            return script.ToString();
        }

        public static string BuildCaptureScript(IEnumerable<string> owners)
        {
            return BuildCaptureScript(owners, null);
        }

        private static string BuildCaptureScript(IEnumerable<string> owners, DualResource[] known)
        {
            string wanted = known == null ? "" : string.Join(",", known.Select(r => Q(r.Destination)).ToArray());
            string[] validOwners = (owners ?? new string[0]).ToArray(); foreach (string owner in validOwners) ValidateOwner(owner);
            return "$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;$auditPrefixes=@(" + wanted + ");$owned=@(" + string.Join(",", validOwners.Select(Q).ToArray()) + ");\n" + @"
try {
$captureStage='physical_adapters';
$physical=@(Get-NetAdapter -Physical -ErrorAction Stop);
$captureStage='hardware_identity';
$hardware=@(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' -ErrorAction Stop);
$captureStage='all_adapters';
$all=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop);
$captureStage='ipv4_interfaces';
$ipif=@(Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
$captureStage='ipv4_routes';
$routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
# Reuse only requested rows of this ActiveStore snapshot. Never log addresses.
$readback=@();
if($auditPrefixes.Count -gt 0){
 $targets=@{};foreach($prefix in $auditPrefixes){$targets[$prefix]=$true}
 foreach($entry in $routes){
  $destination=[string]$entry.DestinationPrefix;
  if($targets.ContainsKey($destination)){
   if($readback.Count -ge 1024){$readback=$null;break};
   $readback+=@{Destination=$destination;Index=[int]$entry.InterfaceIndex;Metric=[int]$entry.RouteMetric;NextHop=[string]$entry.NextHop};
  }
 }
};
$broad4=@($routes|Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1')});
foreach($r in $broad4){if(@($all|Where-Object {$_.ifIndex -eq $r.InterfaceIndex}).Count -ne 1){throw 'ipv4_route_interface_unknown'}};
function Read-Ipv4Signature([int]$index){
 $rows=@($broad4|Where-Object {$_.InterfaceIndex -eq $index}|Sort-Object DestinationPrefix,NextHop,RouteMetric);
 return (@($rows|ForEach-Object {[string]$_.DestinationPrefix+'|'+[string]$_.NextHop+'|'+[string]$_.RouteMetric}) -join ';')
}
$captureStage='ipv6_routes';
$routes6=@(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction Stop);
$captureStage='ipv6_interfaces';
$ipif6=@(Get-NetIPInterface -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction Stop);
$captureStage='ipv6_evidence';
$broad6=@($routes6|Where-Object {$_.DestinationPrefix -in @('::/0','::/1','8000::/1','2000::/3')});
foreach($r in $broad6){
 if(@($all|Where-Object {$_.ifIndex -eq $r.InterfaceIndex}).Count -ne 1){throw 'ipv6_route_interface_unknown'};
 if(@($ipif6|Where-Object {$_.InterfaceIndex -eq $r.InterfaceIndex}).Count -ne 1){throw 'ipv6_route_metric_unknown'}
}
function Read-Ipv6Signature([int]$index){
 $rows=@($broad6|Where-Object {$_.InterfaceIndex -eq $index}|Sort-Object DestinationPrefix,NextHop,RouteMetric);
 if($rows.Count -eq 0){return ''};
 $if6=@($ipif6|Where-Object {$_.InterfaceIndex -eq $index});
 if($if6.Count -ne 1){throw 'ipv6_route_metric_unknown'};
 return (@($rows|ForEach-Object {[string]$_.DestinationPrefix+'|'+[string]$_.NextHop+'|'+[string]$_.RouteMetric+'|'+[string]$if6[0].InterfaceMetric}) -join ';')
}
$captureStage='ipv4_addresses';
$addresses=@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
$captureStage='dns_servers';
$dns=@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop);
$captureStage='adapter_fields';
$items=@();$defaults=@();
foreach($a in $physical){
 $id=$a.InterfaceGuid.ToString().Trim('{}').ToLowerInvariant();$ix=[int]$a.ifIndex;
 $hw=@($hardware|Where-Object {$_.GUID -and $_.GUID.Trim('{}') -ieq $id -and [int]$_.InterfaceIndex -eq $ix});
 $ips=@($addresses|Where-Object {$_.InterfaceIndex -eq $ix -and $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource});
 $gate=@($routes|Where-Object {$_.InterfaceIndex -eq $ix -and $_.DestinationPrefix -eq '0.0.0.0/0'}|Sort-Object RouteMetric);
 $v4=@($ipif|Where-Object {$_.InterfaceIndex -eq $ix});$metric=0;$auto=0;if($v4.Count -eq 1){$metric=[int]$v4[0].InterfaceMetric;if([string]$v4[0].AutomaticMetric -eq 'Enabled'){$auto=1}};
 $ip='';$prefix=0;if($ips.Count -eq 1){$ip=[string]$ips[0].IPAddress;$prefix=[int]$ips[0].PrefixLength};
 $gateway='';if($gate.Count -ge 1){$gateway=[string]$gate[0].NextHop};
 $servers=@($dns|Where-Object {$_.InterfaceIndex -eq $ix}|ForEach-Object {$_.ServerAddresses});
 $kind='Other';if([int]$a.NdisPhysicalMedium -in @(1,9)){$kind='Wifi'}elseif([int]$a.NdisPhysicalMedium -eq 14 -or ($hw.Count -eq 1 -and [int]$hw[0].AdapterTypeID -eq 0)){$kind='Ethernet'};
 $up=([string]$a.Status -eq 'Up');$signature6=Read-Ipv6Signature $ix;$v6=-not [string]::IsNullOrEmpty($signature6);
 $items+=@{Id=$id;Name=[string]$a.Name;Index=$ix;Kind=$kind;IsUp=$up;IsPhysical=($hw.Count -eq 1);Address=$ip;PrefixLength=$prefix;Gateway=$gateway;DnsServers=$servers;Ipv4RouteSignature=(Read-Ipv4Signature $ix);HasIpv6Default=$v6;Ipv6RouteSignature=$signature6;Metric=$metric;Automatic=$auto};
}
$physicalIds=@($items|Where-Object {$_.IsPhysical}|ForEach-Object {$_.Id});
# Retain non-selectable broad-route evidence, including generically named VPNs.
foreach($a in $all){
 $id=$a.InterfaceGuid.ToString().Trim('{}').ToLowerInvariant();$ix=[int]$a.ifIndex;
 $signature4=Read-Ipv4Signature $ix;$signature6=Read-Ipv6Signature $ix;$v6=-not [string]::IsNullOrEmpty($signature6);
 if(($v6 -or -not [string]::IsNullOrEmpty($signature4)) -and @($items|Where-Object {$_.Id -eq $id}).Count -eq 0){
  $items+=@{Id=$id;Name=[string]$a.Name;Index=$ix;Kind='Other';IsUp=([string]$a.Status -eq 'Up');IsPhysical=$false;Address='';PrefixLength=0;Gateway='';DnsServers=@();Ipv4RouteSignature=$signature4;HasIpv6Default=$v6;Ipv6RouteSignature=$signature6;Metric=0;Automatic=0}
 }
}
$captureStage='default_egress';
foreach($r in @($routes|Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'})){
 $a=@($all|Where-Object {$_.ifIndex -eq $r.InterfaceIndex -and [string]$_.Status -eq 'Up'});$p=@($ipif|Where-Object {$_.InterfaceIndex -eq $r.InterfaceIndex});
 if($a.Count -eq 1 -and $p.Count -eq 1){$defaults+=@{Id=$a[0].InterfaceGuid.ToString().Trim('{}').ToLowerInvariant();Cost=([long]$r.RouteMetric+[long]$p[0].InterfaceMetric)}}
}
$captureStage='system_proxy';
$proxy=Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop;
$proxyActive=$false;if($proxy.PSObject.Properties.Name -contains 'ProxyEnable'){$proxyActive=([int]$proxy.ProxyEnable -ne 0)};
if($proxy.PSObject.Properties.Name -contains 'AutoConfigURL'){$proxyActive=$proxyActive -or -not [string]::IsNullOrWhiteSpace([string]$proxy.AutoConfigURL)};
if($proxy.PSObject.Properties.Name -contains 'AutoDetect'){$proxyActive=$proxyActive -or [int]$proxy.AutoDetect -ne 0};
$captureStage='tunnel_state';
# A VPN-like virtual adapter that is Up. This alone is only 'a tunnel exists'.
$tunnelAdapterIndexes=@($all|Where-Object {[string]$_.Status -eq 'Up' -and -not $_.HardwareInterface -and ($_.Name+' '+$_.InterfaceDescription) -match '(?i)fastlink|atrust|sangfor|wireguard|wintun|vpn|tunnel|\btap\b|\btun\b'}|ForEach-Object {[int]$_.ifIndex});
$tunnel=$tunnelAdapterIndexes.Count -gt 0;
$broad=@($routes|Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1')}|ForEach-Object {[int]$_.InterfaceIndex});
# Does the tunnel actually take over egress? Only a broad default route owned
# by a non-physical, VPN-like adapter means yes. A split-tunnel VPN that
# installs only exact /32 routes leaves the physical default exit in place.
$tunnelOwnsDefault=$false;
foreach($ix in $tunnelAdapterIndexes){if($broad -contains [int]$ix){$tunnelOwnsDefault=$true}};
foreach($a in $all){if([string]$a.Status -eq 'Up' -and $broad -contains [int]$a.ifIndex -and $physicalIds -notcontains $a.InterfaceGuid.ToString().Trim('{}').ToLowerInvariant()){$tunnel=$true;$tunnelOwnsDefault=$true}};
$captureStage='nrpt_local';$nrpt=@(Get-DnsClientNrptRule -ErrorAction Stop);
$captureStage='nrpt_effective';$effective=@(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop);
$captureStage='dns_policy';
$foreign=@($nrpt|Where-Object {$owned -cnotcontains [string]$_.Comment}).Count -gt 0;
# Use a fast index only for single, unique, exact session rules. Preserve
# existing foreign-policy checks for ambiguous or non-standard rows.
$policyProof='';$byNamespace=@{};$seenPolicies=@{};$sessionMarker='';
$indexed=(-not $foreign -and $nrpt.Count -le 4096);
if($indexed){
 foreach($rule in $nrpt){
  $domain=[string]$rule.Namespace;
  if(@($rule.Namespace).Count -ne 1 -or $domain -cnotmatch '^[A-Za-z0-9.-]{1,255}$' -or
     @($rule.NameServers).Count -ne 1 -or [string]$rule.NameServers -cne '127.0.0.1' -or
     $byNamespace.ContainsKey($domain) -or ($sessionMarker -and $sessionMarker -cne [string]$rule.Comment)){
    $indexed=$false;break
  }
  $byNamespace[$domain]=$true;$sessionMarker=[string]$rule.Comment
 }
}
$exactPolicies=($indexed -and $effective.Count -eq $nrpt.Count);
foreach($policy in $effective){
 $effectiveServers=@();if($policy.PSObject.Properties.Name -contains 'NameServers'){$effectiveServers=@($policy.NameServers|ForEach-Object {([string]$_).Split(@(',',';',' '),[StringSplitOptions]::RemoveEmptyEntries)})};
 $effectiveOwned=($effectiveServers.Count -eq 1 -and $effectiveServers[0] -ceq '127.0.0.1');
 if($policy.PSObject.Properties.Name -contains 'DirectAccessEnabled'){if($policy.DirectAccessEnabled){$effectiveOwned=$false}};
 if(@($policy.Namespace).Count -ne 1){$exactPolicies=$false}
 foreach($ns in @($policy.Namespace)){
  if($indexed){
   $key=[string]$ns
   if(-not $byNamespace.ContainsKey($key) -or -not $effectiveOwned){$foreign=$true}
   if($seenPolicies.ContainsKey($key) -or $key -cnotmatch '^[A-Za-z0-9.-]{1,255}$'){$exactPolicies=$false}
   $seenPolicies[$key]=$true
  }else{
   $matching=@($nrpt|Where-Object {$owned -ccontains [string]$_.Comment -and @($_.Namespace) -icontains $ns -and [string]$_.NameServers -eq '127.0.0.1'});
   if($matching.Count -ne 1 -or -not $effectiveOwned){$foreign=$true}
  }
 }
};
# Return only an aggregate, never a DNS name or the list. Empty has a
# different representation from an unverified or absent observation.
if($exactPolicies -and -not $foreign -and $seenPolicies.Count -eq $nrpt.Count){
 if(!$nrpt.Count){$policyProof='empty'}
 else{
  try {
   [string[]]$orderedNames=@($byNamespace.Keys|ForEach-Object {$_.ToLowerInvariant()});
   [Array]::Sort($orderedNames,[StringComparer]::Ordinal);
   $hash=[System.Security.Cryptography.SHA256]::Create();
   try{$policyProof=[Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($sessionMarker+'|'+($orderedNames -join '|'))))}
   finally{$hash.Dispose()}
  }catch{$policyProof=''}
 }
}
$captureStage='encode';
Write-Output ('DUAL_JSON:'+(@{Adapters=$items;Defaults=$defaults;Readback=$readback;PolicyProof=$policyProof;SystemProxyActive=$proxyActive;TunnelActive=$tunnel;TunnelOwnsDefaultRoute=$tunnelOwnsDefault;OtherDnsPolicyPresent=$foreign}|ConvertTo-Json -Compress -Depth 7));
} catch {
 # A fixed failure envelope, never an empty successful network or exception text.
 Write-Output ('DUAL_JSON:'+(@{CaptureFailureStage=$captureStage}|ConvertTo-Json -Compress));
}
";
        }
    }

    // A corrupt or foreign journal is a hard error, never an empty state.
    public sealed partial class DualFileJournal : IDualJournal, IDualConditionalJournal, IDualConditionalDelete
    {
        private readonly string path;
        private readonly object sync = new object();
        public string JournalPath { get { return path; } }
        public DualFileJournal() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FastLinkDirectTool", "dual-session.json")) { }
        public DualFileJournal(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !Path.IsPathRooted(filePath)) throw new ArgumentException("Journal needs an absolute path.");
            path = Path.GetFullPath(filePath);
            if (!string.Equals(Path.GetFileName(path), "dual-session.json", StringComparison.Ordinal)) throw new ArgumentException("Unexpected journal filename.");
        }

        private void CheckPath()
        {
            string directory = Path.GetDirectoryName(path);
            // The OS may legitimately redirect LocalAppData/Temp (packaged apps
            // and migrated profiles). Reject redirection of our owned leaf,
            // not the trusted parent selected by the OS or test harness.
            DirectoryInfo d = new DirectoryInfo(directory);
            if (d.Exists && (d.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Journal directory is redirected; refusing access.");
            if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new IOException("Journal file is redirected.");
        }

        private static void Validate(DualJournalDocument document)
        {
            if (document == null || document.Version != 1 || string.IsNullOrWhiteSpace(document.Scope) ||
                string.IsNullOrWhiteSpace(document.Phase) || document.Generation < 0 || document.Entries == null || document.Entries.Count > 10000)
                throw new InvalidDataException("双网恢复记录无效；不会跳过清理状态。");
            Guid owner;
            const string prefix = "FastLinkDirectTool.DualNetwork:";
            if (document.Owner == null || !document.Owner.StartsWith(prefix, StringComparison.Ordinal) ||
                !Guid.TryParse(document.Owner.Substring(prefix.Length), out owner) || owner == Guid.Empty)
                throw new InvalidDataException("双网恢复记录缺少有效会话所有权。");
            foreach (DualJournalEntry entry in document.Entries)
                if (entry == null || entry.Resource == null || !Enum.IsDefined(typeof(DualResourceKind), entry.Resource.Kind))
                    throw new InvalidDataException("双网恢复条目无效。");
                else if (entry.Resource.Kind == DualResourceKind.Nrpt && entry.Resource.Owner != document.Owner)
                    throw new InvalidDataException("恢复记录中的 DNS 所有权不一致。");
        }

        public DualJournalDocument Load()
        {
            lock (sync)
            {
                CheckPath(); if (!File.Exists(path)) return null;
                using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                    return ReadDocument(input);
            }
        }

        private DualJournalDocument ReadDocument(Stream input)
        {
            try
            {
                if (input.Length < 2 || input.Length > 4 * 1024 * 1024) throw new InvalidDataException("恢复记录大小异常。");
                byte[] source = new byte[(int)input.Length];
                int offset = 0, read;
                while (offset < source.Length && (read = input.Read(source, offset, source.Length - offset)) > 0) offset += read;
                if (offset != source.Length) throw new EndOfStreamException();
                string json;
                using (var reader = new StreamReader(new MemoryStream(source, false), Encoding.UTF8, true))
                    json = reader.ReadToEnd();
                var document = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024, RecursionLimit = 32 }.Deserialize<DualJournalDocument>(json);
                Validate(document);
                document.LoadedBytesSha256 = ArchiveDigest(source);
                // Retain the very first observation across rechecks. In particular
                // preserve edits to unknown fields during recovery after restart.
                if (committedFingerprint == null)
                {
                    committedFingerprint = DualJournalFingerprint.Compute(document);
                    committedBytes = document.LoadedBytesSha256;
                }
                return document;
            }
            catch (Exception error) { throw new InvalidDataException("双网恢复记录损坏；保留原文件并停止自动操作。", error); }
        }

        private string committedFingerprint;
        private string committedBytes;

        // Each instance has its own sync object. Serialize all cooperating writers
        // by path, including recovery and retirement in other processes. Do not
        // wait on another writer from a DNS callback or remove an existing lock.
        private FileStream AcquireWriter()
        {
            CheckPath();
            return new FileStream(path + ".write.lock", FileMode.CreateNew, FileAccess.ReadWrite,
                FileShare.None, 1, FileOptions.DeleteOnClose);
        }

        private void RequireExpected(DualJournalDocument previous, string expected)
        {
            if ((previous == null ? null : DualJournalFingerprint.Compute(previous)) != expected ||
                (previous != null && committedFingerprint == expected && committedBytes != previous.LoadedBytesSha256))
                throw new InvalidDataException("会话记录已变化，保留现有文件。");
        }

        public void Save(DualJournalDocument document)
        {
            SaveCore(document, false, null);
        }

        public void SaveIfUnchanged(DualJournalDocument document, string expectedFingerprint)
        {
            SaveCore(document, true, expectedFingerprint);
        }

        private void SaveCore(DualJournalDocument document, bool conditional, string expected)
        {
            lock (sync)
            {
                Validate(document); CheckPath();
                byte[] bytes = new UTF8Encoding(false).GetBytes(new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 }.Serialize(document));
                if (bytes.Length > 4 * 1024 * 1024) throw new InvalidDataException("Journal too large.");
                string fingerprint = DualJournalFingerprint.Compute(document);
                string digest = ArchiveDigest(bytes);
                string directory = Path.GetDirectoryName(path); Directory.CreateDirectory(directory); CheckPath();
                string temporary = Path.Combine(directory, "dual-session." + Guid.NewGuid().ToString("N") + ".tmp");
                using (AcquireWriter())
                try
                {
                    using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                    { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
                    // Compare the previous state AFTER the slow flush. Deny in-place
                    // writers until Replace commits. Move cannot clobber a new file.
                    CheckPath();
                    if (File.Exists(path))
                    {
                        using (var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                        {
                            DualJournalDocument previous = ReadDocument(held);
                            if (conditional) RequireExpected(previous, expected);
                            if (previous == null || previous.Scope != document.Scope || previous.Owner != document.Owner || previous.Generation > document.Generation)
                                throw new InvalidDataException("不允许覆盖其他会话或更新代次的恢复记录。");
                            // A non-cooperating editor could rename a replacement
                            // over the path. Keep the displaced bytes until they
                            // are proven to be precisely the document we read.
                            string displaced = temporary + ".previous";
                            File.Replace(temporary, path, displaced);
                            CheckPath();
                            if ((File.GetAttributes(displaced) & FileAttributes.ReparsePoint) != 0)
                                throw new InvalidDataException("保存时路径改变，保留冲突副本。");
                            using (var original = new FileStream(displaced, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                            {
                                if (ReadDocument(original).LoadedBytesSha256 != previous.LoadedBytesSha256)
                                    throw new InvalidDataException("保存时发现并发替换，保留 .previous 冲突副本。");
                            }
                            File.Delete(displaced);
                        }
                    }
                    else
                    {
                        if (conditional) RequireExpected(null, expected);
                        File.Move(temporary, path);
                    }
                    committedFingerprint = fingerprint;
                    committedBytes = digest;
                }
                finally { if (File.Exists(temporary)) File.Delete(temporary); }
            }
        }

        public void Delete()
        {
            DeleteCore(null);
        }

        public void DeleteIfUnchanged(string expectedFingerprint)
        {
            if (string.IsNullOrEmpty(expectedFingerprint)) throw new InvalidDataException("缺少已确认的记录。");
            DeleteCore(expectedFingerprint);
        }

        private void DeleteCore(string expected)
        {
            lock (sync)
            {
                CheckPath();
                if (!File.Exists(path) && expected == null) return;
                using (AcquireWriter()) DeleteVerifiedHandle(expected);
                if (File.Exists(path)) throw new IOException("恢复记录删除后仍然存在。");
                committedFingerprint = committedBytes = null;
            }
        }
    }
}
