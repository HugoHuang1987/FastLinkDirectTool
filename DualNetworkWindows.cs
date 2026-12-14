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

    internal sealed class DualCaptureData
    {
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
                    case "read.Nrpt": case "write.Nrpt": case "remove.Nrpt": break;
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
    public sealed class DualNetworkWindowsPlatform : IDualNetworkPlatform, IDualCleanupReadPlatform, IDualBatchNrptPlatform, IDualBatchRoutePlatform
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
        // Routes that already existed with the wanted tuple and were borrowed, not
        // created. Cleanup must not delete these.
        internal readonly HashSet<string> BorrowedRoutes = new HashSet<string>(StringComparer.Ordinal);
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
            lock (sync)
            {
                Stopwatch timer = timing == null ? null : Stopwatch.StartNew();
                DualCommandResult result = null;
                bool verified = false;
                string stage = "build_script";
                try
                {
                string script = BuildCaptureScript(sessionOwners);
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
                string value = Execute<DualValueData>(BuildResourceScript(resource, "read", null), 15000, true, "read." + resource.Kind).Value;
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

        private string BuildRouteBatchScript(IList<DualRouteSpec> routes)
        {
                if (!IsAdministrator) throw new InvalidOperationException("双网操作需要管理员权限；不会自动提权。");
                StringBuilder script = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n");
                // One identity guard per distinct interface used by the batch.
                List<string> guarded = new List<string>();
                foreach (DualRouteSpec spec in routes)
                {
                    string id = CanonicalGuid(spec.InterfaceId);
                    if (id == null) throw new InvalidOperationException("路由接口未确认");
                    if (guarded.Contains(id, StringComparer.OrdinalIgnoreCase)) continue;
                    guarded.Add(id);
                    script.Append(IdentityGuard(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = id }, false));
                }
                script.Append("$want=@();\n");
                foreach (DualRouteSpec spec in routes)
                {
                    DualAdapterData bound = bindings[CanonicalGuid(spec.InterfaceId)];
                    script.Append("$want+=(@{ix=").Append(bound.Index.ToString(CultureInfo.InvariantCulture))
                        .Append(";d=").Append(Q(spec.Destination))
                        .Append(";n=").Append(Q(spec.NextHop))
                        .Append(";m=").Append(spec.Metric.ToString(CultureInfo.InvariantCulture)).Append(";made=$false});\n");
                }
                // Classify every destination from a single enumeration, then write.
                script.Append(@"$all=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
# A destination already present on the same interface is borrowable: the adapter
# own on-link subnet routes (next hop 0.0.0.0) legitimately collide with a
# corporate CIDR, and the per-route path borrows them instead of failing. Only a
# different interface, or the same interface with a conflicting explicit next hop,
# is a real conflict.
$bad=@();foreach($w in $want){$hit=@($all|Where-Object {$_.DestinationPrefix -eq $w.d});if($hit.Count -gt 1){$bad+=$w.d}elseif($hit.Count -eq 1){$h=$hit[0];if([int]$h.InterfaceIndex -ne $w.ix -or ([string]$h.NextHop -ne '0.0.0.0' -and [string]$h.NextHop -ne $w.n)){$bad+=$w.d}}};
if($bad.Count -gt 0){throw 'route_batch_conflict'};
$made=@();try{foreach($w in $want){$hit=@($all|Where-Object {$_.DestinationPrefix -eq $w.d -and [int]$_.InterfaceIndex -eq $w.ix});if($hit.Count -eq 0){New-NetRoute -AddressFamily IPv4 -InterfaceIndex $w.ix -DestinationPrefix $w.d -NextHop $w.n -RouteMetric $w.m -PolicyStore ActiveStore -ErrorAction Stop | Out-Null;$w.made=$true;$made+=$w}}}catch{foreach($w in $made){try{Remove-NetRoute -DestinationPrefix $w.d -InterfaceIndex $w.ix -NextHop $w.n -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue}catch{}};throw};
$after=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
$missing=@();foreach($w in $want){$hit=@($after|Where-Object {$_.DestinationPrefix -eq $w.d -and [int]$_.InterfaceIndex -eq $w.ix});if($hit.Count -ne 1){$missing+=$w.d}elseif($w.made -and ([string]$hit[0].NextHop -ne $w.n -or [int]$hit[0].RouteMetric -ne $w.m)){$missing+=$w.d}};
if($missing.Count -gt 0){throw 'route_batch_readback_mismatch'};
$borrowed=@();foreach($w in $want){if(-not $w.made){$borrowed+=$w.d}};
Write-Output ('DUAL_JSON:'+(@{Value=('count='+$want.Count+';borrowed='+($borrowed -join ','))}|ConvertTo-Json -Compress -Depth 4));");
                return script.ToString();
        }

        public void WriteRouteBatch(IList<DualRouteSpec> routes)
        {
            if (routes == null || routes.Count == 0) return;
            if (routes.Count > 4096) throw new ArgumentException("路由批量数量超出上限");
            lock (sync)
            {
                string built = BuildRouteBatchScript(routes);
                DualValueData result = Execute<DualValueData>(built, 60000, false, "batch_write.Route4");
                string expectedPrefix = "count=" + routes.Count.ToString(CultureInfo.InvariantCulture) + ";borrowed=";
                if (result.Value == null || !result.Value.StartsWith(expectedPrefix, StringComparison.Ordinal))
                    throw new InvalidOperationException("路由批量写入读回不一致，保留恢复记录");
                string borrowedText = result.Value.Substring(expectedPrefix.Length);
                HashSet<string> borrowedSet = new HashSet<string>(
                    borrowedText.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);
                foreach (DualRouteSpec spec in routes)
                {
                    string id = CanonicalGuid(spec.InterfaceId);
                    DualResource resource = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = id, Destination = spec.Destination, NextHop = spec.NextHop };
                    observed[ResourceKey(resource)] = "metric=" + spec.Metric.ToString(CultureInfo.InvariantCulture);
                    if (borrowedSet.Contains(spec.Destination)) BorrowedRoutes.Add(ResourceKey(resource));
                }
            }
        }


        // Installs every per-rule DNS namespace in one command. The single-rule
        // path costs three round trips per namespace, and the listener refuses
        // queries until the whole set is committed, so doing this one name at a
        // time leaves DNS broken for minutes on a large rule set.
        //
        // Fail closed: the command verifies, for every namespace, that it is
        // either absent or already owned by this session, BEFORE writing
        // anything. If any namespace belongs to a different owner the command
        // throws and nothing is written, so the caller's rollback sees the same
        // state it started from.
        public void WriteNrptBatch(IList<string> namespaces, string owner)
        {
            if (namespaces == null || namespaces.Count == 0) return;
            if (namespaces.Count > 4096) throw new ArgumentException("DNS 批量命名空间数量超出上限");
            ValidateOwner(owner);
            lock (sync)
            {
                if (!IsAdministrator) throw new InvalidOperationException("双网操作需要管理员权限；不会自动提权。");
                // Both physical roles must still be the adapters this session
                // captured; a batch is a mutation, so it carries the same guards.
                foreach (string role in new[] { CorporateAdapterId, InternetAdapterId })
                {
                    if (TryGuid(role) == null) throw new InvalidOperationException("写入 DNS 策略前必须确认两个物理接口。");
                }
                string guard = "";
                foreach (string role in new[] { CorporateAdapterId, InternetAdapterId })
                    guard += IdentityGuard(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = CanonicalGuid(role) }, false);

                StringBuilder script = new StringBuilder("$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;\n");
                script.Append(guard);
                script.Append("$owner=").Append(Q(owner)).Append(";$list=@(")
                    .Append(string.Join(",", namespaces.Select(Q).ToArray())).Append(");\n")
                    // One enumeration, then classify every requested namespace
                    // before mutating: refuse on the first foreign or ambiguous hit.
                    .Append("$existing=@(Get-DnsClientNrptRule -ErrorAction Stop);\n")
                    .Append("$conflict=@();foreach($ns in $list){foreach($r in @($existing)){if(@($r.Namespace) -icontains $ns){if([string]$r.Comment -cne $owner){$conflict+=$ns}}}};\n")
                    .Append("if($conflict.Count -gt 0){throw 'nrpt_ownership_conflict'};\n")
                    .Append("$made=@();try{foreach($ns in $list){$hit=@($existing|Where-Object { @($_.Namespace) -icontains $ns });if($hit.Count -eq 0){Add-DnsClientNrptRule -Namespace $ns -NameServers '127.0.0.1' -Comment $owner -DisplayName $owner -ErrorAction Stop | Out-Null;$made+=$ns}};}catch{foreach($ns in $made){try{Get-DnsClientNrptRule -ErrorAction Stop|Where-Object { @($_.Namespace) -icontains $ns -and [string]$_.Comment -ceq $owner }|Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue}catch{}};throw};\n")
                    // Verify the whole set in the same command so a partial write
                    // can never be reported as success.
                    .Append("$bad=@();foreach($ns in $list){$hit=@(Get-DnsClientNrptRule -ErrorAction Stop|Where-Object { @($_.Namespace) -icontains $ns });if($hit.Count -ne 1 -or [string]$hit[0].Comment -cne $owner -or [string]$hit[0].NameServers -ne '127.0.0.1'){$bad+=$ns}};\n")
                    .Append("if($bad.Count -gt 0){throw 'nrpt_batch_readback_mismatch'};\n")
                    .Append("Write-Output ('DUAL_JSON:'+(@{Value=('count='+$list.Count)}|ConvertTo-Json -Compress -Depth 4));");
                DualValueData result = Execute<DualValueData>(script.ToString(), 60000, false, "batch_write.Nrpt");
                if (result.Value != "count=" + namespaces.Count.ToString(CultureInfo.InvariantCulture))
                    throw new InvalidOperationException("DNS 批量写入读回数量不一致，保留恢复记录");
                foreach (string ns in namespaces) observed[ResourceKey(new DualResource { Kind = DualResourceKind.Nrpt, Namespace = ns, Owner = owner })] = "server=127.0.0.1;owner=" + owner;
                // Register ownership or the next Capture() treats these very rules
                // as a foreign DNS policy and refuses: OtherDnsPolicyPresent is
                // computed from Comment values that are not in this set. The
                // per-resource path gets this for free via Read().
                sessionOwners.Add(owner);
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
                    15000, true, "cleanup_read.Route4").Value;
                observed[ResourceKey(resource)] = value;
                return value;
            }
        }

        public void Write(DualResource resource, string value)
        {
            lock (sync)
            {
                if (!IsAdministrator) throw new InvalidOperationException("双网操作需要管理员权限；不会自动提权。");
                ValidateResource(resource); ValidateValue(resource, value);
                if (resource.Kind == DualResourceKind.Nrpt) sessionOwners.Add(resource.Owner);
                DualValueData result = Execute<DualValueData>(BuildResourceScript(resource, "write", value), 20000, false, "write." + resource.Kind);
                if (!DualNetworkRuntime.ResourceValuesEqual(resource, result.Value, value)) throw new InvalidOperationException("写入后读回不一致，保留恢复记录。");
                observed[ResourceKey(resource)] = result.Value;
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
                    script.Append("$before=Read-Current;$expected=").Append(Q(expected)).Append(";if($before -cne $expected -and -not ($before -match '^automatic=1;metric=[1-9][0-9]{0,3}$' -and $expected -match '^automatic=1;metric=[1-9][0-9]{0,3}$')){throw 'metric_concurrent_change'};Set-NetIPInterface -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore");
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
                script.Append("$destination=").Append(Q(resource.Destination)).Append(";$next=").Append(Q(resource.NextHop)).Append(";\n")
                    .Append("function Read-Routes { return @(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $ix -DestinationPrefix $destination -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -eq $destination -and $_.NextHop -eq $next }) };\n");
                // A pure read needs one final observation. Mutations still read
                // before and after the write; never cache across commands.
                if (operation != "read") script.Append("$r=@(Read-Routes);if($r.Count -gt 1){throw 'ambiguous_exact_route'};\n");
                if (operation != "remove" && !cleanupRead)
                    script.Append("$competing=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $destination -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -eq $destination -and ($_.InterfaceIndex -ne $ix -or $_.NextHop -ne $next) });if($competing.Count -gt 0){throw 'conflicting_destination_route'};\n");
                if (operation == "write")
                {
                    string metric = value.Substring("metric=".Length);
                    script.Append("if($r.Count -gt 0){throw 'existing_route_not_owned'}else{New-NetRoute -AddressFamily IPv4 -InterfaceIndex $ix -DestinationPrefix $destination -NextHop $next -RouteMetric ")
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
                if (operation != "read") script.Append("$r=@(Read-Nrpt);if($r.Count -gt 1){throw 'ambiguous_nrpt_namespace'};\n");
                if (operation == "write")
                {
                    foreach (string role in new[] { CorporateAdapterId, InternetAdapterId })
                    {
                        if (TryGuid(role) == null) throw new InvalidOperationException("写入 DNS 策略前必须确认两个物理接口。");
                        script.Append(ConnectedRoleGuard(role));
                    }
                    script.Append("if($r.Count -gt 0){throw 'existing_nrpt_not_claimed'};Add-DnsClientNrptRule -Namespace $ns -NameServers '127.0.0.1' -Comment $owner -DisplayName $owner -ErrorAction Stop | Out-Null;\n");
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
            string[] validOwners = (owners ?? new string[0]).ToArray(); foreach (string owner in validOwners) ValidateOwner(owner);
            return "$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;$owned=@(" + string.Join(",", validOwners.Select(Q).ToArray()) + ");\n" + @"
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
foreach($policy in $effective){
 $effectiveServers=@();if($policy.PSObject.Properties.Name -contains 'NameServers'){$effectiveServers=@($policy.NameServers|ForEach-Object {([string]$_).Split(@(',',';',' '),[StringSplitOptions]::RemoveEmptyEntries)})};
 $effectiveOwned=($effectiveServers.Count -eq 1 -and $effectiveServers[0] -ceq '127.0.0.1');
 if($policy.PSObject.Properties.Name -contains 'DirectAccessEnabled'){if($policy.DirectAccessEnabled){$effectiveOwned=$false}};
 foreach($ns in @($policy.Namespace)){$matching=@($nrpt|Where-Object {$owned -ccontains [string]$_.Comment -and @($_.Namespace) -icontains $ns -and [string]$_.NameServers -eq '127.0.0.1'});if($matching.Count -ne 1 -or -not $effectiveOwned){$foreign=$true}}
};
$captureStage='encode';
Write-Output ('DUAL_JSON:'+(@{Adapters=$items;Defaults=$defaults;SystemProxyActive=$proxyActive;TunnelActive=$tunnel;TunnelOwnsDefaultRoute=$tunnelOwnsDefault;OtherDnsPolicyPresent=$foreign}|ConvertTo-Json -Compress -Depth 7));
} catch {
 # A fixed failure envelope, never an empty successful network or exception text.
 Write-Output ('DUAL_JSON:'+(@{CaptureFailureStage=$captureStage}|ConvertTo-Json -Compress));
}
";
        }
    }

    // A corrupt or foreign journal is a hard error, never an empty state.
    public sealed partial class DualFileJournal : IDualJournal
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
                FileInfo info = new FileInfo(path); if (info.Length < 2 || info.Length > 4 * 1024 * 1024) throw new InvalidDataException("双网恢复记录大小异常。");
                try
                {
                    DualJournalDocument document = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024, RecursionLimit = 32 }.Deserialize<DualJournalDocument>(File.ReadAllText(path, Encoding.UTF8));
                    Validate(document); return document;
                }
                catch (Exception error) { throw new InvalidDataException("双网恢复记录损坏；保留原文件并停止自动操作。", error); }
            }
        }

        public void Save(DualJournalDocument document)
        {
            lock (sync)
            {
                Validate(document); CheckPath();
                if (File.Exists(path))
                {
                    DualJournalDocument previous = Load();
                    if (previous.Scope != document.Scope || previous.Owner != document.Owner || previous.Generation > document.Generation)
                        throw new InvalidDataException("不允许覆盖其他会话或更新代次的恢复记录。");
                }
                byte[] bytes = new UTF8Encoding(false).GetBytes(new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 }.Serialize(document));
                if (bytes.Length > 4 * 1024 * 1024) throw new InvalidDataException("Journal too large.");
                string directory = Path.GetDirectoryName(path); Directory.CreateDirectory(directory); CheckPath();
                string temporary = Path.Combine(directory, "dual-session." + Guid.NewGuid().ToString("N") + ".tmp");
                try
                {
                    using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                    { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
                    if (File.Exists(path)) File.Replace(temporary, path, null); else File.Move(temporary, path);
                }
                finally { if (File.Exists(temporary)) File.Delete(temporary); }
            }
        }

        public void Delete()
        {
            lock (sync) { CheckPath(); if (!File.Exists(path)) return; Load(); File.Delete(path); if (File.Exists(path)) throw new IOException("恢复记录删除后仍然存在。"); }
        }
    }
}
