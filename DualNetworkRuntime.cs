using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;

namespace FastLinkDirectTool.Modes
{
    public enum DualResourceKind { Metric4, Route4, Nrpt }

    public sealed class DualResource
    {
        public DualResourceKind Kind { get; set; }
        public string InterfaceId { get; set; }
        public string Destination { get; set; }
        public string NextHop { get; set; }
        public string Namespace { get; set; }
        public string Owner { get; set; }
    }

    // An optional by-product of a topology capture, never a source of route
    // ownership. True is positive evidence only for the corresponding tuple.
    internal interface IDualRouteAuditCapture
    {
        NetworkSnapshot CaptureForAudit(DualResource[] known, out bool[] matched);
    }

    public interface IDualNetworkPlatform
    {
        bool IsAdministrator { get; }
        string ScopeIdentity { get; }
        NetworkSnapshot Capture();
        // null means absent; read errors MUST throw. Values are canonical:
        // metric: automatic=0|1;metric=N, route: metric=N,
        // NRPT: server=127.0.0.1;owner=<exact session owner>.
        string Read(DualResource resource);
        void Write(DualResource resource, string value);
        void Remove(DualResource resource);
        // False signals a competing resource. Never claim it or advertise
        // a working split when the requested route could not be established.
        bool TryWriteOwnership(DualResource resource, string value, bool absentBefore);
    }

    // Reserved for a positive worker receipt that the command stopped before
    // its first mutation. A timeout, ambiguous response or later failed chunk
    // must never use this path.
    internal sealed class DualNoWriteConflictException : InvalidOperationException
    {
        internal DualNoWriteConflictException(string message) : base(message) { }
    }

    // Optional batch write for IPv4 routes. Same reasoning as NRPT: each route
    // costs three round trips (read, create, read back) and every command pays a
    // physical-identity check, so a large corporate CIDR plan dominates startup.
    //
    // Contract: every requested destination is either absent, or already present
    // with exactly the interface/next-hop/metric this session wants (then it is
    // borrowed and never deleted). Any destination already present with a
    // different tuple fails the whole call before any write. After creating, the
    // command reads every destination back and fails if any does not match.
    public interface IDualBatchRoutePlatform
    {
        // One receipt per destination. Only true proves a new creation.
        IDictionary<string, bool> WriteRouteBatch(IList<DualRouteSpec> routes);
        void VerifyRouteBatch(IList<DualRouteSpec> routes);
    }

    public sealed class DualRouteSpec
    {
        public string InterfaceId { get; set; }
        public string Destination { get; set; }
        public string NextHop { get; set; }
        public int Metric { get; set; }
    }

    // Optional batch write for NRPT. Installing the per-rule namespaces one at a
    // time costs three PowerShell round trips each (read, write, read back), and
    // while they are being installed the listener is up but still refusing every
    // query, so a large rule set means minutes of broken DNS. This lets the
    // platform assert a whole set in one command and verify it in the same shot.
    //
    // The contract matches Write(): every namespace is either already absent, or
    // belongs to this owner. A namespace owned by anything else must fail the
    // whole call before any mutation, and the caller rolls back.
    public interface IDualBatchNrptPlatform
    {
        void WriteNrptBatch(IList<string> namespaces, string owner);
    }

    // Optional exact-resource read for undo only. A foreign route with the
    // same destination must remain untouched, but need not prevent removing
    // this journal's exact interface/next-hop tuple. Active checks keep Read.
    public interface IDualCleanupReadPlatform
    {
        string ReadForCleanup(DualResource resource);
    }

    // Batch undo must read back every exact tuple. An unconfirmed route may
    // only be observed absent. NRPT also carries an exact session marker.
    public interface IDualBatchCleanupPlatform
    {
        void CleanupBatch(IList<DualJournalEntry> entries, string owner, bool verifyOnly);
    }

    // Strict read-only recovery preflight. An external competing destination
    // blocks reactivation even when it need not block exact-tuple cleanup.
    public interface IDualRecoveryInspectionPlatform
    {
        void VerifyRecoveryBatch(IList<DualJournalEntry> entries, string owner);
    }

    // Archive is stricter than cleanup. Every destination and namespace
    // must be absent, including competitors and entries marked Restored.
    internal interface IDualArchiveInspectionPlatform
    {
        void VerifyArchiveAbsenceBatch(IList<DualJournalEntry> entries, string owner);
        void VerifyArchiveOwnerAbsent(string owner);
    }

    // The journal cannot enumerate external policies or an unrecorded
    // dependency. Verify the local listener is safe to release separately.
    internal interface IDualDnsReleaseInspectionPlatform
    {
        void VerifyDnsRelease(string owner);
    }

    public interface IDualOrphanInspectionPlatform
    {
        int CountUntrackedNrpt();
    }

    public sealed class DualJournalEntry
    {
        public DualResource Resource { get; set; }
        public string Before { get; set; }
        public string After { get; set; }
        public bool Applied { get; set; }
        public bool Restored { get; set; }
    }

    public sealed class DualJournalDocument
    {
        public int Version { get; set; }
        public string Scope { get; set; }
        public string Owner { get; set; }
        public long Generation { get; set; }
        public string Phase { get; set; }
        public List<DualJournalEntry> Entries { get; set; }
        // Observation metadata, never serialized into a session or used for
        // in-memory transaction comparisons. Only file retirement needs it.
        internal string LoadedBytesSha256;
        public DualJournalDocument() { Version = 1; Entries = new List<DualJournalEntry>(); }
    }

    public interface IDualJournal
    {
        DualJournalDocument Load();
        void Save(DualJournalDocument document);
        void Delete();
    }

    // null means create only. A saved document may be replaced only when its
    // complete prior fingerprint still matches inside the storage write lock.
    public interface IDualConditionalJournal
    {
        void SaveIfUnchanged(DualJournalDocument value, string expectedFingerprint);
    }

    public interface IDualConditionalDelete
    {
        void DeleteIfUnchanged(string expectedFingerprint);
    }

    public interface IDualDnsService
    {
        bool IsRunning { get; }
        // Bind listeners without admitting queries. The returned activation
        // token belongs only to this exact session, not merely its generation.
        long StartPaused(ModeRequest request, NetworkSnapshot snapshot, long generation,
            Func<long, RuleTarget, string[], bool> routeCallback);
        bool Resume(long generation, long activationToken);
        // Immediately invalidate new/late queries; drain only the final bounded
        // socket send (at most 2.5 s), never upstream IO or a route callback.
        // A drain timeout must throw before dependency cleanup may proceed.
        void Pause();
        void Stop();
    }

    public sealed class DualOperationResult
    {
        public bool Success { get; set; }
        public bool Pending { get; set; }
        public string State { get; set; }
        public string Message { get; set; }
        // A detached, read-verified preparation snapshot for display only. It
        // never authorizes Start or supplies a saved admission/Internet proof.
        public NetworkSnapshot VerifiedPreparationSnapshot { get; set; }
    }

    // Only a backend that positively confirmed its timed-out read worker has
    // exited may create this exception. Unknown failures and all writes remain
    // fatal; the runtime never classifies transience by matching an error text.
    public sealed class DualReadUnavailableException : InvalidOperationException
    {
        public string Code { get; private set; }
        public DualReadUnavailableException(string code)
            : base("只读网络命令超时，执行进程已确认回收。")
        {
            if (code != "worker_timeout:startup" && code != "worker_timeout:send" && code != "worker_timeout:response")
                throw new ArgumentException("Unconfirmed read timeout code.");
            Code = code;
        }
    }

    public sealed class DualRuntimeFailure
    {
        public DateTime Utc { get; private set; }
        public long Generation { get; private set; }
        public string Stage { get; private set; }
        public string Code { get; private set; }
        public string Message { get; private set; }
        public bool Deferred { get; private set; }
        internal DualRuntimeFailure(DateTime utc, long generation, string stage, string code, string message, bool deferred)
        { Utc = utc; Generation = generation; Stage = stage; Code = code; Message = message; Deferred = deferred; }
        internal DualRuntimeFailure Copy()
        { return new DualRuntimeFailure(Utc, Generation, Stage, Code, Message, Deferred); }
    }

    // All effects are injected. Constructing this class performs no IO. A UI
    // must ask for explicit approval before Arm/Start/Recover; no auto-restart.
    public sealed class DualNetworkRuntime
    {
        private const string OwnerPrefix = "FastLinkDirectTool.DualNetwork:";
        // Default egress is the corporate Wi-Fi link; the wired adapter is the
        // secondary path used only for what the rules classify as Internet.
        // These two values must stay in sync everywhere a metric is read back or
        // journalled; the earlier layout (wired 5 / corporate 55) made the wired
        // link the default and broke the operator's rules.
        internal const string CorporateMetricValue = "automatic=0;metric=5";
        internal const string InternetMetricValue = "automatic=0;metric=55";
        private readonly object sync = new object();
        private readonly IDualNetworkPlatform platform;
        private readonly IDualJournal journal;
        private readonly IDualDnsService dns;
        private readonly Func<DateTime> utcNow;
        private DualJournalDocument document;
        private ModeRequest request;
        private NetworkSnapshot activeSnapshot;
        private long generation;
        private volatile bool active;
        private bool dnsStartupCommitted;
        private string expectedPolicyProof;
        private volatile bool armed;
        private bool preparedCorporateKnown;
        private volatile bool pending;
        // Only a journal actually read at startup can change the main action.
        // HasPending also returns true transiently while a worker owns the lock.
        private volatile bool staleJournalNeedsReview;
        internal bool NeedsJournalReview
        { get { return staleJournalNeedsReview && pending && state == "RecoveryRequired" && !active && !armed; } }
        private volatile string state = "Idle";
        private volatile DualRuntimeFailure lastFailure;
        private volatile bool pendingPersistenceFailed;
        private string pendingPersistenceStage;
        private string explicitRecoveryJournalFingerprint;
        private string lastPersistedJournalFingerprint;
        private long mutationVersion;
        private int readFailureCount;
        private DateTime readFailureSince, readRetryAfter;
        // A deferred read of an existing route can be retried by the health
        // check even if the original DNS client never repeats its question.
        // Null means the original operation still needs its own full retry.
        private readonly Dictionary<string, DualResource[]> unverifiedReadOperations = new Dictionary<string, DualResource[]>(StringComparer.Ordinal);
        private const int MaximumReadFailures = 3, MaximumUnverifiedSeconds = 30, ReadRetrySeconds = 5;

        private readonly Dictionary<uint, RuleTarget> confirmedAddressTargets = new Dictionary<uint, RuleTarget>();
        private readonly Dictionary<uint, DateTime> addressVerifiedAt = new Dictionary<uint, DateTime>();
        private readonly Dictionary<uint, DualResource> addressRoutes = new Dictionary<uint, DualResource>();
        private readonly Dictionary<string, DualResource> confirmedRoutes = new Dictionary<string, DualResource>(StringComparer.Ordinal);
        private readonly Dictionary<string, DateTime> routeVerifiedAt = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        private readonly HashSet<string> borrowedResources = new HashSet<string>(StringComparer.Ordinal);

        // Destinations another component already owns. Recorded for the status
        // view and never written, borrowed, or removed by this tool.
        private int validationCalls, routeAuditIndex, captureOffset;
        private const int MaximumResources = 4096;

        public bool IsActive { get { return active; } }
        public bool IsArmed { get { return armed; } }
        // A hint only: the explicit action still repeats every ownership and
        // network gate. A new runtime must not take over an existing owner.
        public bool CanExplicitRecovery
        {
            get
            {
                if (!Monitor.TryEnter(sync)) return false;
                try { return pending && !active && !armed && document != null && request != null && !pendingPersistenceFailed; }
                finally { Monitor.Exit(sync); }
            }
        }
        public bool HasPending
        {
            get
            {
                // UI status must not wait behind a slow Windows route command.
                // Busy state is conservatively treated as pending for gating.
                if (!Monitor.TryEnter(sync)) return true;
                try
                {
                    // Startup gating is read-only: never Capture, restore, or
                    // modify a journal merely because the UI reads this property.
                    if (!pending && document == null)
                    {
                        try { LoadStartupJournal(); }
                        catch { /* Unreadable evidence is already marked pending. */ }
                    }
                    return pending;
                }
                finally { Monitor.Exit(sync); }
            }
        }
        public long Generation { get { return Interlocked.Read(ref generation); } }
        public string State { get { return state; } }
        public DualRuntimeFailure LastFailure { get { DualRuntimeFailure value = lastFailure; return value == null ? null : value.Copy(); } }

        public DualNetworkRuntime(IDualNetworkPlatform platform, IDualJournal journal, IDualDnsService dns)
            : this(platform, journal, dns, delegate { return DateTime.UtcNow; }) { }

        public DualNetworkRuntime(IDualNetworkPlatform platform, IDualJournal journal, IDualDnsService dns, Func<DateTime> utcNow)
        {
            if (platform == null || journal == null || dns == null || utcNow == null) throw new ArgumentNullException("dependencies");
            this.platform = platform; this.journal = journal; this.dns = dns;
            this.utcNow = utcNow;
        }

        // A prior owner can appear after the form opens, including between
        // preflight and the first persisted intent. Never claim that journal.
        private DualJournalDocument LoadStartupJournal()
        {
            DualJournalDocument prior;
            try { prior = journal.Load(); }
            catch
            {
                staleJournalNeedsReview = true;
                pending = true; state = "RecoveryRequired";
                throw;
            }
            if (prior != null)
            {
                staleJournalNeedsReview = prior.Phase != "InternetProtected";
                pending = true; state = "RecoveryRequired";
            }
            return prior;
        }

        public DualOperationResult Prepare(ModeRequest requested)
        {
            lock (sync)
            {
                try
                {
                    ValidateRequest(requested);
                    if (pending) return Result(false, "仍有待恢复状态，请先显式恢复或重试停止。");
                    if (document == null && LoadStartupJournal() != null)
                        return PendingFailureResult();
                    NetworkSnapshot snapshot = platform.Capture();
                    ValidateArmSnapshot(requested, snapshot);
                    if (!active && !armed) state = CorporatePresent(requested, snapshot) ? "Prepared" : "WaitingForCorporate";
                    return Result(true, "预检查完成；没有修改网络。公司接口可稍后连接。");
                }
                catch (Exception error) { return Result(false, error.Message); }
            }
        }

        public DualOperationResult Arm(ModeRequest requested, bool manualAllowed)
        {
            lock (sync)
            {
                if (!manualAllowed) return Result(false, "未获得本次手动启用许可，未修改网络。");
                if (pending) return Result(false, "请先完成上次清理或恢复。");
                if (active) return SameRequest(requested) ? Result(true, "相同会话已经运行。") : Result(false, "须先停止当前模式才能更换请求。");
                // A rejected request must not roll back a previously prepared
                // external path. All read-only gates run outside rollback.
                try { Preflight(requested, false); }
                catch (Exception error) { return Result(false, error.Message); }
                try
                {
                    ArmCore(requested);
                    return Result(true, state == "WaitingForCorporate" ? "外网优先级保护已准备，等待公司接口。" : "两口 IPv4 优先级已准备；尚未启用 DNS 分流。");
                }
                catch (Exception error) { return FailAndRollback(error); }
            }
        }

        public DualOperationResult Start(ModeRequest requested, bool manualAllowed)
        {
            lock (sync)
            {
                if (!manualAllowed) return Result(false, "未获得本次手动启用许可，未修改网络。");
                if (active) return SameRequest(requested) ? Result(true, "相同会话已经运行。") : Result(false, "须先停止当前模式才能更换请求。");
                NetworkSnapshot snapshot;
                try
                {
                    snapshot = ResumeProtectedStart(requested);
                    if (snapshot == null) Preflight(requested, true);
                }
                catch (Exception error) { return Result(false, error.Message); }
                try
                {
                    if (snapshot == null)
                    {
                        // A direct Start already has admission. Install static paths
                        // once, after confirming the post-metric network snapshot.
                        ArmCore(requested, platform is IDualBatchRoutePlatform);
                        snapshot = platform.Capture();
                        ValidateStartSnapshot(request, snapshot);
                        document.Generation = ++generation;
                        SavePhase("Starting");
                    }
                    activeSnapshot = CloneSnapshot(snapshot);
                    EnsureDnsRoutes(snapshot);
                    EnsureStaticRoutes(snapshot);
                    // Keep DNS admission closed while this startup transaction
                    // holds sync. Queries must not queue behind NRPT commands.
                    dnsStartupCommitted = false;
                    active = true;
                    long dnsActivation = dns.StartPaused(CloneRequest(request), CloneSnapshot(snapshot), generation, RouteAnswers);
                    if (!dns.IsRunning) throw new InvalidOperationException("DNS 服务未确认监听成功。");
                    // One command for the whole set when the platform can do it:
                    // per-namespace writes cost three round trips each and the
                    // listener refuses queries until this block commits, so the
                    // slow path means minutes of broken DNS for every listed name.
                    IDualBatchNrptPlatform batch = platform as IDualBatchNrptPlatform;
                    if (batch != null)
                    {
                        var additions = new List<DualJournalEntry>();
                        List<string> namespaces = OwnedNamespaces(request).ToList();
                        // Journal first, exactly as the per-resource path does, so a
                        // partial batch is still fully undoable.
                        foreach (string ns in namespaces)
                        {
                            DualResource resource = new DualResource { Kind = DualResourceKind.Nrpt, Namespace = ns, Owner = document.Owner };
                            if (document.Entries.Any(delegate(DualJournalEntry e) { return !e.Restored && ResourceKey(e.Resource) == ResourceKey(resource); })) continue;
                            if (document.Entries.Count + borrowedResources.Count >= MaximumResources) throw new InvalidOperationException("达到会话资源上限。");
                            DualJournalEntry entry = new DualJournalEntry { Resource = resource, Before = null,
                                After = "server=127.0.0.1;owner=" + document.Owner };
                            document.Entries.Add(entry);
                            additions.Add(entry);
                        }
                        PersistJournal(document);
                        try { batch.WriteNrptBatch(namespaces, document.Owner); }
                        catch (DualNoWriteConflictException)
                        {
                            WithdrawUnwritten(additions);
                            throw;
                        }
                        foreach (DualJournalEntry entry in additions) entry.Applied = true;
                        PersistJournal(document);
                    }
                    else
                    {
                        foreach (string ns in OwnedNamespaces(request))
                            WriteOwned(new DualResource { Kind = DualResourceKind.Nrpt, Namespace = ns, Owner = document.Owner },
                                "server=127.0.0.1;owner=" + document.Owner, false);
                    }
                    NetworkSnapshot finalCapture = platform.Capture();
                    VerifySnapshotUnchanged(snapshot, finalCapture);
                    expectedPolicyProof = request.Mode == WorkMode.WifiCorporateWiredInternet
                        ? PolicyProof(document.Owner, OwnedNamespaces(request)) : null;
                    if (expectedPolicyProof != null && finalCapture.OwnedPolicyProof != null &&
                        !string.Equals(expectedPolicyProof, finalCapture.OwnedPolicyProof, StringComparison.Ordinal))
                        throw new InvalidOperationException("系统分流策略未全部生效，未开放 DNS 查询。");
                    SavePhase("Running");
                    dnsStartupCommitted = true;
                    if (!dns.Resume(generation, dnsActivation))
                        throw new InvalidOperationException("DNS 会话已暂停或变更，未允许查询进入。");
                    ResetReadFailures(); lastFailure = null;
                    armed = true; state = "Running";
                    return Result(true, "双网分流事务已完成并读回核验。");
                }
                catch (Exception error) { return FailAndRollback(error); }
            }
        }

        public DualOperationResult Stop() { return Stop(false); }

        // This is a separate, user-invoked operation, not background recovery.
        // It never restores old default-route priorities. Metrics still owned
        // by this session retain their original undo baseline across restart.
        public DualOperationResult ResumeAfterChange(ModeRequest requested, bool manualAllowed)
        {
            lock (sync)
            {
                if (!manualAllowed) return Result(false, "需要本次显式开始操作；未自动恢复。");
                if (active) return SameRequest(requested) ? Result(true, "当前请求已启用，无需重复恢复。") : Result(false, "已有其他请求运行，未修改。");
                NetworkSnapshot first;
                try
                {
                    RequireAdministrator(); ValidateRequest(requested);
                    if (!CanExplicitRecovery || !SameRequest(requested))
                        throw new InvalidOperationException("只能由原助手恢复同一请求的已暂停会话；未知或未持久化状态须先核查。");
                    ValidateJournal(document, requested);
                    VerifyCurrentJournal();
                    first = CloneSnapshot(platform.Capture());
                    ValidateExplicitRecoverySnapshot(requested, first);
                    VerifyRecoveryResources();
                    VerifySnapshotUnchanged(requested, first, platform.Capture());
                    VerifyCurrentJournal();
                }
                catch (Exception error) { return Result(false, "恢复前核验未通过，未修改网络：" + error.Message); }

                try
                {
                    explicitRecoveryJournalFingerprint = DualJournalFingerprint.Compute(document);
                    active = false; dnsStartupCommitted = false; armed = false;
                    ++generation;
                    ReportCleanup("begin");
                    dns.Pause();
                    document.Generation = generation;
                    SavePhase("ExplicitRecovery");
                    ReportCleanup("journal");
                    RestoreKind(DualResourceKind.Nrpt);
                    ReportCleanup("nrpt_removed");
                    // Include previously restored entries: a rule reappearing
                    // between attempts is not permission to stop its listener.
                    VerifyRestoredDependencies(DualResourceKind.Nrpt);
                    ValidateExplicitRecoverySnapshot(requested, platform.Capture());
                    VerifyRecoveryJournalFingerprint();
                    VerifyRestoredDependencies(DualResourceKind.Nrpt);
                    ReportCleanup("nrpt_verified");
                    ReleaseVerifiedListener();
                    RestoreKind(DualResourceKind.Route4);
                    ReportCleanup("routes_removed");
                    VerifyRestoredDependencies(DualResourceKind.Nrpt);
                    VerifyRestoredDependencies(DualResourceKind.Route4);
                    ReportCleanup("routes_verified");
                    NetworkSnapshot ready = platform.Capture();
                    ValidateExplicitRecoverySnapshot(requested, ready);
                    VerifySnapshotUnchanged(requested, first, ready);
                    VerifyRecoveryResources();
                    VerifyCurrentJournal();

                    DualJournalDocument next = new DualJournalDocument { Scope = document.Scope,
                        Owner = document.Owner, Generation = ++generation, Phase = "Preparing" };
                    foreach (DualJournalEntry entry in document.Entries.Where(e => !e.Restored && e.Resource.Kind == DualResourceKind.Metric4))
                    {
                        string current = platform.Read(entry.Resource);
                        if (ResourceValuesEqual(entry.Resource, current, entry.Before)) continue;
                        if (!entry.Applied || current != entry.After)
                            throw new InvalidOperationException("接口优先级再次变化，未接管外部修改。");
                        next.Entries.Add(new DualJournalEntry { Resource = new DualResource { Kind = DualResourceKind.Metric4,
                            InterfaceId = entry.Resource.InterfaceId, Owner = next.Owner }, Before = entry.Before,
                            After = entry.After, Applied = true });
                    }
                    // The durable journal retains its owner, as required by the
                    // file protocol. A new generation and DNS activation token
                    // separate transactions; no dependency/listener is abandoned.
                    PersistJournal(next);
                    document = next; request = CloneRequest(requested);
                    activeSnapshot = null; preparedCorporateKnown = true;
                    confirmedAddressTargets.Clear(); addressVerifiedAt.Clear(); addressRoutes.Clear();
                    confirmedRoutes.Clear(); routeVerifiedAt.Clear(); borrowedResources.Clear();
                    validationCalls = 0; routeAuditIndex = 0;
                    pending = false; pendingPersistenceFailed = false; state = "Preparing";
                    ResetReadFailures(); lastFailure = null;
                    explicitRecoveryJournalFingerprint = null;
                    return Start(requested, true);
                }
                catch (Exception error)
                {
                    ReportCleanup("interrupted");
                    RememberFailure(error, "explicit_recovery", false);
                    MarkPending();
                    return Result(false, "恢复未完成，当前接口优先级未恢复或覆盖；保留待处理记录：" + error.Message);
                }
                finally { explicitRecoveryJournalFingerprint = null; }
            }
        }

        private void VerifyCurrentJournal()
        {
            DualJournalDocument stored = journal.Load();
            if (stored == null || DualJournalFingerprint.Compute(stored) != DualJournalFingerprint.Compute(document))
                throw new InvalidOperationException("恢复日志已被其他操作修改，保留现状。");
        }

        private static void ValidateExplicitRecoverySnapshot(ModeRequest requested, NetworkSnapshot snapshot)
        {
            ValidateStartSnapshot(requested, snapshot);
            if (!NetworkModePlanner.IsExpectedDefault(requested, snapshot))
                throw new InvalidOperationException("当前默认出口未按规则确认，不能原位恢复。");
        }

        private bool VerifyRecoveryBatches(DualJournalDocument source)
        {
            IDualRecoveryInspectionPlatform inspect = platform as IDualRecoveryInspectionPlatform;
            if (inspect == null) return false;
            foreach (DualResourceKind kind in new[] { DualResourceKind.Nrpt, DualResourceKind.Route4 })
            {
                var entries = source.Entries.Where(e => e.Resource.Kind == kind).ToList();
                for (int i = 0; i < entries.Count; i += 96)
                    inspect.VerifyRecoveryBatch(entries.GetRange(i, Math.Min(96, entries.Count - i)), source.Owner);
            }
            return true;
        }

        private void VerifyRecoveryResources()
        {
            bool verified = VerifyRecoveryBatches(document);
            foreach (DualJournalEntry entry in document.Entries)
            {
                if (verified && entry.Resource.Kind != DualResourceKind.Metric4) continue;
                string current = platform.Read(entry.Resource);
                if (ResourceValuesEqual(entry.Resource, current, entry.Before)) continue;
                if (entry.Restored || !ResourceValuesEqual(entry.Resource, current, entry.After) ||
                    (!entry.Applied && entry.Resource.Kind != DualResourceKind.Nrpt))
                    throw new InvalidOperationException("资源所有权或外部修改不明确，未接管或删除。");
            }
            if (document.Entries.Count(e => e.Resource.Kind == DualResourceKind.Metric4) != 2 ||
                document.Entries.Any(e => e.Resource.Kind == DualResourceKind.Metric4 && !ValidReconciliationMetric(e.Before)))
                throw new InvalidOperationException("接口优先级原始基线不完整，禁止重建会话。");
        }

        private void VerifyRestoredDependencies(DualResourceKind kind)
        {
            if (TryCleanupBatch(kind, true)) return;
            foreach (DualJournalEntry entry in document.Entries.Where(e => e.Resource.Kind == kind))
                if (!entry.Restored || !ResourceValuesEqual(entry.Resource, ReadCleanupResource(entry.Resource), entry.Before))
                    throw new InvalidOperationException("依赖清理尚未通过完整读回，保留原会话。");
        }

        private string ReadCleanupResource(DualResource resource)
        {
            IDualCleanupReadPlatform cleanup = platform as IDualCleanupReadPlatform;
            return resource.Kind == DualResourceKind.Route4 && cleanup != null
                ? cleanup.ReadForCleanup(resource) : platform.Read(resource);
        }

        // Only explicit full Start can adopt a fully cleaned mode-three journal.
        // Polling, Arm and application launch cannot activate a protected route.
        private NetworkSnapshot ResumeProtectedStart(ModeRequest requested)
        {
            if (!pending && document != null) return null;
            if (document != null && state != "InternetProtected")
                throw new InvalidOperationException("上次清理尚未完成，请先核对或恢复。");
            DualJournalDocument stored = document == null ? LoadStartupJournal() : journal.Load();
            if (stored == null)
            {
                if (pending) throw new InvalidOperationException("待处理事务的磁盘记录缺失，请先核对。");
                return null;
            }
            RequireAdministrator(); ValidateRequest(requested);
            if (stored.Phase != "InternetProtected" || requested.Mode != WorkMode.WifiCorporateWiredInternet || dns.IsRunning)
                throw new InvalidOperationException("当前记录不属于仅保留跃点的模式三会话，请先核对或恢复。");
            ValidateJournal(stored, requested);
            string fingerprint = DualJournalFingerprint.Compute(stored);
            if (document != null && (DualJournalFingerprint.Compute(document) != fingerprint || !SameRequest(requested)))
                throw new InvalidOperationException("原会话请求或恢复记录已经改变，保留当前设置。");
            // This consumes this click's source-bound Internet proof and applies
            // the ordinary Start gates, including corporate admission and VPN.
            NetworkSnapshot first = platform.Capture();
            ValidateStartSnapshot(requested, first);
            first = CloneSnapshot(first);
            List<DualJournalEntry> metrics = stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4).ToList();
            if (metrics.Count != 2 || metrics.Any(e => e.Restored || !e.Applied || !ValidReconciliationMetric(e.Before) ||
                !string.IsNullOrEmpty(e.Resource.Namespace) || !string.IsNullOrEmpty(e.Resource.Destination) || !string.IsNullOrEmpty(e.Resource.NextHop)) ||
                !metrics.Any(e => string.Equals(e.Resource.InterfaceId, requested.InternetAdapterId, StringComparison.OrdinalIgnoreCase) && e.After == InternetMetricValue) ||
                !metrics.Any(e => string.Equals(e.Resource.InterfaceId, requested.CorporateAdapterId, StringComparison.OrdinalIgnoreCase) && e.After == CorporateMetricValue))
                throw new InvalidOperationException("旧会话没有完整、归属明确的两项接口跃点，保留当前设置。");
            var dependencies = stored.Entries.Where(e => e.Resource.Kind != DualResourceKind.Metric4).ToList();
            if (dependencies.Any(e => !e.Restored) ||
                (!VerifyRecoveryBatches(stored) && dependencies.Any(e => platform.Read(e.Resource) != null)))
                throw new InvalidOperationException("旧会话的路由或 DNS 规则仍在或尚未核验清理，保留当前设置。");
            NetworkSnapshot ready = platform.Capture();
            VerifySnapshotUnchanged(requested, first, ready);
            foreach (DualJournalEntry entry in metrics)
                if (!ResourceValuesEqual(entry.Resource, platform.Read(entry.Resource), entry.After))
                    throw new InvalidOperationException("接口跃点已被外部更改，保留当前设置。");
            DualJournalDocument reread = journal.Load();
            if (reread == null || DualJournalFingerprint.Compute(reread) != fingerprint)
                throw new InvalidOperationException("核对期间原会话记录改变，保留当前设置。");

            // Commit before adding routes or starting DNS. Retire only entries
            // proved absent and retain both original metric baselines in place.
            var next = new DualJournalDocument { Scope = stored.Scope, Owner = stored.Owner,
                Generation = checked(Math.Max(generation, stored.Generation) + 1), Phase = "Starting", Entries = metrics };
            ModeRequest selected = CloneRequest(requested);
            lastPersistedJournalFingerprint = fingerprint;
            PersistJournal(next);
            document = next; request = selected; generation = next.Generation;
            preparedCorporateKnown = true; pending = false; armed = true; state = "Starting";
            ResetReadFailures(); lastFailure = null;
            return ready;
        }

        private DualOperationResult NoJournal()
        {
            IDualOrphanInspectionPlatform inspect = platform as IDualOrphanInspectionPlatform;
            int count = inspect == null ? 0 : inspect.CountUntrackedNrpt();
            if (count > 0)
            {
                pending = true; state = "CleanupPending";
                return Result(false, "缺少恢复日志，发现 " + count + " 条带工具标记的 DNS 规则，归属待核实，已保留。");
            }
            pending = false; state = "Idle";
            return Result(true, "没有待恢复日志。");
        }

        public DualOperationResult Stop(bool allowDefaultRouteChange)
        {
            lock (sync)
            {
                try
                {
                    if (document == null)
                    {
                        DualJournalDocument loaded = journal.Load();
                        if (loaded == null) return NoJournal();
                        ModeRequest recoveredRequest = RequestFromJournal(loaded);
                        ValidateJournal(loaded, recoveredRequest);
                        document = loaded; request = recoveredRequest;
                        lastPersistedJournalFingerprint = DualJournalFingerprint.Compute(loaded);
                        generation = Math.Max(generation, document.Generation);
                    }
                    DualOperationResult risk = CheckRestoreRisk(allowDefaultRouteChange);
                    if (risk != null) return risk;
                    CleanupCore(false, allowDefaultRouteChange); return Result(true, "已核验清理本会话资源，未覆盖外部修改。");
                }
                catch (Exception error) { MarkPending(); return Result(false, "清理未完成，保留恢复日志：" + error.Message); }
            }
        }

        public DualOperationResult Recover(ModeRequest requested, bool manualAllowed)
        { return Recover(requested, manualAllowed, false); }

        public DualOperationResult Recover(ModeRequest requested, bool manualAllowed, bool allowDefaultRouteChange)
        {
            lock (sync)
            {
                if (!manualAllowed) return Result(false, "恢复需要本次手动许可。");
                if (active) return Result(false, "当前会话仍运行，请使用停止功能。");
                try
                {
                    ValidateRequest(requested); RequireAdministrator();
                    DualJournalDocument loaded = document ?? journal.Load();
                    if (loaded == null) return NoJournal();
                    ValidateJournal(loaded, requested);
                    if (document == null) lastPersistedJournalFingerprint = DualJournalFingerprint.Compute(loaded);
                    document = loaded; request = CloneRequest(requested);
                    generation = Math.Max(generation, document.Generation);
                    DualOperationResult risk = CheckRestoreRisk(allowDefaultRouteChange);
                    if (risk != null) return risk;
                    CleanupCore(false, allowDefaultRouteChange);
                    return Result(true, "已恢复本用户、本机、相同模式和接口范围内的资源。");
                }
                catch (Exception error) { MarkPending(); return Result(false, "恢复未完成：" + error.Message); }
            }
        }

        // Reconciliation never uses Stop/Recover: restoring a historic baseline
        // would overwrite the user's now-working network. A live session cannot
        // be abandoned, even if an external change removed some of its resources.
        public DualReconciliationReport ReviewStaleSession()
        {
            lock (sync)
            {
                try { DualJournalDocument loaded; return ReviewStaleSessionCore(out loaded); }
                catch (Exception error)
                {
                    return new DualReconciliationReport { CanArchive = false, HasJournal = true,
                        ReviewedUtc = utcNow(), Message = "旧事务核对未完成，保留原记录：" + error.Message };
                }
            }
        }

        public DualOperationResult ArchiveStaleSession(bool manualAllowed)
        { return ArchiveStaleSessionCore(manualAllowed, null); }

        // A confirmation dialog refers to exactly the report that was shown.
        // It constrains the operation but never replaces either fresh read.
        internal DualOperationResult ArchiveReviewedSession(bool manualAllowed, DualReconciliationReport preview)
        {
            if (preview == null || !preview.CanArchive || !preview.HasJournal)
                return Result(false, "缺少有效核对结果，请重新核对旧记录。");
            return ArchiveStaleSessionCore(manualAllowed, preview);
        }

        private static bool SameArchiveEvidence(DualReconciliationReport left, DualReconciliationReport right)
        {
            return left.HasJournal && right.HasJournal && left.CanArchive && right.CanArchive &&
                left.Owner == right.Owner && left.Scope == right.Scope && left.Generation == right.Generation &&
                left.JournalFingerprint == right.JournalFingerprint && left.JournalBytesSha256 == right.JournalBytesSha256 &&
                DualJournalFingerprint.Serializer().Serialize(left.Entries) == DualJournalFingerprint.Serializer().Serialize(right.Entries);
        }

        private DualOperationResult ArchiveStaleSessionCore(bool manualAllowed, DualReconciliationReport preview)
        {
            lock (sync)
            {
                if (!manualAllowed) return Result(false, "归档旧事务需要本次明确许可，未改动记录或网络。");
                if (active || armed || dns.IsRunning) return Result(false, "当前执行器仍在运行、预备或监听 DNS，不能归档其事务。");
                if (!platform.IsAdministrator) return Result(false, "归档需要管理员权限，未尝试提升或修改系统。");
                bool committed = false;
                try
                {
                    RequireAdministrator();
                    DualJournalDocument firstDocument, secondDocument;
                    DualReconciliationReport first = ReviewStaleSessionCore(out firstDocument);
                    if (preview != null && !SameArchiveEvidence(preview, first))
                        throw new InvalidOperationException("确认期间记录或网络状态改变，请重新核对。");
                    if (!first.HasJournal) return Result(true, "没有旧事务需要归档，未修改网络。");
                    if (!first.CanArchive) return Result(false, first.Message);
                    // A UI preview is never reused as evidence. Both full reads
                    // happen inside this explicit operation, under the runtime lock.
                    DualReconciliationReport second = ReviewStaleSessionCore(out secondDocument);
                    if (!SameArchiveEvidence(first, second))
                        throw new InvalidOperationException("两次核对之间资源或事务发生变化，保留原记录。");
                    IDualJournalArchive archive = journal as IDualJournalArchive;
                    if (archive == null) throw new InvalidOperationException("恢复记录存储不支持安全归档。");
                    string archivePath = archive.ArchiveVerified(secondDocument, second);
                    committed = true;
                    if (LoadStartupJournal() != null) throw new InvalidOperationException("归档后发现另一份待处理事务。");
                    ++generation;
                    document = null; request = null; activeSnapshot = null;
                    confirmedAddressTargets.Clear(); addressVerifiedAt.Clear(); addressRoutes.Clear();
                    confirmedRoutes.Clear(); routeVerifiedAt.Clear(); borrowedResources.Clear();
                    validationCalls = 0; routeAuditIndex = 0;
                    pending = false; armed = false; active = false; state = "Idle";
                    return Result(true, "旧事务及核对证据已归档，保留当前网络设置；尚未启用新模式。归档位置：" + archivePath);
                }
                catch (Exception error)
                {
                    // Do not save/mark entries Restored: this operation did not
                    // restore them. In particular, do not run rollback here.
                    pending = true; state = "RecoveryRequired";
                    return Result(false, (committed ? "旧事务已归档，但后续核验未完成，保持暂停：" : "未完成归档，原事务保留：") + error.Message);
                }
            }
        }

        private DualReconciliationReport ReviewStaleSessionCore(out DualJournalDocument loaded)
        {
            loaded = null;
            if (active || armed || dns.IsRunning)
                throw new InvalidOperationException("当前执行器仍在运行、预备或监听 DNS，不能归档其事务。");
            loaded = journal.Load();
            if (loaded == null)
            {
                if (document != null) throw new InvalidOperationException("内存中仍有事务但磁盘记录缺失，不能视为完成。");
                return new DualReconciliationReport { HasJournal = false, CanArchive = false,
                    ReviewedUtc = utcNow(), Message = "没有旧事务需要归档。" };
            }
            ModeRequest original = RequestFromJournal(loaded);
            ValidateJournal(loaded, original);
            string fingerprint = DualJournalFingerprint.Compute(loaded);
            if (document != null && DualJournalFingerprint.Compute(document) != fingerprint)
                throw new InvalidOperationException("磁盘记录与当前执行器的事务不一致。");
            NetworkSnapshot snapshot = platform.Capture();
            // No proxy/IPv6/admission gate here: this is purely observation and
            // file retirement, not permission to change any network setting.
            if (snapshot == null || snapshot.Adapters == null) throw new InvalidOperationException("无法核验接口身份。");
            foreach (string id in new[] { original.CorporateAdapterId, original.InternetAdapterId })
            {
                List<AdapterSnapshot> matches = snapshot.Adapters.Where(a => a != null && string.Equals(a.Id, id, StringComparison.OrdinalIgnoreCase)).ToList();
                if (matches.Count != 1 || !matches[0].IsPhysical)
                    throw new InvalidOperationException("旧事务接口缺失、重复或身份不明确，保留记录。");
            }
            var report = new DualReconciliationReport { HasJournal = true, CanArchive = true,
                Owner = loaded.Owner, Scope = loaded.Scope, Generation = loaded.Generation,
                ReviewedUtc = utcNow(), JournalFingerprint = fingerprint, JournalBytesSha256 = loaded.LoadedBytesSha256 };
            // Only complete, read-only negative evidence may replace per-item
            // reads. A failed batch aborts this entire review, never falls back.
            var absence = platform as IDualArchiveInspectionPlatform;
            if (absence != null)
            {
                foreach (DualResourceKind kind in new[] { DualResourceKind.Route4, DualResourceKind.Nrpt })
                {
                    var group = loaded.Entries.Where(e => e.Resource.Kind == kind).ToList();
                    // Nonempty NRPT batches include the same owner-wide check.
                    if (kind == DualResourceKind.Nrpt && group.Count == 0)
                        absence.VerifyArchiveOwnerAbsent(loaded.Owner);
                    for (int i = 0; i < group.Count; i += 96)
                        absence.VerifyArchiveAbsenceBatch(group.GetRange(i, Math.Min(96, group.Count - i)), loaded.Owner);
                }
            }
            // Preserve source order and both observed metric policies. A stale
            // Restored flag is never evidence that the resource is gone.
            foreach (DualJournalEntry entry in loaded.Entries)
            {
                string current = absence != null && (entry.Resource.Kind == DualResourceKind.Route4 ||
                    entry.Resource.Kind == DualResourceKind.Nrpt) ? null : platform.Read(entry.Resource);
                var item = new DualReconciliationEntry { Resource = entry.Resource, ObservedValue = current };
                if (entry.Resource.Kind == DualResourceKind.Metric4)
                {
                    if (!ValidReconciliationMetric(entry.Before) || !ValidReconciliationMetric(current))
                        throw new InvalidOperationException("接口优先级缺失或格式异常，不能归档。");
                    if (ResourceValuesEqual(entry.Resource, current, entry.After))
                    { item.Disposition = "OwnedSettingStillPresent"; report.CanArchive = false; }
                    else item.Disposition = ResourceValuesEqual(entry.Resource, current, entry.Before) ? "AlreadyAtOriginalPolicy" : "ExternallyChangedPreserved";
                }
                else
                {
                    // Any route or DNS policy still present is a blocker, even
                    // if its metric/owner differs. Never relinquish it by guessing.
                    item.Disposition = current == null ? "Absent" : "ResourceStillPresent";
                    if (current != null) report.CanArchive = false;
                }
                report.Entries.Add(item);
            }
            DualJournalDocument reread = journal.Load();
            if (reread == null || DualJournalFingerprint.Compute(reread) != fingerprint ||
                reread.LoadedBytesSha256 != loaded.LoadedBytesSha256)
                throw new InvalidOperationException("核对期间事务记录改变，保留记录。");
            if (!(journal is IDualJournalArchive))
            { report.CanArchive = false; report.Message = "存储不支持保留证据的安全归档。"; }
            else report.Message = report.CanArchive
                ? "核对时旧路由及 DNS 策略均已不存在，旧优先级已还原或被外部改变；可显式归档，保留当前网络。"
                : "仍有旧优先级、路由或 DNS 策略存在；禁止归档，未修改网络。";
            return report;
        }

        private static bool ValidReconciliationMetric(string value)
        {
            if (value == null || (!value.StartsWith("automatic=0;metric=", StringComparison.Ordinal) && !value.StartsWith("automatic=1;metric=", StringComparison.Ordinal))) return false;
            int metric;
            return int.TryParse(value.Substring("automatic=0;metric=".Length), NumberStyles.None, CultureInfo.InvariantCulture, out metric) && metric >= 1 && metric <= 9999;
        }

        private void Preflight(ModeRequest requested, bool enabling)
        {
            RequireAdministrator(); ValidateRequest(requested);
            if (document != null && !SameRequest(requested))
                throw new InvalidOperationException("已有会话请求不同，未改变现有外网保护；请先手动停止。");
            if (document == null && LoadStartupJournal() != null)
                throw new InvalidOperationException(PendingFailureResult().Message);
            NetworkSnapshot snapshot = platform.Capture();
            ValidateArmSnapshot(requested, snapshot);
            if (enabling || CorporatePresent(requested, snapshot))
            {
                ModePlan plan = NetworkModePlanner.BuildPreparation(requested, snapshot);
                if (!plan.CanSimulate) throw new InvalidOperationException(string.Join(" ", plan.Blockers.ToArray()));
            }
            if (enabling && !snapshot.CorporateAdmissionVerified)
                throw new InvalidOperationException("公司接口准入尚未确认，未改变现有外网保护。");
        }

        // A full stop restores the user's original automatic/manual metrics.
        // That can make the company cable win the default route again. This
        // one-operation approval is deliberately not stored in configuration.
        private DualOperationResult CheckRestoreRisk(bool allowed)
        {
            if (allowed || !document.Entries.Any(e => !e.Restored && e.Resource.Kind == DualResourceKind.Metric4)) return null;
            try
            {
                NetworkSnapshot snapshot = platform.Capture();
                AdapterSnapshot corporate = Find(snapshot, request.CorporateAdapterId), internet = Find(snapshot, request.InternetAdapterId);
                bool otherExit = snapshot.Adapters.Any(a => a != null && a.IsUp &&
                    !string.Equals(a.Id, request.InternetAdapterId, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(a.Id, request.CorporateAdapterId, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(a.Gateway));
                if (corporate != null && internet != null && !corporate.IsUp && internet.IsUp && !otherExit) return null;
            }
            catch { /* Unknown topology is not consent to change the egress. */ }
            return new DualOperationResult { Success = false, Pending = pending, State = "EgressConfirmationRequired",
                Message = "恢复原网络优先级可能让公司接口接管外网；本次未改动会话。请先断开公司接口，或明确确认本次恢复出口。" };
        }

        private void ArmCore(ModeRequest requested, bool deferPaths = false)
        {
            RequireAdministrator(); ValidateRequest(requested);
            if (document != null && !SameRequest(requested)) throw new InvalidOperationException("已有会话请求不同，必须先清理。");
            NetworkSnapshot snapshot = platform.Capture();
            ValidateArmSnapshot(requested, snapshot);
            bool companyConnected = CorporatePresent(requested, snapshot);
            if (companyConnected)
            {
                // Authentication agents need their company paths BEFORE access
                // has been granted. This validates routing, never NAC compliance.
                ModePlan preparation = NetworkModePlanner.BuildPreparation(requested, snapshot);
                if (!preparation.CanSimulate) throw new InvalidOperationException(string.Join(" ", preparation.Blockers.ToArray()));
            }
            if (document == null)
            {
                if (LoadStartupJournal() != null) throw new InvalidOperationException(PendingFailureResult().Message);
                ResetReadFailures(); lastFailure = null;
                ModeRequest pendingRequest = CloneRequest(requested);
                lastPersistedJournalFingerprint = null;
                var starting = new DualJournalDocument
                {
                    Scope = Scope(requested), Owner = OwnerPrefix + Guid.NewGuid().ToString("D"),
                    Generation = ++generation, Phase = "Preparing"
                };
                try { PersistJournal(starting); }
                catch
                {
                    // No platform mutation preceded the first durable intent. Do
                    // not adopt a phantom session or try cleanup against a rival.
                    try { pending = LoadStartupJournal() != null; } catch { pending = true; }
                    state = pending ? "RecoveryRequired" : "Idle";
                    throw;
                }
                request = pendingRequest;
                document = starting;
            }
            AdapterSnapshot internet = Find(snapshot, request.InternetAdapterId);
            // Default egress is the CORPORATE (Wi-Fi) network. Unlisted hosts take
            // the corporate default route, which is what makes Wi-Fi the default
            // and matches the operator's rule: only what is explicitly classified
            // as Internet leaves by the wired adapter. Wi-Fi reaches ordinary
            // public sites fine; the wired link exists for the sites that are
            // blocked on Wi-Fi and for the Internet-classified rules.
            WriteOwned(Metric(internet.Id), InternetMetricValue, false);
            AdapterSnapshot corporate = Find(snapshot, request.CorporateAdapterId);
            if (corporate != null) WriteOwned(Metric(corporate.Id), CorporateMetricValue, false);
            if (companyConnected && !deferPaths)
            {
                SavePhase("PreparingCorporatePaths");
                EnsureDnsRoutes(snapshot);
                EnsureStaticRoutes(snapshot);
            }
            preparedCorporateKnown = corporate != null;
            armed = true;
            state = CorporatePresent(request, snapshot) ? "Armed" : "WaitingForCorporate";
            SavePhase(state);
        }

        // Diagnostic hook: set by the probe so a refused answer reports which
        // check rejected it. Null in production, where it is never inspected.
        internal static Action<string> RouteAnswersDiagnostic { get; set; }

        private void RouteDiag(string message)
        {
            Action<string> hook = RouteAnswersDiagnostic;
            if (hook != null) { try { hook(message); } catch { } }
        }

        private bool RouteAnswers(long expectedGeneration, RuleTarget target, string[] addresses)
        {
            long waitingSince = System.Diagnostics.Stopwatch.GetTimestamp();
            lock (sync)
            {
                DualDnsCounters.RouteWait.Record(System.Diagnostics.Stopwatch.GetTimestamp() - waitingSince);
                RouteDiag("enter target=" + target + " gen=" + expectedGeneration + "/" + generation +
                    " active=" + active + " committed=" + dnsStartupCommitted + " pending=" + pending +
                    " doc=" + (document != null) + " addrs=" + (addresses == null ? -1 : addresses.Length));
                if (!active || !dnsStartupCommitted || pending || document == null || expectedGeneration != generation ||
                    (target != RuleTarget.Corporate && target != RuleTarget.Internet)) { RouteDiag("reject:gate"); return false; }
                if (addresses == null || addresses.Length == 0) { RouteDiag("empty-addresses -> " + (target == RuleTarget.Internet)); return target == RuleTarget.Internet; }
                int entriesBefore = document.Entries.Count;
                long mutationBefore = mutationVersion;
                string stage = "dns_answer_validation";
                string readOperation = "dns|" + ((int)target).ToString(CultureInfo.InvariantCulture) + "|" +
                    string.Join(",", addresses.Distinct(StringComparer.Ordinal).OrderBy(a => a, StringComparer.Ordinal).ToArray());
                bool performedRead = false;
                DualResource[] verifyingRoutes = null;
                try
                {
                    AdapterSnapshot corporate = Find(activeSnapshot, request.CorporateAdapterId), internet = Find(activeSnapshot, request.InternetAdapterId);
                    List<string> safeAddresses = new List<string>();
                    List<string> expiredAddresses = new List<string>();
                    Dictionary<uint, DualResource> covered = new Dictionary<uint, DualResource>();
                    DateTime now = utcNow();
                    foreach (string raw in addresses)
                    {
                        uint value; string canonical;
                        if (!PlanningValidation.TrySafeIpv4(raw, out value, out canonical) ||
                            PlanningValidation.AddressConflict(activeSnapshot, corporate, internet, target, value) != null) { RouteDiag("reject:unsafe-or-conflict"); return false; }
                        RuleTarget known;
                        if (confirmedAddressTargets.TryGetValue(value, out known))
                        {
                            if (known != target) { RouteDiag("reject:target-conflict"); return false; } // Shared IP cannot silently change egress.
                            DateTime verified;
                            if ((!addressVerifiedAt.TryGetValue(value, out verified) || now < verified || (now - verified).TotalSeconds >= 60) &&
                                !expiredAddresses.Contains(canonical)) expiredAddresses.Add(canonical);
                        }
                        else
                        {
                            DualResource covering = FindConfirmedCover(target, value);
                            if (covering != null) covered[value] = covering;
                            else if (!safeAddresses.Contains(canonical)) safeAddresses.Add(canonical);
                        }
                    }
                    // Ownership/target evidence never expires, only the readback
                    // cache does. A deleted borrowed route must not be recreated.
                    bool needsRead = expiredAddresses.Count > 0 || safeAddresses.Count > 0 || covered.Values.Any(delegate(DualResource route)
                    {
                        DateTime verified;
                        return !routeVerifiedAt.TryGetValue(ResourceKey(route), out verified) || now < verified || (now - verified).TotalSeconds >= 60;
                    });
                    if (ReadDeferralExpired(now))
                    { stage = "dns_read_deferral_expired"; throw new ReadDeadlineException(lastFailure); }
                    if (needsRead && readFailureCount > 0 && now < readRetryAfter) { RouteDiag("reject:read-backoff count=" + readFailureCount); return false; }
                    if (expiredAddresses.Count > 0)
                    {
                        // A multi-address answer has one deadline. Preserve every
                        // route across deferral, even if just one check timed out.
                        stage = "dns_cached_route_read"; performedRead = true;
                        var stale = new Dictionary<string, DualResource>(StringComparer.Ordinal);
                        var keys = new List<uint>();
                        foreach (string address in expiredAddresses)
                        {
                            uint value; string canonical; PlanningValidation.TryIpv4(address, out value, out canonical);
                            DualResource route;
                            if (!addressRoutes.TryGetValue(value, out route)) throw new InvalidOperationException("已确认地址缺少路由关联。");
                            stale[ResourceKey(route)] = route;
                            keys.Add(value);
                        }
                        verifyingRoutes = stale.Values.ToArray();
                        using (DualDnsCounters.RouteRecheck.Measure()) VerifyConfirmedRoutes(verifyingRoutes);
                        verifyingRoutes = null;
                        foreach (uint value in keys) addressVerifiedAt[value] = now;
                    }
                    if (confirmedAddressTargets.Count + covered.Count + safeAddresses.Count > MaximumResources)
                        throw new InvalidOperationException("已达到 DNS 地址缓存上限，停止并清理。");
                    foreach (KeyValuePair<uint, DualResource> item in covered)
                    {
                        DateTime verified;
                        if (!routeVerifiedAt.TryGetValue(ResourceKey(item.Value), out verified) || now < verified || (now - verified).TotalSeconds >= 60)
                        {
                            stage = "dns_covering_route_read"; performedRead = true;
                            verifyingRoutes = new[] { item.Value };
                            using (DualDnsCounters.RouteRecheck.Measure()) VerifyConfirmedRoute(item.Value);
                            verifyingRoutes = null;
                        }
                        confirmedAddressTargets[item.Key] = target; addressVerifiedAt[item.Key] = now; addressRoutes[item.Key] = item.Value;
                    }
                    if (performedRead && ReadDeferralExpired(utcNow()))
                    { stage = "dns_read_deferral_expired"; throw new ReadDeadlineException(lastFailure); }
                    if (safeAddresses.Count == 0)
                    { if (performedRead) CompleteReadOperation(readOperation); RouteDiag("ok:cached"); return true; } // Fresh cache: ZERO platform calls.
                    if (document.Entries.Count + borrowedResources.Count + safeAddresses.Count > MaximumResources)
                        throw new InvalidOperationException("已达到 4096 个会话资源上限，停止并清理；路由保留至停用，不无限累积。");
                    stage = "dns_capture";
                    NetworkSnapshot snapshot;
                    using (DualDnsCounters.RouteCapture.Measure()) snapshot = platform.Capture();
                    if (ReadDeferralExpired(utcNow()))
                    { stage = "dns_read_deferral_expired"; throw new ReadDeadlineException(lastFailure); }
                    stage = "dns_topology";
                    VerifySnapshotUnchanged(activeSnapshot, snapshot);
                    AdapterSnapshot adapter = Find(snapshot, target == RuleTarget.Corporate ? request.CorporateAdapterId : request.InternetAdapterId);
                    stage = "dns_route_write";
                    var additions = safeAddresses.Select(address => Route(adapter, address + "/32")).ToList();
                    var batch = platform as IDualBatchRoutePlatform;
                    // Single destinations retain the typed read-only preflight.
                    // Do not turn a harmless first read timeout into an ambiguous write.
                    using (DualDnsCounters.RouteApply.Measure())
                    {
                        if (additions.Count == 1 || batch == null || !TryEnsureRoutesBatch(batch, additions))
                            foreach (DualResource addition in additions) WriteOwned(addition, "metric=1", true);
                    }
                    if (ReadDeferralExpired(utcNow()))
                    { stage = "dns_read_deferral_expired"; throw new ReadDeadlineException(lastFailure); }
                    CompleteReadOperation(readOperation);
                    RouteDiag("ok:wrote " + safeAddresses.Count);
                    return true;
                }
                catch (Exception error)
                {
                    RouteDiag("exception stage=" + stage + " " + error.GetType().Name);
                    if (!DeferReadFailure(error, stage, entriesBefore, mutationBefore, readOperation, routes: verifyingRoutes)) FailAndRollback(error, stage);
                    return false;
                }
            }
        }

        private void EnsureDnsRoutes(NetworkSnapshot snapshot)
        {
            foreach (string id in new[] { request.InternetAdapterId, request.CorporateAdapterId })
            {
                AdapterSnapshot adapter = Find(snapshot, id);
                foreach (string raw in adapter.DnsServers)
                {
                    uint value; string canonical;
                    if (!PlanningValidation.TrySafeIpv4(raw, out value, out canonical)) throw new InvalidOperationException("DNS 地址无效。");
                    WriteOwned(Route(adapter, canonical + "/32"), "metric=1", true);
                }
            }
        }

        private void EnsureStaticRoutes(NetworkSnapshot snapshot)
        {
            // One command for the whole corporate plan when the platform supports
            // it: per-route writes cost three round trips each, and this plan is
            // what keeps startup in the minutes range.
            IDualBatchRoutePlatform batch = platform as IDualBatchRoutePlatform;
            if (batch != null && EnsureStaticRoutesBatch(batch, snapshot)) return;
            foreach (ModeRule rule in request.Rules)
            {
                ParsedModeRule parsed; string error;
                if (!PlanningValidation.TryRule(rule, out parsed, out error)) throw new InvalidOperationException(error);
                System.Net.IPAddress ip = parsed.Pattern.GetDirectIpAddress();
                if (ip != null) WriteOwned(Route(Find(snapshot, rule.Target == RuleTarget.Corporate ? request.CorporateAdapterId : request.InternetAdapterId), ip + "/32"), "metric=1", true);
            }
            CorporateCidrPlan corporatePlan = CorporateCidrPlanner.Build(request, snapshot);
            if (!corporatePlan.IsValid) throw new InvalidOperationException(string.Join(" ", corporatePlan.Errors.ToArray()));
            foreach (string raw in corporatePlan.Routes)
            {
                uint first, last; string cidr;
                if (!PlanningValidation.TryCidr(raw, out first, out last, out cidr)) throw new InvalidOperationException("公司网段无效。");
                WriteOwned(Route(Find(snapshot, request.CorporateAdapterId), cidr), "metric=1", true);
            }
        }

        // Batch path for the corporate CIDR plan. Returns false when the plan
        // cannot be expressed as a pure batch (a managed route is already in the
        // journal, or two routes claim the same interface/destination pair), so
        // the caller falls back to the per-route path and keeps its exact
        // semantics, including journal reuse and conflict reporting.
        private bool EnsureStaticRoutesBatch(IDualBatchRoutePlatform batch, NetworkSnapshot snapshot)
        {
            CorporateCidrPlan corporatePlan = CorporateCidrPlanner.Build(request, snapshot);
            if (!corporatePlan.IsValid) return false;
            AdapterSnapshot corporate = Find(snapshot, request.CorporateAdapterId);
            if (corporate == null) return false;
            List<DualResource> resources = new List<DualResource>();
            HashSet<uint> addresses = new HashSet<uint>();
            foreach (ModeRule rule in request.Rules)
            {
                ParsedModeRule parsed; string error;
                if (!PlanningValidation.TryRule(rule, out parsed, out error)) return false;
                System.Net.IPAddress ip = parsed.Pattern.GetDirectIpAddress();
                if (ip == null) continue;
                AdapterSnapshot adapter = Find(snapshot, rule.Target == RuleTarget.Corporate ? request.CorporateAdapterId : request.InternetAdapterId);
                if (adapter == null) return false;
                uint value; string canonical;
                if (!PlanningValidation.TrySafeIpv4(ip.ToString(), out value, out canonical)) return false;
                // A duplicate /32 would make the batch ambiguous; the per-route
                // path resolves that by reusing the journal entry.
                if (!addresses.Add(value)) return false;
                resources.Add(Route(adapter, canonical + "/32"));
            }
            foreach (string raw in corporatePlan.Routes)
            {
                uint first, last; string cidr;
                if (!PlanningValidation.TryCidr(raw, out first, out last, out cidr)) return false;
                resources.Add(Route(corporate, cidr));
            }
            return TryEnsureRoutesBatch(batch, resources);
        }

        // All ownership decisions and readback of a complete receipt are shared
        // by static routes and newly resolved destinations. Only a pre-write
        // refusal may return false. A failed batch must never be replayed.
        private bool TryEnsureRoutesBatch(IDualBatchRoutePlatform batch, List<DualResource> resources)
        {
            if (resources.Count == 0) return true;
            if (resources.Count != resources.Select(r => r.Destination).Distinct().Count()) return false;
            var specs = resources.Select(r => new DualRouteSpec {
                InterfaceId = r.InterfaceId, Destination = r.Destination, NextHop = r.NextHop, Metric = 1
            }).ToList();
            if (resources.All(r => confirmedRoutes.ContainsKey(ResourceKey(r))))
            {
                batch.VerifyRouteBatch(specs);
                foreach (DualResource r in resources) RecordConfirmedRoute(r);
                return true;
            }
            if (resources.Any(r => document.Entries.Any(e => !e.Restored && e.Resource.Destination == r.Destination)
                    || borrowedResources.Contains(ResourceKey(r)))) return false;
            if (document.Entries.Count + borrowedResources.Count + resources.Count > MaximumResources) return false;

            // Keep the new entries provisional until the whole receipt is verified.
            // An interrupted write is never proof of ownership, even on exact match.
            List<DualJournalEntry> additions = resources.Select(r => new DualJournalEntry {
                Resource = r, Before = null, After = "metric=1"
            }).ToList();
            VerifyCurrentJournal();
            document.Entries.AddRange(additions);
            PersistJournal(document);
            ++mutationVersion;
            IDictionary<string, bool> created;
            try { created = batch.WriteRouteBatch(specs); }
            catch (DualNoWriteConflictException)
            {
                WithdrawUnwritten(additions);
                throw;
            }
            // A valid platform receipt does not authorize overwriting an
            // external edit made while the batch was in flight.
            VerifyCurrentJournal();
            if (created == null || created.Count != additions.Count || resources.Any(r => !created.ContainsKey(r.Destination)))
                throw new InvalidOperationException("路由回执不完整，未认领该批路由。");
            foreach (DualJournalEntry entry in additions)
            {
                if (created[entry.Resource.Destination]) entry.Applied = true;
                else
                {
                    borrowedResources.Add(ResourceKey(entry.Resource));
                    document.Entries.Remove(entry);
                }
                RecordConfirmedRoute(entry.Resource);
            }
            PersistJournal(document);
            return true;
        }

        private void WithdrawUnwritten(IList<DualJournalEntry> provisional)
        {
            // An external edit to the ledger takes precedence over our receipt.
            // Remove only the exact provisional objects from this call.
            VerifyCurrentJournal();
            if (provisional.Any(e => e.Applied || e.Restored || !document.Entries.Contains(e)))
                throw new InvalidOperationException("临时记录的归属或状态发生变化，保留原日志。");
            foreach (var entry in provisional) document.Entries.Remove(entry);
            PersistJournal(document);
        }

        private void WriteOwned(DualResource resource, string after, bool shareExisting)
        {
            uint routeAddress = 0;
            bool exactRoute = resource.Kind == DualResourceKind.Route4 && resource.Destination != null && resource.Destination.EndsWith("/32", StringComparison.Ordinal);
            RuleTarget routeTarget = string.Equals(resource.InterfaceId, request.CorporateAdapterId, StringComparison.OrdinalIgnoreCase) ? RuleTarget.Corporate : RuleTarget.Internet;
            if (exactRoute)
            {
                string canonical;
                if (!PlanningValidation.TrySafeIpv4(resource.Destination.Substring(0, resource.Destination.Length - 3), out routeAddress, out canonical))
                    throw new InvalidOperationException("精确路由地址无效。");
                RuleTarget existingTarget;
                if (confirmedAddressTargets.TryGetValue(routeAddress, out existingTarget) && existingTarget != routeTarget)
                    throw new InvalidOperationException("相同 IP 被分配到相反出口，拒绝覆盖。");
            }
            string before = platform.Read(resource);
            DualJournalEntry existing = document.Entries.FirstOrDefault(delegate(DualJournalEntry entry)
                { return !entry.Restored && ResourceKey(entry.Resource) == ResourceKey(resource); });
            if (existing != null)
            {
                if (!ResourceValuesEqual(resource, before, existing.After) || !ResourceValuesEqual(resource, after, existing.After)) throw new InvalidOperationException("已管理资源被外部修改，拒绝覆盖。");
                RecordConfirmedRoute(resource);
                return;
            }
            // Arm may have borrowed a DNS /32 from another component. A
            // subsequent Start must not recreate it after an external removal.
            string key = ResourceKey(resource);
            if (borrowedResources.Contains(key))
            {
                if (before != after)
                    throw new InvalidOperationException("借用路由已被删除或修改，分流已暂停，未重建或覆盖。");
                RecordConfirmedRoute(resource);
                return;
            }
            if (shareExisting && before != null)
            {
                if (before != after) throw new InvalidOperationException("已存在路由不符合预期元组或跃点，拒绝借用或覆盖。");
                // A matching gateway route is no more proof of ownership than
                // an on-link route. Borrow both without creating a delete record.
                if (document.Entries.Count + borrowedResources.Count >= MaximumResources)
                    throw new InvalidOperationException("达到会话资源上限。");
                borrowedResources.Add(key);
                RecordConfirmedRoute(resource);
                return;
            }
            if (resource.Kind == DualResourceKind.Nrpt && before != null) throw new InvalidOperationException("该 DNS 命名空间已有规则，不自动接管。");
            if (ResourceValuesEqual(resource, before, after)) return;
            if (resource.Kind == DualResourceKind.Metric4 && before == null) throw new InvalidOperationException("接口跃点不可读取，拒绝猜测原值。");
            if (document.Entries.Count + borrowedResources.Count >= MaximumResources) throw new InvalidOperationException("达到会话资源上限。");
            DualJournalEntry write = new DualJournalEntry { Resource = resource, Before = before, After = after };
            document.Entries.Add(write);
            PersistJournal(document); // Persist before ANY network mutation.
            if (!ResourceValuesEqual(resource, platform.Read(resource), before))
            {
                WithdrawUnwritten(new[] { write });
                throw new InvalidOperationException("资源在写入前发生外部变化，未写入。");
            }
            VerifyCurrentJournal(); // The resource reread can overlap an edit to our intent.
            ++mutationVersion;
            bool tookIt = platform.TryWriteOwnership(resource, after, before == null);
            if (!tookIt)
            {
                WithdrawUnwritten(new[] { write });
                throw new InvalidOperationException("目标资源已被外部更改或占用，未写入，已停止本次分流。");
            }
            // Applied means the platform positively confirmed THIS write, not
            // merely that the same value appeared. A concurrent external route
            // with the desired value must never become ours after a failed write.
            write.Applied = true;
            PersistJournal(document);
            if (!ResourceValuesEqual(resource, platform.Read(resource), after)) throw new InvalidOperationException("资源写入后读回不一致。");
            RecordConfirmedRoute(resource);
        }

        private void RecordConfirmedRoute(DualResource resource)
        {
            if (resource.Kind != DualResourceKind.Route4) return;
            confirmedRoutes[ResourceKey(resource)] = resource;
            routeVerifiedAt[ResourceKey(resource)] = utcNow();
            if (!resource.Destination.EndsWith("/32", StringComparison.Ordinal)) return;
            uint address; string canonical;
            if (!PlanningValidation.TrySafeIpv4(resource.Destination.Substring(0, resource.Destination.Length - 3), out address, out canonical))
                throw new InvalidOperationException("已核验路由地址无效。");
            confirmedAddressTargets[address] = string.Equals(resource.InterfaceId, request.CorporateAdapterId, StringComparison.OrdinalIgnoreCase) ? RuleTarget.Corporate : RuleTarget.Internet;
            addressVerifiedAt[address] = utcNow();
            addressRoutes[address] = resource;
        }

        private DualResource FindConfirmedCover(RuleTarget target, uint address)
        {
            string adapterId = target == RuleTarget.Corporate ? request.CorporateAdapterId : request.InternetAdapterId;
            DualResource best = null; ulong bestSize = ulong.MaxValue;
            foreach (DualResource route in confirmedRoutes.Values)
            {
                if (!string.Equals(route.InterfaceId, adapterId, StringComparison.OrdinalIgnoreCase)) continue;
                uint first, last; string canonical;
                if (!PlanningValidation.TryCidr(route.Destination, out first, out last, out canonical) || address < first || address > last) continue;
                ulong size = (ulong)last - first;
                if (size < bestSize) { best = route; bestSize = size; }
            }
            return best;
        }

        private void VerifyConfirmedRoutes(DualResource[] routes)
        {
            var batch = platform as IDualBatchRoutePlatform;
            if (batch == null || routes.Length < 2)
            {
                foreach (DualResource route in routes) VerifyConfirmedRoute(route);
                return;
            }
            if (routes.Any(r => !confirmedRoutes.ContainsKey(ResourceKey(r))))
                throw new InvalidOperationException("缺少已核验的路由，不自动补写。");
            batch.VerifyRouteBatch(routes.Select(r => new DualRouteSpec {
                InterfaceId = r.InterfaceId, Destination = r.Destination, NextHop = r.NextHop, Metric = 1
            }).ToList());
            foreach (DualResource route in routes) RecordConfirmedRoute(route);
        }

        private void VerifyConfirmedRoute(DualResource resource)
        {
            if (!confirmedRoutes.ContainsKey(ResourceKey(resource)) || platform.Read(resource) != "metric=1")
                throw new InvalidOperationException("已确认的路由已被删除或修改；停止本会话，不重建或覆盖外部变更。");
            RecordConfirmedRoute(resource);
        }

        // Production binds this only to the bounded, non-blocking observer.
        // No user data, DNS names or network addresses pass through this channel.
        internal Action<string, long> CleanupObserver;
        private void ReportCleanup(string stage)
        {
            var observer = CleanupObserver;
            if (observer != null) try { observer(stage, generation); } catch { }
        }

        private void ReleaseVerifiedListener()
        {
            VerifyRecoveryJournalFingerprint();
            var check = platform as IDualDnsReleaseInspectionPlatform;
            if (dns.IsRunning && check != null)
            {
                // Includes effective policies not present in the journal.
                check.VerifyDnsRelease(document.Owner);
            }
            else if (!dns.IsRunning)
            {
                // Recovery from another instance must not stop a foreign DNS
                // service. Still reject owner-specific leftovers before retiring.
                var archive = platform as IDualArchiveInspectionPlatform;
                if (archive != null) archive.VerifyArchiveOwnerAbsent(document.Owner);
            }
            VerifyRecoveryJournalFingerprint();
            ReportCleanup("listener_checked");
            dns.Stop();
            if (dns.IsRunning) throw new InvalidOperationException("DNS 服务尚未确认停止，保留原会话。");
            ReportCleanup("listener_stopped");
        }

        private void CleanupCore(bool retainInternetPriority = false, bool allowDefaultRouteChange = false)
        {
            string previous = explicitRecoveryJournalFingerprint;
            if (previous == null) explicitRecoveryJournalFingerprint = lastPersistedJournalFingerprint;
            try
            {
                if (explicitRecoveryJournalFingerprint == null)
                    throw new InvalidOperationException("尚无已确认的持久记录，保留现状。");
                VerifyRecoveryJournalFingerprint();
                CleanupVerifiedSession(retainInternetPriority, allowDefaultRouteChange);
            }
            catch { ReportCleanup("interrupted"); throw; }
            finally { if (previous == null) explicitRecoveryJournalFingerprint = null; }
        }

        private void CleanupVerifiedSession(bool retainInternetPriority, bool allowDefaultRouteChange)
        {
            RequireAdministrator();
            active = false; dnsStartupCommitted = false; ++generation;
            ReportCleanup("begin");
            // This lock has drained in-flight route callbacks. Pause may drain
            // only a bounded final socket send, never upstream IO/callbacks.
            // On timeout the catch path preserves all dependencies as pending.
            dns.Pause();
            document.Generation = generation;
            SavePhase("CleanupPending");
            ReportCleanup("journal");
            RestoreKind(DualResourceKind.Nrpt); // Listener stays until verified.
            ReportCleanup("nrpt_removed");
            // Recheck the complete dependency set, including entries already
            // restored on an earlier attempt. A concurrent reappearance must
            // keep the paused listener and all routes available for recovery.
            VerifyRestoredDependencies(DualResourceKind.Nrpt);
            ReportCleanup("nrpt_verified");
            ReleaseVerifiedListener();
            RestoreKind(DualResourceKind.Route4);
            ReportCleanup("routes_removed");
            if (platform is IDualBatchCleanupPlatform)
            {
                VerifyRestoredDependencies(DualResourceKind.Route4);
                ReportCleanup("routes_verified");
            }
            if (retainInternetPriority)
            {
                // Only already-owned, readback-confirmed settings remain. No
                // new route/metric is created while handling an error.
                VerifyRetainedInternetPriority();
                SavePhase("InternetProtected");
                ReportCleanup("priority_kept");
                confirmedAddressTargets.Clear(); addressVerifiedAt.Clear(); addressRoutes.Clear();
                confirmedRoutes.Clear(); routeVerifiedAt.Clear(); borrowedResources.Clear();
                pending = true; armed = true; state = "InternetProtected";
                pendingPersistenceFailed = false;
                return;
            }
            RestoreKind(DualResourceKind.Metric4, allowDefaultRouteChange);
            ReportCleanup("metrics_restored");
            SavePhase("Restored");
            VerifyRecoveryJournalFingerprint();
            IDualConditionalDelete conditional = journal as IDualConditionalDelete;
            if (conditional != null) conditional.DeleteIfUnchanged(lastPersistedJournalFingerprint);
            else journal.Delete();
            lastPersistedJournalFingerprint = null;
            document = null; request = null; activeSnapshot = null;
            confirmedAddressTargets.Clear(); addressVerifiedAt.Clear(); addressRoutes.Clear(); confirmedRoutes.Clear(); routeVerifiedAt.Clear(); borrowedResources.Clear();
            validationCalls = 0; routeAuditIndex = 0;
            pending = false; armed = false; state = "Idle";
            pendingPersistenceFailed = false;
            ReportCleanup("finished");
        }

        private bool TryCleanupBatch(DualResourceKind kind, bool verifyOnly)
        {
            IDualBatchCleanupPlatform batch = platform as IDualBatchCleanupPlatform;
            if (batch == null || kind == DualResourceKind.Metric4) return false;
            List<DualJournalEntry> entries = document.Entries
                .Where(e => e.Resource.Kind == kind && (verifyOnly || !e.Restored)).Reverse().ToList();
            if (entries.Any(e => e.Resource.Owner != document.Owner || e.Before != null || (verifyOnly && !e.Restored)))
                throw new InvalidOperationException("无法核实依赖归属或清理状态，保留资源和记录。");
            // Bound each command and persist its confirmed progress. Rechecking the
            // complete set includes batches marked restored before an interruption.
            int size = verifyOnly ? 96 : 16;
            for (int i = 0; i < entries.Count; i += size)
            {
                List<DualJournalEntry> part = entries.GetRange(i, Math.Min(size, entries.Count - i));
                VerifyRecoveryJournalFingerprint();
                batch.CleanupBatch(part, document.Owner, verifyOnly);
                VerifyRecoveryJournalFingerprint();
                if (!verifyOnly)
                {
                    foreach (DualJournalEntry entry in part) entry.Restored = true;
                    PersistJournal(document);
                }
            }
            return true;
        }

        private void RestoreKind(DualResourceKind kind, bool allowDefaultRouteChange = false)
        {
            if (document.Entries.Any(e => e.Resource.Kind == kind && e.Resource.Owner != document.Owner))
                throw new InvalidOperationException("恢复日志资源归属不明确，已保留原资源。");
            if (TryCleanupBatch(kind, false)) return;
            // Persisting the whole journal once per entry is quadratic: stopping a
            // session with 79 NRPT rules rewrote 123 entries 79 times and drove the
            // worker into a 318-command minute right before it failed. Batch the
            // writes instead. The write-ahead guarantee is preserved - an entry is
            // only marked Restored after its resource was verified - and a crash
            // loses at most one batch, which the next run re-verifies and redoes.
            const int PersistEvery = 16;
            int pendingWrites = 0;
            foreach (DualJournalEntry entry in document.Entries.Where(delegate(DualJournalEntry e) { return !e.Restored && e.Resource.Kind == kind; }).Reverse().ToList())
            {
                VerifyRecoveryJournalFingerprint();
                string current = ReadCleanupResource(entry.Resource);
                if (!ResourceValuesEqual(entry.Resource, current, entry.Before))
                {
                    if (!ResourceValuesEqual(entry.Resource, current, entry.After)) throw new InvalidOperationException("检测到外部修改，保留该资源和日志，未覆盖。");
                    if (!entry.Applied && entry.Resource.Kind != DualResourceKind.Nrpt)
                        throw new InvalidOperationException("写入未经本会话确认，当前同值资源归属不确定；保留日志，不删除或覆盖。");
                    if (kind == DualResourceKind.Metric4)
                    {
                        // Route cleanup may take time. A cable reconnected after
                        // the entry gate is not permission to switch the egress.
                        DualOperationResult risk = CheckRestoreRisk(allowDefaultRouteChange);
                        if (risk != null) throw new InvalidOperationException(risk.Message);
                    }
                    // The write-ahead entry retains both states through retries.
                    // A resource read or egress-risk check may have taken time;
                    // recheck the journal immediately before the mutation too.
                    VerifyRecoveryJournalFingerprint();
                    if (entry.Before == null) platform.Remove(entry.Resource);
                    else platform.Write(entry.Resource, entry.Before);
                    if (!ResourceValuesEqual(entry.Resource, ReadCleanupResource(entry.Resource), entry.Before)) throw new InvalidOperationException("恢复后的资源未通过读回核验。");
                }
                entry.Restored = true;
                if (++pendingWrites >= PersistEvery) { PersistJournal(document); pendingWrites = 0; }
            }
            // Flush the tail so the final Restored flags are on disk before returning.
            if (pendingWrites > 0) PersistJournal(document);
        }

        private DualOperationResult FailAndRollback(Exception error, string stage = "operation")
        {
            dnsStartupCommitted = false;
            RememberFailure(error, stage, false);
            if (document == null) return Result(false, error.Message);
            string previousGuard = explicitRecoveryJournalFingerprint;
            bool installFailureGuard = previousGuard == null;
            if (installFailureGuard) explicitRecoveryJournalFingerprint = lastPersistedJournalFingerprint;
            try
            {
                // Failure cleanup must not turn a topology change into
                // permission to overwrite a concurrently changed journal. Keep
                // this guard for the whole cleanup, not only its entry check;
                // PersistJournal advances it only after our successful saves.
                VerifyRecoveryJournalFingerprint();
                bool keepPriority = document.Entries.Any(e => !e.Restored && e.Applied && e.Resource.Kind == DualResourceKind.Metric4);
                // Unknown or partial metric state stays pending. Never turn a
                // failed feature into an automatic switch of the default egress.
                // Release our DNS dependencies before checking whether the
                // retained metrics still protect Internet egress. A new VPN,
                // foreign policy or changed metric can invalidate that claim,
                // but must not strand owned NRPT on a paused DNS listener.
                // CleanupCore never restores metrics when keepPriority is true
                // and verifies protection only after dependency cleanup.
                CleanupCore(keepPriority);
                return Result(false, error.Message + (keepPriority ?
                    " 分流已停止并清理；仅保留已核验的接口优先级，实际外网待复核，等待手动处理，不自动重试。" : " 已核验回滚本次变更。"));
            }
            catch (Exception cleanup) { MarkPending(); return Result(false, error.Message + " 清理待重试：" + cleanup.Message); }
            finally { if (installFailureGuard) explicitRecoveryJournalFingerprint = previousGuard; }
        }

        private void VerifyRetainedInternetPriority()
        {
            foreach (DualJournalEntry entry in document.Entries.Where(e => !e.Restored && e.Resource.Kind == DualResourceKind.Metric4))
                if (!entry.Applied || !ResourceValuesEqual(entry.Resource, platform.Read(entry.Resource), entry.After))
                    throw new InvalidOperationException("接口优先级设置归属或读回不明确，保留记录，未恢复或覆盖任何接口优先级。");
            if (platform.Read(Metric(request.InternetAdapterId)) != InternetMetricValue ||
                platform.Read(Metric(request.CorporateAdapterId)) != CorporateMetricValue)
                throw new InvalidOperationException("接口优先级设置尚未完整建立，保留记录供手动处理，不宣称外网已保护。");
            NetworkSnapshot snapshot = platform.Capture();
            AdapterSnapshot corporate = Find(snapshot, request.CorporateAdapterId), internet = Find(snapshot, request.InternetAdapterId);
            if (corporate == null || internet == null || !corporate.IsUp || !internet.IsUp ||
                !corporate.IsPhysical || !internet.IsPhysical || !NetworkModePlanner.IsExpectedDefault(request, snapshot) ||
                snapshot.SystemProxyActive || snapshot.OtherDnsPolicyPresent ||
                // Same rule as the planner: a VPN that only installs precise host
                // routes coexists with the split, because it does not steer the
                // default exit. Only a tunnel that owns a broad default route
                // invalidates the claim that the wired adapter still carries
                // Internet egress. Unknown/null keeps blocking.
                (snapshot.TunnelActive && snapshot.TunnelOwnsDefaultRoute != false) ||
                NetworkModePlanner.Ipv6CompatibilityBlocker(request, snapshot) != null)
                throw new InvalidOperationException("无法确认默认出口仍符合规则，保留记录供手动处理。");
        }

        private void MarkPending()
        {
            active = false; armed = false; dnsStartupCommitted = false; pending = true; state = "CleanupPending"; ++generation;
            try { dns.Pause(); } catch { }
            // State reporting must not keep the last successful Running phase.
            // Persistence failure is secondary: retain the original failure and
            // all dependencies, and never treat an unsaved pause as recoverable.
            if (document == null) return;
            pendingPersistenceStage = "journal_read";
            try
            {
                DualJournalDocument stored = journal.Load();
                pendingPersistenceStage = "journal_changed";
                if (stored == null || stored.Scope != document.Scope || stored.Owner != document.Owner ||
                    (lastPersistedJournalFingerprint != null && DualJournalFingerprint.Compute(stored) != lastPersistedJournalFingerprint))
                    throw new InvalidOperationException("恢复日志所有权已变化。");
                pendingPersistenceStage = "journal_save";
                document.Generation = generation;
                SavePhase("RecoveryRequired");
                pendingPersistenceFailed = false;
            }
            catch { pendingPersistenceFailed = true; }
        }

        private bool ReadDeferralExpired(DateTime now)
        { return readFailureCount > 0 && (now < readFailureSince || (now - readFailureSince).TotalSeconds >= MaximumUnverifiedSeconds); }

        private sealed class ReadDeadlineException : TimeoutException
        {
            internal ReadDeadlineException(DualRuntimeFailure previous)
                : base("30 秒内未重新核验之前的读取" +
                    (previous == null ? "。" : " [" + previous.Stage + "/" + previous.Code + "]。")) { }
        }

        private bool DeferReadFailure(Exception error, string stage, int entriesBefore, long mutationBefore, string operation, bool allowPrepared = false, DualResource[] routes = null)
        {
            if (!(error is DualReadUnavailableException) || (!active && !(allowPrepared && armed)) || pending || document == null ||
                document.Entries.Count != entriesBefore || mutationVersion != mutationBefore) return false;
            DateTime now = utcNow();
            if (readFailureCount == 0) readFailureSince = now;
            unverifiedReadOperations[operation] = routes;
            ++readFailureCount;
            if (readFailureCount >= MaximumReadFailures || ReadDeferralExpired(now)) return false;
            readRetryAfter = now.AddSeconds(ReadRetrySeconds);
            RememberFailure(error, stage, true);
            return true;
        }

        private void ResetReadFailures()
        {
            readFailureCount = 0; readFailureSince = readRetryAfter = default(DateTime);
            unverifiedReadOperations.Clear();
            if (lastFailure != null && lastFailure.Deferred) lastFailure = null;
        }

        private void CompleteReadOperation(string operation)
        {
            // A healthy unrelated DNS cache/request must not renew the budget
            // for another destination or a still-unverified topology check.
            // Verify at completion too. Even a successful final read can cross
            // the original deadline while blocked in the platform.
            if (ReadDeferralExpired(utcNow())) throw new ReadDeadlineException(lastFailure);
            if (unverifiedReadOperations.Remove(operation) && unverifiedReadOperations.Count == 0)
                ResetReadFailures();
        }

        private static string SafeFailureCode(Exception error)
        {
            if (error is ReadDeadlineException) return "read_verification_deadline";
            DualReadUnavailableException unavailable = error as DualReadUnavailableException;
            if (unavailable != null) return unavailable.Code;
            string message = error.Message ?? string.Empty;
            int first = message.IndexOf("[worker_", StringComparison.Ordinal), last = first < 0 ? -1 : message.IndexOf(']', first);
            if (last > first && last - first < 110)
            {
                string code = message.Substring(first + 1, last - first - 1);
                if (code.All(c => char.IsLetterOrDigit(c) || c == '_' || c == ':' || c == '.')) return code;
            }
            if (message.Contains("已确认的路由已被删除或修改")) return "route_readback_changed";
            if (message.Contains("外部修改") || message.Contains("外部变化")) return "resource_ownership_changed";
            if (message.Contains("读回")) return "resource_readback_mismatch";
            if (message.Contains("接口地址、DNS 或网关")) return "topology_changed";
            return error.GetType().Name;
        }

        private void RememberFailure(Exception error, string stage, bool deferred)
        {
            string code = SafeFailureCode(error);
            string message = error is ReadDeadlineException ? error.Message :
                code == "route_readback_changed" ? "已确认的路由已被删除或修改，未重建或覆盖。" :
                code == "resource_ownership_changed" ? "已管理资源发生外部变化，未覆盖。" :
                code == "resource_readback_mismatch" ? "资源读回与预期不一致。" :
                code == "topology_changed" ? "接口地址、DNS 或网关在会话期间变化。" :
                error is DualReadUnavailableException ? "只读网络命令超时，执行进程已确认回收。" : "网络操作未通过核验。";
            if (deferred) message += " 本次请求未通过核验，暂时保留已有会话；5 秒后允许重试，最多暂缓两次/30 秒。";
            lastFailure = new DualRuntimeFailure(utcNow(), generation, stage, code, message, deferred);
        }

        private DualOperationResult PendingFailureResult()
        {
            DualRuntimeFailure failure = lastFailure;
            string message = failure == null ? "当前会话已暂停并保留待处理记录。" :
                failure.Message + " [" + failure.Stage + "/" + failure.Code + "]";
            if (NeedsJournalReview)
                return Result(false, "上次分流有未处理的记录，请点“核对上次分流”。核对过程不会更改网络。");
            if (state == "RecoveryRequired")
                return Result(false, message + " 若只保留了原接口优先级，可点“开始分流”重新核验。");
            message += state == "PreparedInvalidated" ? " 准备状态已撤销；原恢复记录、路由及当前接口优先级均保留，未自动清理或覆盖，请手动核查。" :
                state == "InternetProtected" && request != null && request.Mode == WorkMode.WifiCorporateWiredInternet ?
                    " 仅保留接口优先级，实际外网待复核。准入完成后，可点“开始分流”重新核验并继续。" :
                state == "InternetProtected" ? " DNS/业务路由已清理，仅保留接口优先级设置，等待手动处理。" : " 依赖清理尚未全部核验，未自动重试。";
            return Result(false, message);
        }

        private DualOperationResult DeferredReadResult()
        {
            DualRuntimeFailure failure = lastFailure;
            return new DualOperationResult { Success = false, Pending = false, State = "ReadDeferred",
                Message = failure == null ? "只读核验暂缓，尚未重新确认网络状态。" : failure.Message + " [" + failure.Stage + "/" + failure.Code + "]" };
        }

        private DualOperationResult InvalidatePreparedState(Exception error, string stage)
        {
            // Preparation may already own metrics and authentication routes.
            // A passive check has no authority to restore or overwrite them.
            RememberFailure(error, stage, false);
            armed = false; pending = true; state = "PreparedInvalidated"; ++generation;
            return PendingFailureResult();
        }

        private void VerifyPreparedState(NetworkSnapshot snapshot)
        {
            if (snapshot == null || snapshot.Adapters == null || document == null || document.Scope != Scope(request))
                throw new InvalidOperationException("准备态接口身份或恢复记录范围发生外部变化。");
            if (snapshot.Adapters.Count(a => a != null && string.Equals(a.Id, request.InternetAdapterId, StringComparison.OrdinalIgnoreCase)) != 1 ||
                snapshot.Adapters.Count(a => a != null && string.Equals(a.Id, request.CorporateAdapterId, StringComparison.OrdinalIgnoreCase)) > 1)
                throw new InvalidOperationException("准备态接口 ID 缺失或重复，发生外部变化。");
            AdapterSnapshot internet = Find(snapshot, request.InternetAdapterId), corporate = Find(snapshot, request.CorporateAdapterId);
            LinkKind expectedInternet = request.Mode == WorkMode.WiredCorporateWifiInternet ? LinkKind.Wifi : LinkKind.Ethernet;
            if (!internet.IsPhysical || !internet.IsUp || internet.Kind != expectedInternet ||
                (corporate != null && (!corporate.IsPhysical || corporate.Kind == expectedInternet || corporate.Kind == LinkKind.Other)))
                throw new InvalidOperationException("准备态物理接口身份或连接发生外部变化。");
            if (snapshot.SystemProxyActive || snapshot.OtherDnsPolicyPresent ||
                (snapshot.TunnelActive && snapshot.TunnelOwnsDefaultRoute != false) ||
                NetworkModePlanner.Ipv6CompatibilityBlocker(request, snapshot) != null)
                throw new InvalidOperationException("准备态代理、隧道或 DNS 条件发生外部变化。");
            foreach (DualJournalEntry entry in document.Entries.Where(e => !e.Restored && e.Resource.Kind == DualResourceKind.Metric4))
                if (!entry.Applied || entry.Resource.Owner != document.Owner || Find(snapshot, entry.Resource.InterfaceId) == null)
                    throw new InvalidOperationException("准备态已管理接口身份或跃点归属发生外部变化。");
            // An unplugged corporate adapter remains valid if its GUID and
            // metric still match. Do not demand fresh admission/reachability
            // here: connecting that adapter is part of the prepared workflow.
            if (corporate == null && preparedCorporateKnown)
                throw new InvalidOperationException("准备态公司接口 ID 缺失，发生外部变化。");
            foreach (string id in corporate == null ? new[] { request.InternetAdapterId } : new[] { request.InternetAdapterId, request.CorporateAdapterId })
            {
                string expected = string.Equals(id, request.InternetAdapterId, StringComparison.OrdinalIgnoreCase) ? InternetMetricValue : CorporateMetricValue;
                DualJournalEntry owned = document.Entries.FirstOrDefault(e => !e.Restored && e.Resource.Kind == DualResourceKind.Metric4 &&
                    string.Equals(e.Resource.InterfaceId, id, StringComparison.OrdinalIgnoreCase));
                if ((owned != null && owned.After != expected) || platform.Read(Metric(id)) != expected)
                    throw new InvalidOperationException("准备态接口跃点发生外部变化，未覆盖或自动恢复。");
            }
        }

        // Call from a low-frequency UI worker, not per DNS request. A mismatch
        // stops this transaction; it never switches Wi-Fi or restarts a VPN.
        private DualResource[] SelectAuditRoutes()
        {
            // Keep the worker request bounded even on a large session. Pass a
            // copy, not a mutable reference to the transaction or cache.
            DualResource[] routes = confirmedRoutes.Values.ToArray();
            if (routes.Length == 0) return null;
            int count = Math.Min(512, routes.Length);
            var selected = new DualResource[count];
            for (int i = 0; i < count; ++i)
            {
                DualResource r = routes[(captureOffset + i) % routes.Length];
                selected[i] = new DualResource { Kind = r.Kind, InterfaceId = r.InterfaceId,
                    Destination = r.Destination, NextHop = r.NextHop };
            }
            captureOffset = (captureOffset + count) % routes.Length;
            return selected;
        }

        private void ApplyFreshRouteEvidence(DualResource[] routes, bool[] matched, DateTime began)
        {
            if (routes == null || matched == null || routes.Length != matched.Length || readFailureCount != 0) return;
            DateTime now = utcNow();
            if (now < began || (now - began).TotalSeconds >= 20) return;
            var renewed = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < routes.Length; ++i)
            {
                if (!matched[i]) continue;
                string key = ResourceKey(routes[i]);
                DateTime previous;
                if (!confirmedRoutes.ContainsKey(key) || !routeVerifiedAt.TryGetValue(key, out previous) || previous > began) continue;
                routeVerifiedAt[key] = began;
                renewed.Add(key);
            }
            foreach (var pair in addressRoutes)
            {
                DateTime previous;
                if (renewed.Contains(ResourceKey(pair.Value)) && addressVerifiedAt.TryGetValue(pair.Key,out previous) && previous <= began)
                    addressVerifiedAt[pair.Key] = began;
            }
        }

        public DualOperationResult ValidateCurrent()
        {
            // The already-pending path is diagnostic only, even while another
            // worker is still unwinding. It must never Capture or clean again.
            if (pending) return PendingFailureResult();
            long expectedGeneration;
            ModeRequest expectedRequest;
            NetworkSnapshot expectedSnapshot;
            int entriesBefore;
            long mutationBefore;
            bool preparedOnly;
            IDualRouteAuditCapture audit = platform as IDualRouteAuditCapture;
            DualResource[] known = null;
            bool[] matched = null;
            DateTime began = default(DateTime);
            lock (sync)
            {
                if (pending) return PendingFailureResult();
                if (!active && !armed) return Result(true, "当前没有运行中的双网会话。");
                preparedOnly = !active;
                DateTime now = utcNow();
                if (ReadDeferralExpired(now))
                    return preparedOnly ? InvalidatePreparedState(new ReadDeadlineException(lastFailure), "prepared_read_deferral_expired") :
                        FailAndRollback(new ReadDeadlineException(lastFailure), "validate_read_deferral_expired");
                if (readFailureCount > 0 && now < readRetryAfter) return DeferredReadResult();
                expectedGeneration = generation; expectedRequest = request; expectedSnapshot = activeSnapshot;
                if (!preparedOnly && audit != null && readFailureCount == 0 &&
                    request.Mode == WorkMode.WifiCorporateWiredInternet)
                {
                    began = now;
                    known = SelectAuditRoutes();
                }
                entriesBefore = document.Entries.Count; mutationBefore = mutationVersion;
            }
            // Capture may take seconds. It must not hold the route-write lock:
            // already verified DNS answers require no platform calls and should
            // continue while this passive topology snapshot is being collected.
            NetworkSnapshot captured = null;
            Exception captureError = null;
            try { captured = known == null ? platform.Capture() : audit.CaptureForAudit(known, out matched); }
            catch (Exception error) { captureError = error; }
            lock (sync)
            {
                // Stop or Start may have completed during Capture. A late result
                // (including a failure) belongs only to its original generation.
                if ((preparedOnly ? active || !armed : !active) || generation != expectedGeneration || !object.ReferenceEquals(request, expectedRequest) ||
                    !object.ReferenceEquals(activeSnapshot, expectedSnapshot) ||
                    (preparedOnly && (document == null || document.Entries.Count != entriesBefore || mutationVersion != mutationBefore)))
                    return pending ? PendingFailureResult() : Result(true, "会话已变化，忽略上一代网络检查结果。");
                string stage = "validate_capture";
                string readOperation = preparedOnly ? "prepared_validation" : "validation";
                DualResource[] verifyingRoutes = null;
                if (mutationBefore != mutationVersion || entriesBefore != document.Entries.Count)
                    matched = null;
                // Capture is pure read-only. Concurrent legitimate DNS writes
                // completed before this lock belong to their own operations.
                entriesBefore = document.Entries.Count; mutationBefore = mutationVersion;
                try
                {
                    if (captureError != null) throw captureError;
                    if (ReadDeferralExpired(utcNow())) throw new ReadDeadlineException(lastFailure);
                    if (preparedOnly)
                    {
                        stage = "prepared_identity_metric_read";
                        VerifyPreparedState(captured);
                        CompleteReadOperation("prepared_validation");
                        if (readFailureCount > 0) return DeferredReadResult();
                        DualOperationResult verified = Result(true, "准备态接口 GUID 与外网/公司跃点已只读核验；尚未启用域名分流。");
                        verified.VerifiedPreparationSnapshot = CloneSnapshot(captured);
                        return verified;
                    }
                    stage = "validate_topology";
                    VerifySnapshotUnchanged(expectedSnapshot, captured);
                    ApplyFreshRouteEvidence(known, matched, began);
                    // One route per six UI checks, not a claim of a full live
                    // route-table audit. DNS answers additionally expire at 60s.
                    if (++validationCalls >= 6)
                    {
                        if (confirmedRoutes.Count > 0)
                        {
                            int index = routeAuditIndex % confirmedRoutes.Count;
                            stage = "validate_route_read";
                            VerifyConfirmedRoute(confirmedRoutes.Values.ElementAt(index));
                            routeAuditIndex = index + 1;
                        }
                        validationCalls = 0;
                    }
                    CompleteReadOperation("validation");
                    if (readFailureCount > 0 && utcNow() < readRetryAfter) return DeferredReadResult();
                    // The original DNS answer was rejected. Only re-read the
                    // already-confirmed route that timed out. Never replay a
                    // DNS callback or create a route from a background check.
                    foreach (var outstanding in unverifiedReadOperations.Where(item => item.Value != null).ToArray())
                    {
                        stage = "validate_deferred_dns_route";
                        readOperation = outstanding.Key;
                        verifyingRoutes = outstanding.Value;
                        if (ReadDeferralExpired(utcNow())) throw new ReadDeadlineException(lastFailure);
                        VerifyConfirmedRoutes(verifyingRoutes);
                        if (ReadDeferralExpired(utcNow())) throw new ReadDeadlineException(lastFailure);
                        CompleteReadOperation(readOperation);
                    }
                    if (readFailureCount > 0) return DeferredReadResult();
                    // A missing policy is not permission to rewrite Windows,
                    // switch exits or stop a listener. Continue passive audits.
                    if (expectedPolicyProof != null && captured.OwnedPolicyProof != null &&
                        !string.Equals(expectedPolicyProof, captured.OwnedPolicyProof, StringComparison.Ordinal))
                        return new DualOperationResult { Success = false, Pending = false, State = "PolicyUnverified",
                            Message = "系统分流策略缺失或未能核实，部分网站可能无法访问。已保留当前设置，将继续检查。" };
                    return Result(true, "网络身份未变；路由使用有限缓存并低频轮转核验。");
                }
                catch (Exception error)
                {
                    if (DeferReadFailure(error, stage, entriesBefore, mutationBefore, readOperation, preparedOnly, verifyingRoutes)) return DeferredReadResult();
                    if (preparedOnly) return InvalidatePreparedState(error, stage);
                    return FailAndRollback(error, stage);
                }
            }
        }

        public static bool ResourceValuesEqual(DualResource resource, string left, string right)
        {
            if (string.Equals(left, right, StringComparison.Ordinal)) return true;
            if (resource == null || resource.Kind != DualResourceKind.Metric4) return false;
            int first, second;
            return TryAutomaticMetric(left, out first) && TryAutomaticMetric(right, out second);
        }
        private static bool TryAutomaticMetric(string value, out int metric)
        {
            metric = 0;
            const string prefix = "automatic=1;metric=";
            return value != null && value.StartsWith(prefix, StringComparison.Ordinal) &&
                int.TryParse(value.Substring(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out metric) && metric >= 1 && metric <= 9999;
        }

        private void VerifyRecoveryJournalFingerprint()
        {
            if (explicitRecoveryJournalFingerprint != null)
            {
                DualJournalDocument stored = journal.Load();
                if (stored == null || DualJournalFingerprint.Compute(stored) != explicitRecoveryJournalFingerprint)
                    throw new InvalidOperationException("清理或恢复期间日志发生竞争修改，保留记录，停止后续操作。");
            }
        }
        private void PersistJournal(DualJournalDocument value)
        {
            string expected = explicitRecoveryJournalFingerprint ?? lastPersistedJournalFingerprint;
            IDualConditionalJournal conditional = journal as IDualConditionalJournal;
            if (conditional != null) conditional.SaveIfUnchanged(value, expected);
            else
            {
                // Compatibility for injected platforms without a conditional writer.
                DualJournalDocument current = journal.Load();
                if ((current == null ? null : DualJournalFingerprint.Compute(current)) != expected)
                    throw new InvalidOperationException("持久化前会话记录已改变，保留原记录。");
                journal.Save(value);
            }
            lastPersistedJournalFingerprint = DualJournalFingerprint.Compute(value);
            if (explicitRecoveryJournalFingerprint != null) explicitRecoveryJournalFingerprint = lastPersistedJournalFingerprint;
        }
        private void SavePhase(string phase) { document.Phase = phase; PersistJournal(document); }
        private void RequireAdministrator() { if (!platform.IsAdministrator) throw new InvalidOperationException("需要管理员权限；未尝试提升权限或修改系统。"); }
        private DualOperationResult Result(bool success, string message)
        { return new DualOperationResult { Success = success, Pending = pending, State = state, Message = message +
            (pendingPersistenceFailed ? (pendingPersistenceStage == "journal_read" ? " 无法读取暂停前日志" :
                pendingPersistenceStage == "journal_changed" ? " 暂停前日志缺失或已变更" : " 暂停状态写盘失败") +
                " [" + pendingPersistenceStage + "]。磁盘旧状态不能证明仍在运行，已禁止自动恢复，原始故障仍保留。" : "") }; }
        private string Scope(ModeRequest value)
        { return platform.ScopeIdentity + "|" + value.Mode + "|" + value.CorporateAdapterId.ToLowerInvariant() + "|" + value.InternetAdapterId.ToLowerInvariant(); }
        private bool SameRequest(ModeRequest value)
        {
            if (request == null || value == null || string.IsNullOrWhiteSpace(value.CorporateAdapterId) || string.IsNullOrWhiteSpace(value.InternetAdapterId)) return false;
            return Scope(request) == Scope(value) && string.Join(";", RequestRuleKeys(request)) == string.Join(";", RequestRuleKeys(value)) &&
                string.Join(";", request.CorporateCidrs.OrderBy(delegate(string s) { return s; }, StringComparer.OrdinalIgnoreCase)) ==
                string.Join(";", (value.CorporateCidrs ?? new List<string>()).OrderBy(delegate(string s) { return s; }, StringComparer.OrdinalIgnoreCase));
        }
        private static string[] RequestRuleKeys(ModeRequest value)
        { return (value.Rules ?? new List<ModeRule>()).Select(delegate(ModeRule rule) { return rule == null ? "<invalid>" : rule.Pattern + "|" + rule.Target; }).OrderBy(delegate(string s) { return s; }, StringComparer.OrdinalIgnoreCase).ToArray(); }
        private static string ResourceKey(DualResource resource)
        { return resource.Kind + "|" + (resource.InterfaceId ?? "").ToLowerInvariant() + "|" + resource.Destination + "|" + resource.NextHop + "|" + (resource.Namespace ?? "").ToLowerInvariant(); }
        private DualResource Metric(string id) { return new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = id, Owner = document.Owner }; }
        private DualResource Route(AdapterSnapshot adapter, string destination)
        {
            uint first, last, local; string normalized, ignored;
            if (!PlanningValidation.TryCidr(destination, out first, out last, out normalized) || !PlanningValidation.TryIpv4(adapter.Address, out local, out ignored))
                throw new InvalidOperationException("路由地址无效。");
            uint mask = PlanningValidation.Mask(adapter.PrefixLength);
            bool onLink = (first & mask) == (local & mask) && (last & mask) == (local & mask);
            return new DualResource { Kind = DualResourceKind.Route4, InterfaceId = adapter.Id, Destination = normalized, NextHop = onLink ? "0.0.0.0" : adapter.Gateway, Owner = document.Owner };
        }
        private static AdapterSnapshot Find(NetworkSnapshot snapshot, string id)
        { return snapshot.Adapters.FirstOrDefault(delegate(AdapterSnapshot a) { return a != null && string.Equals(a.Id, id, StringComparison.OrdinalIgnoreCase); }); }
        private static bool CorporatePresent(ModeRequest requested, NetworkSnapshot snapshot)
        { AdapterSnapshot value = Find(snapshot, requested.CorporateAdapterId); return value != null && value.IsUp; }

        private void ValidateRequest(ModeRequest requested)
        {
            Guid company, internet;
            if (requested == null || (requested.Mode != WorkMode.WiredCorporateWifiInternet && requested.Mode != WorkMode.WifiCorporateWiredInternet) ||
                !Guid.TryParse(requested.CorporateAdapterId, out company) || !Guid.TryParse(requested.InternetAdapterId, out internet) || company == internet)
                throw new InvalidOperationException("必须明确选择双网模式和两个不同的稳定接口 GUID。");
            if (string.IsNullOrWhiteSpace(platform.ScopeIdentity)) throw new InvalidOperationException("缺少当前机器和用户的所有权范围。");
            foreach (ModeRule rule in requested.Rules ?? new List<ModeRule>())
            {
                ParsedModeRule parsed; string error;
                if (!PlanningValidation.TryRule(rule, out parsed, out error) || parsed.Target == RuleTarget.Review)
                    throw new InvalidOperationException("规则尚未完成有效分类，禁止应用。");
            }
        }

        private static void ValidateArmSnapshot(ModeRequest requested, NetworkSnapshot snapshot)
        {
            if (snapshot == null || snapshot.Adapters == null) throw new InvalidOperationException("无法读取网络快照。");
            if (snapshot.SystemProxyActive || snapshot.CleanupPending || snapshot.OtherDnsPolicyPresent ||
                (snapshot.TunnelActive && snapshot.TunnelOwnsDefaultRoute != false))
                throw new InvalidOperationException("存在代理、隧道、待清理状态或非自有 DNS 策略，未修改网络。");
            string ipv6Blocker = NetworkModePlanner.Ipv6CompatibilityBlocker(requested, snapshot);
            if (ipv6Blocker != null) throw new InvalidOperationException(ipv6Blocker);
            if (!snapshot.DualConnectionAllowed || !snapshot.InternetReachabilityVerified || snapshot.StableSeconds < 8)
                throw new InvalidOperationException("双网许可、外网可用性或至少 8 秒稳定性尚未确认。");
            if (snapshot.Adapters.Count(delegate(AdapterSnapshot a) { return a != null && string.Equals(a.Id, requested.InternetAdapterId, StringComparison.OrdinalIgnoreCase); }) != 1 ||
                snapshot.Adapters.Count(delegate(AdapterSnapshot a) { return a != null && string.Equals(a.Id, requested.CorporateAdapterId, StringComparison.OrdinalIgnoreCase); }) > 1)
                throw new InvalidOperationException("接口 ID 缺失或重复。");
            AdapterSnapshot internet = Find(snapshot, requested.InternetAdapterId), corporate = Find(snapshot, requested.CorporateAdapterId);
            LinkKind expectedInternet = requested.Mode == WorkMode.WiredCorporateWifiInternet ? LinkKind.Wifi : LinkKind.Ethernet;
            if (internet == null || !internet.IsUp || !internet.IsPhysical || internet.Kind != expectedInternet)
                throw new InvalidOperationException("指定外网物理接口未连接或类型不匹配。");
            if (corporate != null && (!corporate.IsPhysical || corporate.Kind == expectedInternet || corporate.Kind == LinkKind.Other))
                throw new InvalidOperationException("指定公司接口类型不匹配。");
            uint ip, gateway; string text;
            if (internet.PrefixLength < 1 || internet.PrefixLength > 31 || !PlanningValidation.TrySafeIpv4(internet.Address, out ip, out text) ||
                !PlanningValidation.TrySafeIpv4(internet.Gateway, out gateway, out text) || ip == gateway ||
                (ip & PlanningValidation.Mask(internet.PrefixLength)) != (gateway & PlanningValidation.Mask(internet.PrefixLength)))
                throw new InvalidOperationException("外网接口的 IPv4 地址、前缀或网关无效。");
        }

        private static void ValidateStartSnapshot(ModeRequest requested, NetworkSnapshot snapshot)
        {
            ValidateArmSnapshot(requested, snapshot);
            ModePlan plan = NetworkModePlanner.Build(requested, snapshot);
            if (!plan.CanSimulate) throw new InvalidOperationException("安全门禁未通过：" + (plan.Blockers.FirstOrDefault() ?? plan.Status));
        }

        private void VerifySnapshotUnchanged(NetworkSnapshot expected, NetworkSnapshot actual)
        { VerifySnapshotUnchanged(request, expected, actual); }

        private static void VerifySnapshotUnchanged(ModeRequest request, NetworkSnapshot expected, NetworkSnapshot actual)
        {
            ValidateStartSnapshot(request, actual);
            foreach (string id in new[] { request.CorporateAdapterId, request.InternetAdapterId })
                if (AdapterKey(Find(expected, id)) != AdapterKey(Find(actual, id)))
                    throw new InvalidOperationException("接口地址、DNS 或网关在事务期间变化；旧请求不再适用。");
        }
        private static string AdapterKey(AdapterSnapshot adapter)
        {
            if (adapter == null) return "<missing>";
            return adapter.Id.ToLowerInvariant() + "|" + adapter.Kind + "|" + adapter.IsUp + "|" + adapter.IsPhysical + "|" +
                adapter.Address + "/" + adapter.PrefixLength + "|" + adapter.Gateway + "|" +
                string.Join(",", (adapter.DnsServers ?? new List<string>()).OrderBy(delegate(string s) { return s; }, StringComparer.OrdinalIgnoreCase)) + "|" + adapter.HasIpv6Default + "|" + adapter.Ipv6RouteSignature;
        }

        private void ValidateJournal(DualJournalDocument loaded, ModeRequest requested)
        {
            Guid owner;
            if (loaded.Version != 1 || loaded.Scope != Scope(requested) || loaded.Owner == null || !loaded.Owner.StartsWith(OwnerPrefix, StringComparison.Ordinal) ||
                !Guid.TryParse(loaded.Owner.Substring(OwnerPrefix.Length), out owner) || loaded.Entries == null || loaded.Entries.Count > 4096)
                throw new InvalidOperationException("恢复日志与当前机器、用户、模式或接口范围不一致。");
            HashSet<string> keys = new HashSet<string>();
            foreach (DualJournalEntry entry in loaded.Entries)
            {
                if (entry == null || entry.Resource == null || entry.Resource.Owner != loaded.Owner || !Enum.IsDefined(typeof(DualResourceKind), entry.Resource.Kind) ||
                    entry.Before == entry.After || !keys.Add(ResourceKey(entry.Resource))) throw new InvalidOperationException("恢复日志资源记录无效。");
                if (entry.Resource.Kind != DualResourceKind.Nrpt &&
                    !string.Equals(entry.Resource.InterfaceId, requested.CorporateAdapterId, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(entry.Resource.InterfaceId, requested.InternetAdapterId, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("恢复日志包含所选接口以外的资源。");
                if (entry.Resource.Kind == DualResourceKind.Nrpt && entry.After != "server=127.0.0.1;owner=" + loaded.Owner)
                    throw new InvalidOperationException("恢复日志的 DNS 所有权不匹配。");
                if (entry.Resource.Kind == DualResourceKind.Route4)
                {
                    uint first, last, nextHop; string canonical, hop;
                    if (entry.Before != null || entry.After != "metric=1" ||
                        !PlanningValidation.TryCidr(entry.Resource.Destination, out first, out last, out canonical) ||
                        entry.Resource.Destination != canonical ||
                        !PlanningValidation.TryIpv4(entry.Resource.NextHop, out nextHop, out hop) ||
                        (nextHop != 0 && !PlanningValidation.SafeRange(nextHop, nextHop)))
                        throw new InvalidOperationException("恢复日志含无效路由或默认路由，拒绝操作。");
                }
                if (entry.Resource.Kind == DualResourceKind.Metric4 &&
                    (entry.Before == null || (entry.After != InternetMetricValue && entry.After != CorporateMetricValue)))
                    throw new InvalidOperationException("恢复日志的跃点记录无效。");
                if (entry.Resource.Kind == DualResourceKind.Nrpt && entry.Before != null)
                    throw new InvalidOperationException("恢复日志试图接管原有 DNS 规则。");
            }
        }

        private ModeRequest RequestFromJournal(DualJournalDocument loaded)
        {
            string prefix = platform.ScopeIdentity + "|";
            if (string.IsNullOrWhiteSpace(platform.ScopeIdentity) || loaded == null || loaded.Scope == null || !loaded.Scope.StartsWith(prefix, StringComparison.Ordinal))
                throw new InvalidOperationException("日志不属于当前机器和用户，拒绝自动恢复。");
            string[] parts = loaded.Scope.Substring(prefix.Length).Split('|');
            WorkMode mode;
            if (parts.Length != 3 || !Enum.TryParse<WorkMode>(parts[0], out mode)) throw new InvalidOperationException("恢复范围格式无效。");
            ModeRequest value = new ModeRequest { Mode = mode, CorporateAdapterId = parts[1], InternetAdapterId = parts[2] };
            ValidateRequest(value);
            return value;
        }

        // Current-generation identity only. Names are sorted and hashed in
        // memory. No domains or marker leave the capture in the new field.
        internal static string PolicyProof(string owner, IEnumerable<string> names)
        {
            string[] ordered = names.Select(n => n.ToLowerInvariant()).OrderBy(n => n, StringComparer.Ordinal).ToArray();
            if (ordered.Length == 0) return "empty";
            using (var hash = System.Security.Cryptography.SHA256.Create())
                return Convert.ToBase64String(hash.ComputeHash(System.Text.Encoding.UTF8.GetBytes(owner + "|" + string.Join("|", ordered))));
        }

        private static IEnumerable<string> OwnedNamespaces(ModeRequest requested)
        {
            List<string> result = new List<string>();
            foreach (ModeRule rule in requested.Rules)
            {
                RulePattern pattern; string error;
                if (!RulePattern.TryCreate(rule.Pattern, out pattern, out error)) throw new InvalidOperationException(error);
                result.AddRange(pattern.GetNrptNamespaces());
            }
            return result.Distinct(StringComparer.OrdinalIgnoreCase);
        }
        private static ModeRequest CloneRequest(ModeRequest source)
        {
            return new ModeRequest { Mode = source.Mode, CorporateAdapterId = source.CorporateAdapterId, InternetAdapterId = source.InternetAdapterId,
                Rules = (source.Rules ?? new List<ModeRule>()).Select(delegate(ModeRule r) { return new ModeRule { Pattern = r.Pattern, Target = r.Target }; }).ToList(),
                CorporateCidrs = new List<string>(source.CorporateCidrs ?? new List<string>()) };
        }
        private static NetworkSnapshot CloneSnapshot(NetworkSnapshot source)
        {
            return new NetworkSnapshot { SystemProxyActive = source.SystemProxyActive, TunnelActive = source.TunnelActive,
                TunnelOwnsDefaultRoute = source.TunnelOwnsDefaultRoute, CleanupPending = source.CleanupPending,
                OtherDnsPolicyPresent = source.OtherDnsPolicyPresent, CorporateAdmissionVerified = source.CorporateAdmissionVerified, DualConnectionAllowed = source.DualConnectionAllowed,
                InternetReachabilityVerified = source.InternetReachabilityVerified, DefaultExitVerified = source.DefaultExitVerified, ExternalDefaultPreferred = source.ExternalDefaultPreferred, Ipv6SafetyVerified = source.Ipv6SafetyVerified,
                StableSeconds = source.StableSeconds, Adapters = source.Adapters.Where(delegate(AdapterSnapshot a) { return a != null; }).Select(delegate(AdapterSnapshot a)
                { return new AdapterSnapshot { Id = a.Id, Name = a.Name, Kind = a.Kind, IsUp = a.IsUp, IsPhysical = a.IsPhysical, Address = a.Address, PrefixLength = a.PrefixLength,
                    Gateway = a.Gateway, DnsServers = new List<string>(a.DnsServers ?? new List<string>()), HasIpv6Default = a.HasIpv6Default, Ipv6RouteSignature = a.Ipv6RouteSignature }; }).ToList() };
        }
    }
}
