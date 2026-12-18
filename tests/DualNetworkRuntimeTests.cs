using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.IO;
using System.Threading;
using System.Web.Script.Serialization;
using FastLinkDirectTool.Modes;

namespace FastLinkDirectTool.Tests
{
    public static class DualNetworkRuntimeTests
    {
        private const string Corp = "11111111-1111-1111-1111-111111111111";
        private const string Internet = "22222222-2222-2222-2222-222222222222";
        private static int passed;
        private static void Assert(bool condition, string reason) { if (!condition) throw new Exception(reason); }
        private static string Key(DualResource r) { return r.Kind + "|" + r.InterfaceId + "|" + r.Destination + "|" + r.NextHop + "|" + r.Namespace; }

        private sealed class FakeJournal : IDualJournal, IDualJournalArchive, IDualConditionalJournal
        {
            internal DualJournalDocument Stored;
            internal int Saves, Loads, Deletes, FailSaveAt;
            internal bool FailLoad, FailDelete;
            internal int Archives;
            internal bool FailArchive;
            internal DualJournalDocument Archived;
            internal DualReconciliationReport Evidence;
            internal Action BeforeArchive;
            internal Action<DualJournalDocument> BeforeSave;
            private readonly JavaScriptSerializer serializer = new JavaScriptSerializer();
            private DualJournalDocument Clone(DualJournalDocument value)
            { return value == null ? null : serializer.Deserialize<DualJournalDocument>(serializer.Serialize(value)); }
            public DualJournalDocument Load()
            {
                Loads++;
                if (FailLoad) throw new Exception("fixture load");
                var copy = Clone(Stored);
                // File observation metadata is intentionally outside the JSON document.
                if (copy != null) copy.LoadedBytesSha256 = Stored.LoadedBytesSha256;
                return copy;
            }
            public void Save(DualJournalDocument value) { SaveCore(value, false, null); }
            public void SaveIfUnchanged(DualJournalDocument value, string expectedFingerprint)
            { SaveCore(value, true, expectedFingerprint); }
            private void SaveCore(DualJournalDocument value, bool conditional, string expectedFingerprint)
            {
                Saves++;
                if (BeforeSave != null) BeforeSave(value);
                // Model a concurrent writer after the runtime's last read, before committing.
                // A null expectation permits creation only when there is no prior journal.
                if (conditional && (Stored == null ? null : DualJournalFingerprint.Compute(Stored)) != expectedFingerprint)
                    throw new InvalidDataException("fixture journal changed before commit");
                if (Saves == FailSaveAt) throw new Exception("fixture save");
                if (Stored != null && (Stored.Scope != value.Scope || Stored.Owner != value.Owner || Stored.Generation > value.Generation))
                    throw new InvalidDataException("fixture rejects replacement of another journal owner or newer generation");
                Stored = Clone(value);
            }
            public void Delete() { Deletes++; if (FailDelete) throw new Exception("fixture delete"); Stored = null; }
            public string ArchiveVerified(DualJournalDocument expected, DualReconciliationReport evidence)
            {
                if (BeforeArchive != null) BeforeArchive();
                if (FailArchive) throw new IOException("fixture archive");
                Assert(Stored != null && DualJournalFingerprint.Compute(Stored) == DualJournalFingerprint.Compute(expected), "archive CAS mismatch");
                Archives++; Archived = Clone(Stored); Evidence = evidence; Stored = null; return "fixture-archive";
            }
        }

        private sealed class FileBackedJournal : IDualJournal
        {
            private readonly FakeJournal mirror;
            private readonly DualFileJournal file;
            internal FileBackedJournal(FakeJournal mirror, string path) { this.mirror = mirror; file = new DualFileJournal(path); }
            public DualJournalDocument Load() { return file.Load(); }
            public void Save(DualJournalDocument value) { file.Save(value); mirror.Save(value); }
            public void Delete() { file.Delete(); mirror.Delete(); }
        }

        private class FakePlatform : IDualNetworkPlatform, IDualCleanupReadPlatform, IDualDnsReleaseInspectionPlatform
        {
            internal Action<string> ReleaseCheck;
            public void VerifyDnsRelease(string owner)
            {
                if (ReleaseCheck != null) ReleaseCheck(owner);
            }
            internal readonly Dictionary<string, string> Values = new Dictionary<string, string>();
            internal readonly List<string> Calls = new List<string>();
            internal FakeJournal Journal;
            internal NetworkSnapshot Snapshot;
            internal bool Administrator = true, FailRead, ChangeDuringNextWrite, RecomputeAutomatic;
            internal DualResourceKind? ConcurrentSameValueKind;
            internal string Identity = "fixture-machine-and-user";
            internal int Captures, Reads, Writes, Removes;
            internal DualResourceKind? FailWriteKind, CorruptWriteKind, FailRemoveKind;
            internal Action BeforeWrite;
            internal Action BeforeRead;
            internal Action<DualResource> BeforeResourceRead;
            internal Action BeforeRemove;
            internal bool LeaveRemovedResource;
            internal string ConflictingDestination;
            internal readonly HashSet<string> ConflictingRoutes = new HashSet<string>(StringComparer.Ordinal);
            internal int Skipped;
            internal bool FailCleanupRead;
            internal int CleanupReads;
            internal Func<NetworkSnapshot> CaptureOverride;
            public bool IsAdministrator { get { return Administrator; } }
            public string ScopeIdentity { get { return Identity; } }
            public NetworkSnapshot Capture() { Interlocked.Increment(ref Captures); return CaptureOverride == null ? Snapshot : CaptureOverride(); }
            public string Read(DualResource r)
            { return ReadCore(r, false); }
            public string ReadForCleanup(DualResource r)
            {
                Assert(r.Kind == DualResourceKind.Route4, "Cleanup-only read escaped route scope.");
                CleanupReads++;
                if (FailCleanupRead) throw new Exception("fixture cleanup read identity unknown");
                return ReadCore(r, true);
            }
            private string ReadCore(DualResource r, bool cleanup)
            {
                Reads++; if (BeforeRead != null) BeforeRead(); if (FailRead) throw new Exception("fixture read");
                if (BeforeResourceRead != null) BeforeResourceRead(r);
                if (!cleanup && r.Kind == DualResourceKind.Route4 && r.Destination == ConflictingDestination)
                    throw new InvalidOperationException("fixture conflicting destination route");
                string value; return Values.TryGetValue(Key(r), out value) ? value : null;
            }
            public void Write(DualResource r, string value)
            {
                if (!TryWriteOwnership(r, value, true)) throw new Exception("fixture destination owned elsewhere");
            }
            // A destination listed in ConflictingRoutes is owned by another
            // interface. Reject the split rather than claim that destination.
            public bool TryWriteOwnership(DualResource r, string value, bool absentBefore)
            {
                Assert(Journal.Stored != null && Journal.Stored.Entries.Any(delegate(DualJournalEntry e)
                    { return Key(e.Resource) == Key(r) && (e.After == value || e.Before == value); }), "Network write without saved journal.");
                Calls.Add("write:" + r.Kind); Writes++;
                if (ConflictingRoutes.Contains(r.Destination ?? "")) { Skipped++; return false; }
                if (BeforeWrite != null) BeforeWrite();
                if (ConcurrentSameValueKind == r.Kind) { ConcurrentSameValueKind = null; Values[Key(r)] = value; throw new Exception("fixture external same-value race"); }
                if (FailWriteKind == r.Kind) { FailWriteKind = null; throw new Exception("fixture write"); }
                if (ChangeDuringNextWrite) { ChangeDuringNextWrite = false; Values[Key(r)] = "external-edit"; throw new Exception("fixture concurrent edit"); }
                if (CorruptWriteKind == r.Kind) { CorruptWriteKind = null; Values[Key(r)] = "external-readback"; return true; }
                Values[Key(r)] = RecomputeAutomatic && value.StartsWith("automatic=1;", StringComparison.Ordinal) ? "automatic=1;metric=77" : value;
                return true;
            }
            public void Remove(DualResource r)
            {
                Assert(Journal.Stored != null, "Network deletion without journal.");
                Calls.Add("remove:" + r.Kind); Removes++;
                if (BeforeRemove != null) BeforeRemove();
                if (FailRemoveKind == r.Kind) { FailRemoveKind = null; throw new Exception("fixture remove"); }
                if (LeaveRemovedResource) return;
                Values.Remove(Key(r));
            }
        }

        private sealed class BatchPlatform : FakePlatform, IDualBatchRoutePlatform, IDualBatchNrptPlatform,
            IDualBatchCleanupPlatform, IDualOrphanInspectionPlatform
        {
            internal bool PartialRoute, PartialNrpt, Reappear, RejectRoutes, RejectNrpt, ChangeJournal, EditReceipt;
            internal string ForeignKey;
            internal int RouteBatches, RouteVerifications, Orphans;
            internal readonly List<DualRouteSpec> Specs = new List<DualRouteSpec>();
            public int CountUntrackedNrpt() { return Orphans; }
            public IDictionary<string, bool> WriteRouteBatch(IList<DualRouteSpec> routes)
            {
                ++RouteBatches;
                Specs.AddRange(routes);
                if (RejectRoutes)
                {
                    var pending = Journal.Stored.Entries.Single(e => e.Resource.Destination == routes[0].Destination);
                    ForeignKey = Key(pending.Resource);
                    Values[ForeignKey] = "metric=37";
                    if (ChangeJournal) Journal.Stored.Generation++;
                    throw new DualNoWriteConflictException("fixture route preflight");
                }
                var result = new Dictionary<string, bool>();
                foreach (var spec in routes)
                {
                    var e = Journal.Stored.Entries.Single(x => x.Resource.Destination == spec.Destination);
                    Assert(e.Resource.Owner == Journal.Stored.Owner && !e.Applied && e.Resource.NextHop == spec.NextHop,
                        "provisional batch ownership mismatch");
                    string key = Key(e.Resource);
                    result[spec.Destination] = !Values.ContainsKey(key);
                    Values[key] = e.After;
                }
                if (EditReceipt) Journal.Stored.Phase = "ForeignWriter";
                if (PartialRoute) result.Remove(routes[0].Destination);
                return result;
            }
            public void VerifyRouteBatch(IList<DualRouteSpec> routes)
            {
                ++RouteVerifications;
                foreach (var spec in routes)
                    Assert(Read(new DualResource { Kind = DualResourceKind.Route4, Destination = spec.Destination,
                        InterfaceId = spec.InterfaceId, NextHop = spec.NextHop }) == "metric=1", "route changed");
            }
            public void WriteNrptBatch(IList<string> spaces, string owner)
            {
                foreach (string ns in spaces)
                {
                    var e = Journal.Stored.Entries.Single(x => x.Resource.Namespace == ns);
                    Assert(owner == Journal.Stored.Owner && e.Resource.Owner == owner && !e.Applied, "missing DNS write-ahead record");
                    if (RejectNrpt)
                    {
                        ForeignKey = Key(e.Resource);
                        Values[ForeignKey] = "server=192.0.2.53;owner=foreign";
                        throw new DualNoWriteConflictException("fixture DNS preflight");
                    }
                    Values[Key(e.Resource)] = e.After;
                    if (PartialNrpt) throw new TimeoutException("fixture partial DNS batch");
                }
            }
            public void CleanupBatch(IList<DualJournalEntry> entries, string owner, bool verifyOnly)
            {
                foreach (var e in entries)
                {
                    if (Reappear && verifyOnly && e.Resource.Kind == DualResourceKind.Nrpt)
                        Values[Key(e.Resource)] = e.After;
                    string current = Read(e.Resource);
                    if (current == null) continue;
                    if (verifyOnly || current != e.After || e.Resource.Owner != owner ||
                        (!e.Applied && e.Resource.Kind != DualResourceKind.Nrpt)) throw new Exception("fixture uncertain ownership");
                    Remove(e.Resource);
                }
            }
        }

        private static Fixture BatchFixture(out BatchPlatform platform)
        {
            Fixture f = new Fixture();
            platform = new BatchPlatform { Snapshot = f.Platform.Snapshot, Journal = f.Journal };
            foreach (var pair in f.Platform.Values) platform.Values.Add(pair.Key, pair.Value);
            f.Platform = platform; f.Dns.Calls = platform.Calls;
            f.Runtime = new DualNetworkRuntime(platform, f.Journal, f.Dns, delegate { return f.Now; });
            f.Request.Rules.Add(new ModeRule { Pattern = "192.0.2.81", Target = RuleTarget.Corporate });
            f.Request.CorporateCidrs.Add("10.0.0.0/8");
            return f;
        }

        private sealed class FakeDns : IDualDnsService
        {
            internal List<string> Calls;
            internal bool Running, FailStart, FailStop, FailResume, FailPause;
            internal int Starts, Pauses, Stops, Resumes;
            internal long Generation;
            internal Func<long, RuleTarget, string[], bool> Callback;
            internal Action BeforeResume;
            internal Action AfterStartPaused;
            internal Action AfterPause;
            private readonly DualDnsAdmission admission = new DualDnsAdmission();
            public bool IsRunning { get { return Running; } }
            public long StartPaused(ModeRequest request, NetworkSnapshot snapshot, long generation, Func<long, RuleTarget, string[], bool> callback)
            {
                Starts++; Generation = generation; Callback = callback; if (FailStart) throw new Exception("fixture DNS start");
                long token = admission.StartPaused(DualDnsSession.Create(request, snapshot, generation, callback));
                Running = true; Calls.Add("dns:start"); if (AfterStartPaused != null) AfterStartPaused(); return token;
            }
            public bool Resume(long generation, long activationToken)
            {
                if (BeforeResume != null) BeforeResume();
                if (FailResume || !Running || !admission.Resume(generation, activationToken)) return false;
                Resumes++; Calls.Add("dns:resume"); return true;
            }
            internal bool ResolveRoute(string address)
            {
                DualDnsAdmission.State captured = admission.Capture();
                if (!Running || !admission.IsCurrent(captured)) return false;
                return captured.Session.RouteCallback(captured.Session.Generation, RuleTarget.Corporate, new[] { address }) && admission.IsCurrent(captured);
            }
            public void Pause() { admission.Pause(); Pauses++; Calls.Add("dns:pause"); if (AfterPause != null) AfterPause(); if (FailPause) throw new TimeoutException("fixture DNS send drain timeout"); }
            public void Stop() { admission.Pause(); Stops++; Calls.Add("dns:stop"); if (FailStop) throw new Exception("fixture DNS stop"); Running = false; }
        }

        private sealed class Fixture
        {
            internal FakeJournal Journal = new FakeJournal();
            internal FakePlatform Platform;
            internal FakeDns Dns;
            internal DualNetworkRuntime Runtime;
            internal ModeRequest Request;
            internal DateTime Now = new DateTime(2026, 11, 24, 0, 0, 0, DateTimeKind.Utc);
            internal Fixture()
            {
                Request = new ModeRequest { Mode = WorkMode.WiredCorporateWifiInternet, CorporateAdapterId = Corp, InternetAdapterId = Internet,
                    Rules = new List<ModeRule> { new ModeRule { Pattern = "corp.example.test", Target = RuleTarget.Corporate }, new ModeRule { Pattern = "public.example.test", Target = RuleTarget.Internet } } };
                Platform = new FakePlatform { Journal = Journal, Snapshot = new NetworkSnapshot
                {
                    CorporateAdmissionVerified = true, DualConnectionAllowed = true, InternetReachabilityVerified = true,
                    ExternalDefaultPreferred = true, StableSeconds = 12,
                    Adapters = new List<AdapterSnapshot>
                    {
                        new AdapterSnapshot { Id = Corp, Name = "fixture-corp", Kind = LinkKind.Ethernet, IsUp = true, IsPhysical = true,
                            Address = "192.0.2.10", PrefixLength = 24, Gateway = "192.0.2.1", DnsServers = new List<string> { "192.0.2.53" } },
                        new AdapterSnapshot { Id = Internet, Name = "fixture-internet", Kind = LinkKind.Wifi, IsUp = true, IsPhysical = true,
                            Address = "198.51.100.10", PrefixLength = 24, Gateway = "198.51.100.1", DnsServers = new List<string> { "203.0.113.53" } }
                    }
                } };
                Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] = "automatic=1;metric=25";
                Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] = "automatic=1;metric=40";
                Dns = new FakeDns { Calls = Platform.Calls };
                Runtime = new DualNetworkRuntime(Platform, Journal, Dns, delegate { return Now; });
            }
            internal void Start() { DualOperationResult result = Runtime.Start(Request, true); Assert(result.Success, result.Message); }
            internal void AssertClean()
            {
                Assert(!Runtime.IsActive && !Runtime.HasPending && !Dns.Running && Journal.Stored == null, "Session not clean.");
                Assert(Platform.Values.Count == 2, "Owned resources remain.");
            }
            internal void AssertProtected()
            {
                Assert(!Runtime.IsActive && Runtime.IsArmed && Runtime.HasPending && !Dns.Running, "Protected state flags incorrect.");
                Assert(Runtime.State == "InternetProtected" && Journal.Stored != null && Journal.Stored.Phase == "InternetProtected", "Protection journal missing.");
                Assert(Journal.Stored.Entries.Where(e => !e.Restored).All(e => e.Resource.Kind == DualResourceKind.Metric4), "Business resources not cleaned.");
                Assert(Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] == "automatic=0;metric=55", "Internet priority lost.");
                Assert(Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] == "automatic=0;metric=5", "Company priority restored prematurely.");
            }
        }

        private static void Test(string name, Action action) { action(); passed++; Console.WriteLine("PASS " + name); }
        private static Fixture ModeThreeCleanupFixture()
        {
            Fixture f = new Fixture();
            f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
            f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi;
            f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
            f.Start(); f.Platform.Calls.Clear();
            return f;
        }

        private static void AssertPendingDependencies(Fixture f, int writes, int stops)
        {
            Assert(f.Runtime.HasPending && !f.Runtime.IsActive && f.Runtime.State == "CleanupPending" &&
                f.Journal.Stored != null && f.Journal.Stored.Phase == "RecoveryRequired", "Failure did not retain recovery ownership.");
            Assert(f.Dns.Running && f.Dns.Stops == stops && f.Platform.Writes == writes &&
                !f.Platform.Calls.Contains("remove:Route4"), "Unverified NRPT lost DNS/routes or changed metrics.");
            Assert(!f.Dns.ResolveRoute("192.0.2.90"), "Pending listener still admitted route writes.");
        }

        private static Fixture PreparedReadFixture()
        {
            Fixture f = new Fixture(); f.Request.CorporateCidrs.Add("10.0.0.0/8");
            Assert(f.Runtime.Arm(f.Request, true).Success, "fixture arm failed");
            f.Platform.Writes = f.Platform.Removes = f.Platform.Reads = 0;
            f.Journal.Saves = f.Journal.Deletes = 0;
            return f;
        }
        private static void AssertPreparedPreserved(Fixture f, string fingerprint)
        {
            AssertNoReconciliationEffects(f);
            Assert(DualJournalFingerprint.Compute(f.Journal.Stored) == fingerprint, "Prepared journal or authentication routes changed.");
        }
        private static Fixture StaleFixture(bool wasRunning)
        {
            Fixture f = new Fixture();
            if (wasRunning) f.Start(); else Assert(f.Runtime.Arm(f.Request, true).Success, "fixture arm failed");
            foreach (string key in f.Platform.Values.Keys.Where(k => !k.StartsWith("Metric4|", StringComparison.Ordinal)).ToList()) f.Platform.Values.Remove(key);
            f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] = "automatic=1;metric=25";
            f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] = "automatic=1;metric=40";
            f.Dns = new FakeDns { Calls = f.Platform.Calls };
            f.Runtime = new DualNetworkRuntime(f.Platform, f.Journal, f.Dns, delegate { return f.Now; });
            f.Platform.Writes = f.Platform.Removes = f.Platform.Reads = 0; f.Journal.Saves = f.Journal.Deletes = 0;
            f.Platform.Calls.Clear(); return f;
        }
        private static void AssertNoReconciliationEffects(Fixture f)
        {
            Assert(f.Platform.Writes == 0 && f.Platform.Removes == 0 && f.Journal.Saves == 0 && f.Journal.Deletes == 0 &&
                f.Dns.Starts == 0 && f.Dns.Stops == 0 && f.Dns.Pauses == 0, "Reconciliation changed network or deleted original journal.");
        }
        private static void WithJournalDirectory(Action<string> action)
        {
            string root = Environment.GetEnvironmentVariable("DUAL_JOURNAL_TEST_ROOT");
            if (string.IsNullOrWhiteSpace(root)) root = Path.GetTempPath();
            root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
            string leaf = "dual-archive-test-" + Guid.NewGuid().ToString("N");
            string directory = Path.Combine(root, leaf); Directory.CreateDirectory(directory);
            try { action(directory); }
            catch { Console.Error.WriteLine("Archive fixture files: " + string.Join(";", Directory.GetFiles(directory, "*", SearchOption.AllDirectories))); throw; }
            finally
            {
                Assert(Path.GetDirectoryName(Path.GetFullPath(directory)).TrimEnd(Path.DirectorySeparatorChar) == root && Path.GetFileName(directory) == leaf, "Unsafe test cleanup path.");
                if (Directory.Exists(directory)) Directory.Delete(directory, true);
            }
        }
        private static Fixture ProtectedModeThree()
        {
            Fixture f = new Fixture();
            f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
            f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi;
            f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
            f.Start();
            // Trigger an ordinary readback failure, then restore the fixture's
            // healthy ordinary topology before the next manual Start.
            f.Platform.Snapshot.Adapters[0].Address = "192.0.2.11";
            Assert(!f.Runtime.ValidateCurrent().Success, "failed topology fixture did not stop");
            f.AssertProtected();
            f.Platform.Snapshot.Adapters[0].Address = "192.0.2.10";
            return f;
        }

        private static Fixture PausedRecoveryFixture(bool resetMetrics)
        {
            Fixture f = new Fixture(); f.Start();
            foreach (string key in f.Platform.Values.Keys.Where(k => k.StartsWith("Route4|", StringComparison.Ordinal)).ToList())
                f.Platform.Values.Remove(key);
            if (resetMetrics)
                foreach (DualJournalEntry entry in f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4))
                    f.Platform.Values[Key(entry.Resource)] = "automatic=1;metric=77";
            f.Platform.Snapshot.StableSeconds = 0;
            f.Platform.Snapshot.ExternalDefaultPreferred = false;
            // Preserve dependencies via a real cleanup fault, not the old
            // egress precheck bug that left NRPT pointing at paused DNS.
            f.Platform.FailRemoveKind = DualResourceKind.Nrpt;
            Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.HasPending && !f.Runtime.IsActive && f.Dns.Running,
                "fixture did not preserve pending listener and NRPT");
            f.Platform.Snapshot.StableSeconds = 12;
            f.Platform.Snapshot.ExternalDefaultPreferred = true;
            f.Platform.Calls.Clear();
            return f;
        }

        private static void RequireFields(Type type, string fields)
        {
            string[] actual = type.GetProperties().Select(p => p.Name).Concat(type.GetFields().Select(f => f.Name)).OrderBy(x => x, StringComparer.Ordinal).ToArray();
            Assert(actual.SequenceEqual(fields.Split(' ').OrderBy(x => x, StringComparer.Ordinal)), "Fingerprint schema changed: " + type.Name);
        }

        // Fake read-only batch adapter. In particular, an omitted Restored row
        // must be detectable even if its absence happens to be true.
        private sealed class ArchiveInspectionPlatform : FakePlatform, IDualArchiveInspectionPlatform
        {
            internal readonly List<int> Sizes = new List<int>();
            internal readonly List<string> Seen = new List<string>();
            internal int FailBatchAt, OwnerChecks;
            internal bool UntrackedOwner;
            public void VerifyArchiveOwnerAbsent(string owner)
            {
                Assert(owner == Journal.Stored.Owner, "Checked different owner.");
                OwnerChecks++;
                if (UntrackedOwner) throw new IOException("untracked dependency");
            }
            public void VerifyArchiveAbsenceBatch(IList<DualJournalEntry> entries, string owner)
            {
                Assert(entries.Count > 0 && entries.Count <= 96 && owner == Journal.Stored.Owner, "Invalid archive batch scope.");
                DualResourceKind kind = entries[0].Resource.Kind;
                Assert(kind == DualResourceKind.Route4 || kind == DualResourceKind.Nrpt, "Batched a metric.");
                Sizes.Add(entries.Count);
                if (Sizes.Count == FailBatchAt) throw new IOException("fixture incomplete absence read");
                foreach (DualJournalEntry item in entries)
                {
                    Assert(item.Resource.Owner == owner && item.Resource.Kind == kind, "Mixed archive group.");
                    string key = Key(item.Resource);
                    Seen.Add(key);
                    if (Values.ContainsKey(key)) throw new InvalidOperationException("fixture still present");
                }
            }
        }

        private static Fixture ArchiveInspectionFixture(int routes, int policies, out ArchiveInspectionPlatform platform)
        {
            Fixture f = StaleFixture(true);
            platform = new ArchiveInspectionPlatform { Journal = f.Journal, Snapshot = f.Platform.Snapshot };
            foreach (var pair in f.Platform.Values) platform.Values.Add(pair.Key, pair.Value);
            f.Platform = platform;
            f.Dns.Calls = platform.Calls;
            f.Runtime = new DualNetworkRuntime(platform, f.Journal, f.Dns, delegate { return f.Now; });
            DualJournalDocument doc = f.Journal.Stored;
            doc.Entries.RemoveAll(e => e.Resource.Kind != DualResourceKind.Metric4);
            // Interleave kinds so the ordered evidence cannot simply echo the batches.
            for (int i = 0; i < Math.Max(routes, policies); i++)
            {
                if (i < policies) doc.Entries.Add(new DualJournalEntry {
                    Resource = new DualResource { Kind = DualResourceKind.Nrpt, Namespace = "host" + i + ".example.test", Owner = doc.Owner },
                    After = "server=127.0.0.1;owner=" + doc.Owner, Applied = true, Restored = i == 0 });
                if (i < routes) doc.Entries.Add(new DualJournalEntry {
                    Resource = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp, Owner = doc.Owner,
                        Destination = "203.0.113." + (i + 101) + "/32", NextHop = "0.0.0.0" },
                    After = "metric=1", Applied = true, Restored = i == 0 });
            }
            doc.LoadedBytesSha256 = new string('A', 64);
            return f;
        }

        private static void ArchiveInspectionTests()
        {
            Test("no journaled DNS entries still requires owner inspection before every archive read", delegate
            {
                ArchiveInspectionPlatform p;
                Fixture f = ArchiveInspectionFixture(1, 0, out p);
                var preview = f.Runtime.ReviewStaleSession();
                Assert(preview.CanArchive && p.OwnerChecks == 1, "Owner not verified.");
                p.UntrackedOwner = true;
                Assert(!f.Runtime.ArchiveReviewedSession(true, preview).Success && p.OwnerChecks == 2 && f.Journal.Archives == 0, "Untracked DNS overlooked.");
                AssertNoReconciliationEffects(f);
            });
            Test("139-entry preview reads two batches and two metrics; approval repeats both reviews", delegate
            {
                ArchiveInspectionPlatform p;
                Fixture f = ArchiveInspectionFixture(53, 84, out p);
                var doc = f.Journal.Stored;
                Assert(f.Runtime.HasPending && f.Runtime.NeedsJournalReview, "Startup journal not detected.");
                var before = DualJournalFingerprint.Compute(doc);
                var preview = f.Runtime.ReviewStaleSession();
                Assert(preview.CanArchive && preview.Entries.Count == 139 && p.Captures == 1 && p.Reads == 2 &&
                    p.Sizes.SequenceEqual(new[] { 53, 84 }), preview.Message);
                Assert(preview.Entries.Select(e => Key(e.Resource)).SequenceEqual(doc.Entries.Select(e => Key(e.Resource))) &&
                    preview.Entries.Count(e => e.Disposition == "Absent" && e.ObservedValue == null) == 137 &&
                    preview.Entries.Count(e => e.Disposition == "AlreadyAtOriginalPolicy" && e.ObservedValue != null) == 2,
                    "Original order or observed policies lost.");
                Assert(!f.Runtime.ArchiveReviewedSession(false, preview).Success &&
                    !f.Runtime.ArchiveReviewedSession(true, null).Success && p.Captures == 1 &&
                    f.Journal.Archives == 0 && DualJournalFingerprint.Compute(f.Journal.Stored) == before,
                    "Preview or missing approval changed the journal.");
                AssertNoReconciliationEffects(f);
                f.Now = f.Now.AddMinutes(1);
                var result = f.Runtime.ArchiveReviewedSession(true, preview);
                Assert(result.Success && f.Journal.Archives == 1 && f.Journal.Stored == null && p.Captures == 3 &&
                    !f.Runtime.NeedsJournalReview && p.Reads == 6 && p.Sizes.SequenceEqual(new[] { 53, 84, 53, 84, 53, 84 }) &&
                    f.Journal.Evidence.ReviewedUtc == f.Now && DualJournalFingerprint.Compute(f.Journal.Archived) == before,
                    "Archive did not obtain two fresh reviews: " + result.Message);
                AssertNoReconciliationEffects(f);
            });
            Test("stale inspection chunks both kinds at 96 and includes restored rows exactly once", delegate
            {
                ArchiveInspectionPlatform p;
                Fixture f = ArchiveInspectionFixture(97, 193, out p);
                var report = f.Runtime.ReviewStaleSession();
                var expected = f.Journal.Stored.Entries.Where(e => e.Resource.Kind != DualResourceKind.Metric4)
                    .Select(e => Key(e.Resource)).OrderBy(k => k, StringComparer.Ordinal);
                Assert(report.CanArchive && p.Sizes.SequenceEqual(new[] { 96, 1, 96, 96, 1 }) && p.Reads == 2 &&
                    p.Seen.OrderBy(k => k, StringComparer.Ordinal).SequenceEqual(expected) && f.Journal.Archives == 0,
                    "Missing, duplicated or incorrectly split absence check: " + report.Message);
                AssertNoReconciliationEffects(f);
            });
            Test("partial archive inspection or reappeared restored resource blocks retirement without fallback", delegate
            {
                foreach (string variant in new[] { "preview", "final", "route", "policy", "metric" })
                {
                    ArchiveInspectionPlatform p;
                    Fixture f = ArchiveInspectionFixture(53, 84, out p);
                    var before = DualJournalFingerprint.Compute(f.Journal.Stored);
                    if (variant == "preview") p.FailBatchAt = 2;
                    var preview = f.Runtime.ReviewStaleSession();
                    if (variant == "preview")
                        Assert(!preview.CanArchive && !f.Runtime.ArchiveReviewedSession(true, preview).Success &&
                            p.Sizes.Count == 2 && p.Reads == 0, "Failed batch fell back or accepted partial evidence.");
                    else
                    {
                        Assert(preview.CanArchive, preview.Message);
                        if (variant == "final") p.FailBatchAt = 6;
                        else
                        {
                            var kind = variant == "route" ? DualResourceKind.Route4 :
                                variant == "policy" ? DualResourceKind.Nrpt : DualResourceKind.Metric4;
                            var row = f.Journal.Stored.Entries.First(e => e.Resource.Kind == kind &&
                                (kind == DualResourceKind.Metric4 || e.Restored));
                            p.Values[Key(row.Resource)] = row.After;
                        }
                        Assert(!f.Runtime.ArchiveReviewedSession(true, preview).Success, "Unsafe retirement: " + variant);
                        if (variant == "final") Assert(p.Sizes.Count == 6 && p.Reads == 4, "Incomplete final review ignored.");
                    }
                    Assert(f.Journal.Archives == 0 && DualJournalFingerprint.Compute(f.Journal.Stored) == before,
                        "Incomplete inspection retired or modified the journal.");
                    AssertNoReconciliationEffects(f);
                }
            });
            Test("approval never transfers to another journal, changed raw bytes or different eligible metric", delegate
            {
                foreach (string variant in new[] { "replacement", "bytes", "external metric" })
                {
                    ArchiveInspectionPlatform p;
                    Fixture f = ArchiveInspectionFixture(2, 3, out p);
                    var preview = f.Runtime.ReviewStaleSession();
                    Assert(preview.CanArchive && preview.JournalBytesSha256 == new string('A', 64), "Invalid preview fixture.");
                    if (variant == "replacement")
                    {
                        ArchiveInspectionPlatform other;
                        f.Journal.Stored = ArchiveInspectionFixture(2, 3, out other).Journal.Stored;
                        Assert(DualJournalFingerprint.Compute(f.Journal.Stored) != preview.JournalFingerprint, "Replacement not distinct.");
                    }
                    else if (variant == "bytes")
                    {
                        f.Journal.Stored.LoadedBytesSha256 = new string('B', 64);
                        Assert(DualJournalFingerprint.Compute(f.Journal.Stored) == preview.JournalFingerprint, "Semantic change in bytes-only fixture.");
                    }
                    else p.Values[Key(f.Journal.Stored.Entries[0].Resource)] = "automatic=0;metric=19";
                    var current = f.Journal.Stored;
                    var fingerprint = DualJournalFingerprint.Compute(current);
                    Assert(!f.Runtime.ArchiveReviewedSession(true, preview).Success && f.Journal.Archives == 0 &&
                        f.Journal.Stored == current && DualJournalFingerprint.Compute(current) == fingerprint, "Stale approval accepted: " + variant);
                    Assert(f.Runtime.ReviewStaleSession().CanArchive, "Fixture should be independently eligible for new approval.");
                    AssertNoReconciliationEffects(f);
                }
            });
            Test("journal first seen after startup still offers review on every activation path", delegate
            {
                foreach (string action in new[] { "prepare", "arm", "start", "unreadable" })
                {
                    Fixture f = new Fixture();
                    Assert(!f.Runtime.HasPending && !f.Runtime.NeedsJournalReview, "Fresh instance marked stale.");
                    f.Journal.Stored = StaleFixture(true).Journal.Stored;
                    f.Journal.FailLoad = action == "unreadable";
                    var result = action == "prepare" ? f.Runtime.Prepare(f.Request) :
                        action == "arm" ? f.Runtime.Arm(f.Request, true) : f.Runtime.Start(f.Request, true);
                    Assert(!result.Success && f.Runtime.HasPending && f.Runtime.NeedsJournalReview &&
                        f.Platform.Captures == 0 && f.Platform.Writes == 0 && f.Journal.Saves == 0 && f.Journal.Archives == 0,
                        "Late journal missed by " + action);
                }
            });
            Test("startup separates old or unreadable journals from protected resume without network reads", delegate
            {
                foreach (string variant in new[] { "Running", "RecoveryRequired", "unreadable", "InternetProtected" })
                {
                    Fixture f = StaleFixture(true);
                    if (variant == "unreadable") f.Journal.FailLoad = true;
                    else if (variant == "InternetProtected") f.Journal.Stored = ProtectedModeThree().Journal.Stored;
                    else f.Journal.Stored.Phase = variant;
                    int captures = f.Platform.Captures;
                    Assert(f.Runtime.HasPending && f.Runtime.NeedsJournalReview == (variant != "InternetProtected"),
                        "Wrong startup review hint: " + variant);
                    Assert(f.Platform.Captures == captures && f.Platform.Reads == 0 && f.Journal.Archives == 0,
                        "Startup hint performed a live review.");
                    AssertNoReconciliationEffects(f);
                }
            });
        }

        private sealed class AuditPlatform : FakePlatform, IDualRouteAuditCapture
        {
            internal int Audits;
            internal Func<DualResource[], bool[]> Report;
            internal Action AfterSample;

            public NetworkSnapshot CaptureForAudit(DualResource[] known, out bool[] matched)
            {
                ++Audits;
                NetworkSnapshot snapshot = Capture();
                matched = Report != null ? Report(known) : known.Select(r =>
                    r.Kind == DualResourceKind.Route4 && r.Destination != ConflictingDestination &&
                    Values.ContainsKey(Key(r)) && Values[Key(r)] == "metric=1").ToArray();
                if (AfterSample != null) AfterSample();
                return snapshot;
            }
        }

        private static Fixture AuditFixture(out AuditPlatform platform, bool modeThree = true)
        {
            Fixture f = new Fixture();
            platform = new AuditPlatform { Snapshot = f.Platform.Snapshot, Journal = f.Journal };
            foreach (var pair in f.Platform.Values) platform.Values.Add(pair.Key, pair.Value);
            f.Platform = platform; f.Dns.Calls = platform.Calls;
            f.Runtime = new DualNetworkRuntime(platform, f.Journal, f.Dns, delegate { return f.Now; });
            if (modeThree)
            {
                f.Request.Mode = WorkMode.WifiCorporateWiredInternet;
                platform.Snapshot.DefaultExitVerified = true; platform.Snapshot.ExternalDefaultPreferred = false;
                platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi;
                platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
            }
            return f;
        }

        private static void RouteAuditTests()
        {
            Test("policy loss is visible without stopping DNS or rewriting any resource", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                var owner = f.Journal.Stored.Owner;
                var names = f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Nrpt)
                    .Select(e => e.Resource.Namespace).ToArray();
                Assert(names.Length >= 2, "no active policy fixture");
                int saves = f.Journal.Saves, writes = p.Writes, removes = p.Removes, captures = p.Captures;
                var generation = f.Runtime.Generation;
                string[] wrong = { "", "empty", DualNetworkRuntime.PolicyProof(owner, names.Skip(1)),
                    DualNetworkRuntime.PolicyProof("another-owner", names),
                    DualNetworkRuntime.PolicyProof(owner, names.Skip(1).Concat(new[] { "other.test" })),
                    DualNetworkRuntime.PolicyProof(owner, names.Skip(1).Concat(new[] { names[1] })) };
                foreach (string proof in wrong)
                {
                    p.Snapshot.OwnedPolicyProof = proof;
                    var result = f.Runtime.ValidateCurrent();
                    Assert(!result.Success && !result.Pending && result.State == "PolicyUnverified" &&
                        !result.Message.Contains("example.test") && !result.Message.Contains(owner), "false positive or raw evidence");
                    Assert(f.Runtime.IsActive && f.Dns.Running && f.Runtime.Generation == generation &&
                        !f.Runtime.HasPending && f.Journal.Saves == saves && p.Writes == writes &&
                        p.Removes == removes && f.Dns.Pauses == 0 && p.Captures == ++captures, "policy review mutated state");
                }
                p.Snapshot.OwnedPolicyProof = DualNetworkRuntime.PolicyProof(owner, names.Reverse().Select(n => n.ToUpperInvariant()));
                Assert(f.Runtime.ValidateCurrent().Success && f.Dns.Resumes == 1, "exact return did not clear warning");
                Assert(f.Runtime.Stop(true).Success, "normal explicit stop failed");
                f.AssertClean();
            });
            Test("incomplete final policy receipt cannot open DNS admission", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p);
                f.Dns.AfterStartPaused = delegate { p.Snapshot.OwnedPolicyProof = "empty"; };
                var result = f.Runtime.Start(f.Request,true);
                Assert(!result.Success && !f.Runtime.IsActive && f.Dns.Resumes == 0 &&
                    !f.Dns.ResolveRoute("192.0.2.70"), "incomplete effective policies admitted DNS");
            });
            Test("a late missing policy result cannot affect a new generation", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                long original = f.Runtime.Generation;
                p.AfterSample = delegate {
                    p.AfterSample = null;
                    Assert(f.Runtime.Stop(true).Success, "stop during audit");
                    f.Start();
                    p.Snapshot.OwnedPolicyProof = "empty";
                };
                var result = f.Runtime.ValidateCurrent();
                Assert(result.Success && f.Runtime.Generation > original && f.Runtime.IsActive, "old warning crossed generation");
                Assert(f.Runtime.ValidateCurrent().State == "PolicyUnverified", "new evidence ignored");
            });
            Test("mode two keeps its existing policy verification", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p, false); p.Snapshot.OwnedPolicyProof = ""; f.Start();
                Assert(f.Runtime.ValidateCurrent().Success, "mode two received mode three guard");
            });
            Test("first journal save failure leaves no changes and permits explicit Start on the same runtime", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p);
                f.Journal.FailSaveAt = 1;
                Assert(!f.Runtime.Start(f.Request, true).Success && f.Journal.Saves == 1 && p.Writes == 0 &&
                    p.Removes == 0 && f.Dns.Starts == 0 && f.Journal.Deletes == 0, "failed creation changed resources");
                f.AssertClean();
                f.Journal.FailSaveAt = 0;
                f.Start();
                Assert(f.Runtime.IsActive && f.Dns.Running && f.Journal.Stored.Phase == "Running", "explicit retry did not start");
                Assert(f.Runtime.Stop(true).Success, "retry cleanup failed"); f.AssertClean();
            });
            Test("mode three snapshot renews exact and covered addresses for 60 seconds from capture start", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p);
                f.Request.CorporateCidrs.Add("10.0.0.0/8"); f.Start();
                string[] known = { "192.0.2.90", "10.66.16.104" };
                Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, known), "initial DNS routes");
                int reads = p.Reads, writes = p.Writes, captures = p.Captures, saves = f.Journal.Saves;
                f.Now = f.Now.AddSeconds(50);
                p.AfterSample = delegate { f.Now = f.Now.AddSeconds(19); };
                Assert(f.Runtime.ValidateCurrent().Success && p.Audits == 1, "snapshot audit not used");
                f.Now = f.Now.AddSeconds(40); // 59 seconds after the capture began.
                Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, known) && f.Dns.ResolveRoute("10.66.16.105"),
                    "existing or newly covered address rejected");
                Assert(p.Captures == captures + 1 && p.Reads == reads && p.Writes == writes && f.Journal.Saves == saves,
                    "matched snapshot did not eliminate redundant route reads");
                f.Now = f.Now.AddSeconds(1);
                Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, known) && p.Reads == reads + 2,
                    "receipt time extended the lifetime beyond the 60-second boundary");
            });
            Test("snapshot only renews individually matched routes and preserves the opposite target guard", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                Assert(f.Dns.ResolveRoute("192.0.2.90") && f.Dns.ResolveRoute("192.0.2.91"), "initial DNS routes");
                p.Report = known => known.Select(r => r.Destination != "192.0.2.91/32").ToArray();
                f.Now = f.Now.AddSeconds(55);
                Assert(f.Runtime.ValidateCurrent().Success, "missing evidence paused the session");
                int reads = p.Reads, writes = p.Writes;
                f.Now = f.Now.AddSeconds(6);
                Assert(f.Dns.ResolveRoute("192.0.2.90") && p.Reads == reads, "valid match lost");
                Assert(f.Dns.ResolveRoute("192.0.2.91") && p.Reads == reads + 1, "false match renewed");
                Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Internet, new[] { "192.0.2.90" }) &&
                    p.Writes == writes, "snapshot changed target ownership");
            });
            Test("null short and long audit results cannot renew even a matching prefix", delegate
            {
                foreach (int delta in new[] { -1, 0, 1 })
                {
                    AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                    Assert(f.Dns.ResolveRoute("192.0.2.90") && f.Dns.ResolveRoute("192.0.2.91"), "initial DNS routes");
                    p.Report = known => delta == 0 ? null : Enumerable.Repeat(true, known.Length + delta).ToArray();
                    f.Now = f.Now.AddSeconds(55);
                    Assert(f.Runtime.ValidateCurrent().Success && p.Audits == 1, "malformed audit affected topology validation");
                    int reads = p.Reads;
                    f.Now = f.Now.AddSeconds(6);
                    Assert(f.Dns.ResolveRoute("192.0.2.90") && p.Reads == reads + 1, "malformed audit renewed route");
                }
            });
            Test("missing live route remains subject to normal failure and is never recreated", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                Assert(f.Dns.ResolveRoute("192.0.2.90"), "initial DNS route");
                var route = f.Journal.Stored.Entries.Single(e => e.Resource.Destination == "192.0.2.90/32").Resource;
                Assert(p.Values.Remove(Key(route)), "fixture route not installed");
                int writes = p.Writes;
                f.Now = f.Now.AddSeconds(55);
                Assert(f.Runtime.ValidateCurrent().Success, "audit replaced normal route read");
                f.Now = f.Now.AddSeconds(6);
                Assert(!f.Dns.ResolveRoute("192.0.2.90") && !f.Runtime.IsActive && p.Writes == writes &&
                    !p.Values.ContainsKey(Key(route)), "missing route renewed or recreated");
            });
            Test("mode two and captures lasting at least 20 seconds keep the original expiry", delegate
            {
                foreach (int delay in new[] { 0, 20, 21 })
                {
                    AuditPlatform p; Fixture f = AuditFixture(out p, delay != 0); f.Start();
                    Assert(f.Dns.ResolveRoute("192.0.2.90"), "initial DNS route");
                    f.Now = f.Now.AddSeconds(50);
                    p.AfterSample = delegate { f.Now = f.Now.AddSeconds(delay); };
                    Assert(f.Runtime.ValidateCurrent().Success && p.Audits == (delay == 0 ? 0 : 1), "audit scope or delay");
                    if (delay == 0) f.Now = f.Now.AddSeconds(11);
                    int reads = p.Reads;
                    Assert(f.Dns.ResolveRoute("192.0.2.90") && p.Reads == reads + 1, "unexpected cache renewal");
                }
            });
            Test("mode three matched snapshots retain independent every-sixth route verification", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                var audited = new List<string>();
                p.BeforeResourceRead = delegate(DualResource r) { if (r.Kind == DualResourceKind.Route4) audited.Add(Key(r)); };
                for (int i = 1; i <= 12; ++i)
                {
                    f.Now = f.Now.AddSeconds(10);
                    Assert(f.Runtime.ValidateCurrent().Success && audited.Count == i / 6, "independent audit cadence changed");
                }
                Assert(audited.Distinct().Count() == 2, "independent audit did not rotate");
            });
            Test("mode three audit does not run during preparation or override a topology change", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p);
                Assert(f.Runtime.Arm(f.Request, true).Success && f.Runtime.ValidateCurrent().Success && p.Audits == 0,
                    "prepared session used live route evidence");
                f.Start();
                Assert(f.Dns.ResolveRoute("192.0.2.90"), "initial DNS route");
                p.Snapshot.Adapters[0].Address = "192.0.2.11";
                Assert(!f.Runtime.ValidateCurrent().Success && p.Audits == 1 && !f.Runtime.IsActive &&
                    !f.Dns.ResolveRoute("192.0.2.90"), "matching routes masked topology drift");
            });
            Test("DNS write between capture and validation invalidates that snapshot", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                Assert(f.Dns.ResolveRoute("192.0.2.90"), "initial DNS route");
                f.Now = f.Now.AddSeconds(55);
                bool wrote = false;
                p.AfterSample = delegate { wrote = f.Dns.ResolveRoute("192.0.2.91"); };
                Assert(f.Runtime.ValidateCurrent().Success && wrote, "interleaved DNS write failed");
                int reads = p.Reads;
                f.Now = f.Now.AddSeconds(6);
                Assert(f.Dns.ResolveRoute("192.0.2.91") && p.Reads == reads, "newly written route expired");
                Assert(f.Dns.ResolveRoute("192.0.2.90") && p.Reads == reads + 1, "pre-write snapshot renewed old route");
            });
            Test("old audit cannot validate or advance the new generation's six-check rotation", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                long original = f.Runtime.Generation;
                p.AfterSample = delegate
                {
                    p.AfterSample = null;
                    Assert(f.Runtime.Stop(true).Success, "stop during audit");
                    f.Start();
                };
                Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.Generation > original && f.Runtime.IsActive,
                    "stale capture affected new generation");
                int reads = p.Reads;
                for (int i = 0; i < 5; ++i)
                    Assert(f.Runtime.ValidateCurrent().Success && p.Reads == reads, "old generation advanced the audit");
                Assert(f.Runtime.ValidateCurrent().Success && p.Reads == reads + 1, "new generation missed its own audit");
            });
            Test("route read timeout during audit preserves cooldown and requires a targeted recheck", delegate
            {
                AuditPlatform p; Fixture f = AuditFixture(out p); f.Start();
                Assert(f.Dns.ResolveRoute("192.0.2.90") && f.Dns.ResolveRoute("192.0.2.91"), "initial DNS routes");
                f.Now = f.Now.AddSeconds(61);
                p.AfterSample = delegate
                {
                    p.AfterSample = null;
                    p.BeforeRead = delegate { p.BeforeRead = null; throw new DualReadUnavailableException("worker_timeout:response"); };
                    Assert(!f.Dns.ResolveRoute("192.0.2.90"), "unverified DNS answer accepted");
                };
                Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred" && f.Runtime.LastFailure != null &&
                    f.Runtime.LastFailure.Deferred, "in-flight snapshot cleared a deferred read");
                int reads = p.Reads, captures = p.Captures;
                f.Now = f.Now.AddSeconds(4);
                Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred" && !f.Dns.ResolveRoute("192.0.2.90") &&
                    p.Captures == captures && p.Reads == reads, "cooldown was bypassed");
                f.Now = f.Now.AddSeconds(1);
                var checkedRoutes = new List<string>();
                p.BeforeResourceRead = delegate(DualResource r) { checkedRoutes.Add(r.Destination); };
                Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.LastFailure == null &&
                    checkedRoutes.SequenceEqual(new[] { "192.0.2.90/32" }), "deferred route was not actually read");
                Assert(f.Dns.ResolveRoute("192.0.2.91") && checkedRoutes.SequenceEqual(new[] { "192.0.2.90/32", "192.0.2.91/32" }),
                    "snapshot with a pending timeout renewed another route");
            });
        }
        private static void FingerprintTests()
        {
            Test("journal fingerprint is independent of property cache order and GC", delegate
            {
                var doc = new DualJournalDocument { Owner = "test", Generation = 1, Scope = "test", Phase = "test" };
                doc.Entries.Add(new DualJournalEntry { Resource = new DualResource { Kind = DualResourceKind.Route4, Owner = "test" } });
                string expected = DualJournalFingerprint.Compute(doc);
                var flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.IgnoreCase;
                for (int i=0; i<3; ++i)
                {
                    GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
                    typeof(DualJournalDocument).GetProperty(i == 0 ? "Entries" : "Generation", flags);
                    typeof(DualJournalEntry).GetProperty(i == 1 ? "Restored" : "Applied");
                    typeof(DualResource).GetProperty(i == 2 ? "Owner" : "NextHop", flags);
                    Assert(DualJournalFingerprint.Compute(doc) == expected, "Unchanged journal fingerprint depends on reflection order");
                    var codec = new JavaScriptSerializer();
                    var copy = codec.Deserialize<DualJournalDocument>(codec.Serialize(doc));
                    Assert(DualJournalFingerprint.Compute(copy) == expected, "Fingerprint changed across disk codec");
                }
            });
            Test("whole journal fingerprint distinguishes every value and ordered record", delegate
            {
                RequireFields(typeof(DualJournalDocument), "Version Scope Owner Generation Phase Entries");
                RequireFields(typeof(DualJournalEntry), "Resource Before After Applied Restored");
                RequireFields(typeof(DualResource), "Kind InterfaceId Destination NextHop Namespace Owner");
                var original = new DualJournalDocument { Owner = "o", Generation = 3, Scope = "s", Phase = "p" };
                original.Entries.Add(new DualJournalEntry { Resource = new DualResource { Kind = DualResourceKind.Route4, Owner = "o" } });
                original.Entries.Add(new DualJournalEntry { Resource = new DualResource { Kind = DualResourceKind.Nrpt } });
                var codec = new JavaScriptSerializer();
                string baseline = DualJournalFingerprint.Compute(original);
                Action<DualJournalDocument>[] changes = {
                    d => d.Version++, d => d.Scope += "|", d => d.Owner = "O", d => d.Generation++, d => d.Phase = "",
                    d => d.Entries.Reverse(), d => d.Entries.RemoveAt(0), d => d.Entries[0] = null,
                    d => d.Entries[0].Resource = null, d => d.Entries[0].Before = "", d => d.Entries[0].After = "a",
                    d => d.Entries[0].Applied = true, d => d.Entries[0].Restored = true,
                    d => d.Entries[0].Resource.Kind = DualResourceKind.Metric4, d => d.Entries[0].Resource.Owner = null,
                    d => d.Entries[0].Resource.InterfaceId = "i", d => d.Entries[0].Resource.Destination = "d",
                    d => d.Entries[0].Resource.NextHop = "h", d => d.Entries[0].Resource.Namespace = "n"
                };
                foreach (var change in changes)
                {
                    var copy = codec.Deserialize<DualJournalDocument>(codec.Serialize(original));
                    change(copy);
                    Assert(DualJournalFingerprint.Compute(copy) != baseline, "Actual change not detected");
                }
            });
        }

        public static int Main()
        {
            try
            {
                FingerprintTests();
                RouteAuditTests();
                ArchiveInspectionTests();
                Test("paused runtime persists RecoveryRequired instead of Running", delegate
                {
                    Fixture f = PausedRecoveryFixture(true);
                    Assert(f.Journal.Stored.Phase == "RecoveryRequired" && f.Journal.Stored.Generation == f.Runtime.Generation,
                        "disk still claimed a running generation");
                    Assert(f.Runtime.CanExplicitRecovery && !f.Dns.ResolveRoute("192.0.2.90"), "pause retained admitted DNS");
                    int captures = f.Platform.Captures, saves = f.Journal.Saves;
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Platform.Captures == captures && f.Journal.Saves == saves,
                        "paused polling performed recovery");
                });
                Test("pause save failure preserves original diagnostic and closes recovery gate", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    f.Platform.Snapshot.ExternalDefaultPreferred = false; f.Platform.Snapshot.StableSeconds = 0;
                    f.Journal.BeforeSave = delegate { throw new IOException("fixture persistent journal failure"); };
                    DualOperationResult result = f.Runtime.ValidateCurrent();
                    Assert(!result.Success && result.Pending && result.Message.Contains("写盘失败") && !f.Runtime.CanExplicitRecovery,
                        "failed persistence was hidden or enabled recovery");
                    Assert(f.Runtime.LastFailure != null && f.Runtime.LastFailure.Stage != "persistence" && !f.Runtime.IsActive,
                        "secondary persistence error masked original failure");
                    Assert(f.Journal.Stored.Phase == "Running" && !f.Dns.ResolveRoute("192.0.2.90"), "fixture save failure not exercised");
                });
                Test("explicit recovery removes dependencies before DNS and rebaselines externally reset metrics", delegate
                {
                    Fixture f = PausedRecoveryFixture(true); string oldOwner = f.Journal.Stored.Owner; long oldGeneration = f.Journal.Stored.Generation;
                    int archives = f.Journal.Archives;
                    Assert(f.Runtime.ResumeAfterChange(f.Request, true).Success, "explicit recovery failed");
                    Assert(f.Runtime.IsActive && !f.Runtime.HasPending && f.Journal.Stored.Phase == "Running" && f.Journal.Stored.Owner == oldOwner && f.Journal.Stored.Generation > oldGeneration,
                        "new admitted transaction missing");
                    Assert(f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4).All(e => e.Before == "automatic=1;metric=77"),
                        "restart invented original metric baseline");
                    int stop = f.Platform.Calls.IndexOf("dns:stop"), lastRemove = f.Platform.Calls.LastIndexOf("remove:Nrpt");
                    Assert(stop > lastRemove && lastRemove >= 0 && f.Journal.Archives == archives && f.Journal.Deletes == 0,
                        "unsafe dependency order or archival of live owner");
                    Assert(f.Runtime.Stop(true).Success, "cleanup failed"); f.AssertClean();
                    Assert(f.Platform.Values.Values.All(v => v == "automatic=1;metric=77"), "new baseline not restored");
                });
                Test("explicit recovery retains still-owned metric undo baseline and double click is inert", delegate
                {
                    Fixture f = PausedRecoveryFixture(false);
                    Func<long, RuleTarget, string[], bool> oldCallback = f.Dns.Callback; long oldGeneration = f.Dns.Generation;
                    Assert(f.Runtime.ResumeAfterChange(f.Request, true).Success, "recovery failed");
                    Assert(f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4).All(e => e.Before.StartsWith("automatic=1;")),
                        "owned manual priority became false baseline");
                    int writes = f.Platform.Writes, removes = f.Platform.Removes, starts = f.Dns.Starts, saves = f.Journal.Saves;
                    Assert(!oldCallback(oldGeneration, RuleTarget.Corporate, new[] { "192.0.2.91" }) && f.Platform.Writes == writes,
                        "same-owner restart accepted the previous generation's callback");
                    Assert(f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Platform.Writes == writes && f.Platform.Removes == removes &&
                        f.Dns.Starts == starts && f.Journal.Saves == saves, "duplicate click repeated transaction");
                    Assert(f.Runtime.Stop(true).Success, "cleanup failed"); f.AssertClean();
                    Assert(f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] == "automatic=1;metric=25",
                        "original corporate metric baseline lost");
                });
                Test("explicit recovery gates are read-only for unsafe or unknown network ownership", delegate
                {
                    foreach (string conflict in new[] { "manual", "vpn", "dns", "proxy", "external", "stable", "proof", "roles", "metric", "route", "nrpt", "journal" })
                    {
                        Fixture f = PausedRecoveryFixture(true);
                        switch (conflict)
                        {
                            case "vpn": f.Platform.Snapshot.TunnelActive = true; break;
                            case "dns": f.Platform.Snapshot.OtherDnsPolicyPresent = true; break;
                            case "proxy": f.Platform.Snapshot.SystemProxyActive = true; break;
                            case "external": f.Platform.Snapshot.ExternalDefaultPreferred = false; break;
                            case "stable": f.Platform.Snapshot.StableSeconds = 0; break;
                            case "proof": f.Platform.Snapshot.InternetReachabilityVerified = false; break;
                            case "roles": f.Platform.Snapshot.Adapters[0].IsPhysical = false; break;
                            case "metric": f.Platform.Values[Key(f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Metric4).Resource)] = "automatic=0;metric=99"; break;
                            case "route": f.Platform.Values[Key(f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Route4).Resource)] = "metric=99"; break;
                            case "nrpt": f.Platform.Values[Key(f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Nrpt).Resource)] = "server=192.0.2.54;owner=other"; break;
                            case "journal": f.Journal.Stored.Generation++; break;
                        }
                        string fingerprint = DualJournalFingerprint.Compute(f.Journal.Stored);
                        int writes = f.Platform.Writes, removes = f.Platform.Removes, stops = f.Dns.Stops, pauses = f.Dns.Pauses;
                        Assert(!f.Runtime.ResumeAfterChange(f.Request, conflict != "manual").Success, "unsafe recovery passed: " + conflict);
                        Assert(f.Platform.Writes == writes && f.Platform.Removes == removes && f.Dns.Stops == stops && f.Dns.Pauses == pauses &&
                            DualJournalFingerprint.Compute(f.Journal.Stored) == fingerprint, "gate had effects: " + conflict);
                    }
                });
                Test("residual NRPT prevents DNS stop on explicit recovery and retry is safe", delegate
                {
                    Fixture f = PausedRecoveryFixture(true); f.Platform.LeaveRemovedResource = true;
                    int stops = f.Dns.Stops;
                    Assert(!f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Dns.Running && f.Dns.Stops == stops &&
                        f.Runtime.HasPending && f.Journal.Stored.Phase == "RecoveryRequired", "residual NRPT lost listener or journal");
                    f.Platform.LeaveRemovedResource = false;
                    Assert(f.Runtime.ResumeAfterChange(f.Request, true).Success, "explicit retry failed");
                });
                Test("explicit recovery pause drain failure keeps all dependencies", delegate
                {
                    Fixture f = PausedRecoveryFixture(true); f.Dns.FailPause = true;
                    int removes = f.Platform.Removes, stops = f.Dns.Stops;
                    Assert(!f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Platform.Removes == removes && f.Dns.Stops == stops &&
                        f.Dns.Running && f.Runtime.HasPending && f.Journal.Stored.Phase == "RecoveryRequired", "drain failure lost dependencies");
                });
                Test("final listener inspection protects dependencies on manual stop, automatic rollback and explicit recovery", delegate
                {
                    foreach (string action in new[] { "stop", "rollback", "resume", "journal-race" })
                    {
                        Fixture f;
                        if (action == "resume") f = PausedRecoveryFixture(true);
                        else { f = new Fixture(); f.Start(); }
                        var oldOwner = f.Journal.Stored.Owner;
                        var progress = new List<string>();
                        f.Runtime.CleanupObserver = delegate(string stage, long attempt) { progress.Add(stage); };
                        int checkedCount = 0, stops = f.Dns.Stops;
                        var routes = f.Platform.Values.Where(x => x.Key.StartsWith("Route4|")).ToList();
                        bool verifiedBeforeCheck = false;
                        f.Platform.ReleaseCheck = delegate(string owner) {
                            checkedCount++;
                            verifiedBeforeCheck = owner == oldOwner && f.Dns.Running &&
                                f.Journal.Stored.Entries.Where(e=>e.Resource.Kind==DualResourceKind.Nrpt).All(e=>e.Restored);
                            if (action == "journal-race") { f.Journal.Stored.Generation += 100; return; }
                            throw new InvalidOperationException("untracked_local_dependency");
                        };
                        DualOperationResult result;
                        if (action=="resume") result=f.Runtime.ResumeAfterChange(f.Request, true);
                        else if (action=="rollback")
                        {
                            f.Platform.Snapshot.Adapters[0].Address="192.0.2.110";
                            result=f.Runtime.ValidateCurrent();
                        }
                        else result=f.Runtime.Stop(true);
                        Assert(verifiedBeforeCheck && checkedCount==1 && !result.Success && f.Runtime.HasPending &&
                            f.Dns.Running && f.Dns.Stops==stops && f.Journal.Stored!=null && f.Journal.Deletes==0 &&
                            routes.All(x=>f.Platform.Values.ContainsKey(x.Key) && f.Platform.Values[x.Key]==x.Value),
                            "Listener/route loss or check skipped: "+action);
                        Assert(progress.Contains("nrpt_verified") && !progress.Contains("listener_stopped") &&
                            progress.Last()=="interrupted", "Unverified cleanup recorded as complete: "+action);
                        if (action == "stop")
                        {
                            f.Platform.ReleaseCheck = null;
                            Assert(f.Runtime.Stop(true).Success && f.Dns.Stops==stops+1, "Explicit repeat could not release cleanly");
                            f.AssertClean();
                        }
                    }
                });
                Test("cleanup stages follow successful reads and observer failures cannot prevent release", delegate
                {
                    Fixture f=new Fixture(); f.Start();
                    var stages=new List<string>();
                    var generations=new List<long>();
                    f.Runtime.CleanupObserver=delegate(string stage,long attempt){
                        stages.Add(stage); generations.Add(attempt); throw new IOException("offline sink failure");
                    };
                    Assert(f.Runtime.Stop(true).Success,"Observer changed stop result.");
                    f.AssertClean();
                    Assert(generations.Distinct().Count()==1 && stages.SequenceEqual(new[]{
                        "begin","journal","nrpt_removed","nrpt_verified","listener_checked","listener_stopped",
                        "routes_removed","metrics_restored","finished"}), "Incorrect release order.");
                });
                Test("NRPT reappearing during explicit cleanup keeps listener paused", delegate
                {
                    Fixture f = PausedRecoveryFixture(true);
                    DualJournalEntry firstRemoved = f.Journal.Stored.Entries.Last(e => e.Resource.Kind == DualResourceKind.Nrpt);
                    int seen = 0, stops = f.Dns.Stops;
                    f.Platform.BeforeRemove = delegate { if (++seen == 2) f.Platform.Values[Key(firstRemoved.Resource)] = firstRemoved.After; };
                    Assert(!f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Dns.Stops == stops && f.Dns.Running && f.Runtime.HasPending,
                        "final NRPT readback skipped reappearing dependency");
                });
                Test("journal competition during explicit cleanup is never overwritten", delegate
                {
                    Fixture f = PausedRecoveryFixture(true); string foreignOwner = "FastLinkDirectTool.DualNetwork:33333333-3333-3333-3333-333333333333";
                    f.Platform.BeforeRemove = delegate { f.Journal.Stored.Owner = foreignOwner; };
                    int stops = f.Dns.Stops;
                    Assert(!f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Journal.Stored.Owner == foreignOwner &&
                        f.Dns.Stops == stops && !f.Runtime.CanExplicitRecovery, "competing journal was overwritten or listener stopped");
                });
                Test("explicit recovery does not adopt unconfirmed same-value route", delegate
                {
                    Fixture f = new Fixture(); f.Platform.ConcurrentSameValueKind = DualResourceKind.Route4;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending, "uncertain fixture missing");
                    int removes = f.Platform.Removes, writes = f.Platform.Writes;
                    Assert(!f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Platform.Removes == removes && f.Platform.Writes == writes,
                        "unconfirmed competing route was adopted");
                });
                Test("new runtime cannot explicitly take over live owner's pending record", delegate
                {
                    Fixture f = PausedRecoveryFixture(true);
                    DualNetworkRuntime other = new DualNetworkRuntime(f.Platform, f.Journal, new FakeDns { Calls = f.Platform.Calls });
                    Assert(other.HasPending && !other.CanExplicitRecovery, "fresh instance claimed owner");
                    int removes = f.Platform.Removes;
                    Assert(!other.ResumeAfterChange(f.Request, true).Success && f.Platform.Removes == removes && f.Dns.Running, "owner was abandoned");
                });
                Test("explicit recovery failed transaction replacement retains prior metric baseline", delegate
                {
                    Fixture f = PausedRecoveryFixture(false); string oldOwner = f.Journal.Stored.Owner;
                    f.Journal.BeforeSave = delegate(DualJournalDocument value)
                    { if (value.Phase == "Preparing") throw new IOException("fixture replacement blocked"); };
                    Assert(!f.Runtime.ResumeAfterChange(f.Request, true).Success && f.Runtime.HasPending && !f.Dns.Running && f.Journal.Stored.Owner == oldOwner,
                        "failed replacement discarded old journal");
                    Assert(f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4).All(e => e.Before.StartsWith("automatic=1;")),
                        "old metric baseline lost");
                    f.Journal.BeforeSave = null;
                    Assert(f.Runtime.ResumeAfterChange(f.Request, true).Success, "retry after replacement failure failed");
                });
                Test("ordinary pause does not overwrite same-owner external journal edits", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    f.Journal.Stored.Phase = "external-edit";
                    f.Platform.Snapshot.ExternalDefaultPreferred = false; f.Platform.Snapshot.StableSeconds = 0;
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Journal.Stored.Phase == "external-edit" && !f.Runtime.CanExplicitRecovery,
                        "ordinary pending state overwrote competing same-owner journal");
                });
                Test("file journal supports explicit recovery with preserved owner and new generation", delegate
                {
                    WithJournalDirectory(delegate(string directory)
                    {
                        Fixture f = new Fixture(); FileBackedJournal durable = new FileBackedJournal(f.Journal, Path.Combine(directory, "dual-session.json"));
                        f.Runtime = new DualNetworkRuntime(f.Platform, durable, f.Dns, delegate { return f.Now; });
                        f.Start(); string owner = durable.Load().Owner; long generation = durable.Load().Generation;
                        foreach (DualJournalEntry entry in f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4))
                            f.Platform.Values[Key(entry.Resource)] = "automatic=1;metric=77";
                        foreach (string key in f.Platform.Values.Keys.Where(k => k.StartsWith("Route4|", StringComparison.Ordinal)).ToList()) f.Platform.Values.Remove(key);
                        f.Platform.Snapshot.StableSeconds = 0; f.Platform.Snapshot.ExternalDefaultPreferred = false;
                        Assert(!f.Runtime.ValidateCurrent().Success && durable.Load().Phase == "RecoveryRequired", "file pause phase missing");
                        f.Platform.Snapshot.StableSeconds = 12; f.Platform.Snapshot.ExternalDefaultPreferred = true;
                        DualOperationResult resumed = f.Runtime.ResumeAfterChange(f.Request, true);
                        Assert(resumed.Success, resumed.Message);
                        Assert(durable.Load().Owner == owner && durable.Load().Generation > generation && durable.Load().Phase == "Running",
                            "file journal new transaction was not durably committed");
                        Assert(f.Runtime.Stop(true).Success && durable.Load() == null, "file journal cleanup failed"); f.AssertClean();
                    });
                });
                Test("constructor is effect-free and pending gate is read-only", delegate
                {
                    Fixture f = new Fixture(); Assert(f.Platform.Captures == 0 && f.Journal.Loads == 0 && f.Journal.Saves == 0, "Constructor performed IO.");
                    Assert(!f.Runtime.HasPending && f.Platform.Captures == 0 && f.Journal.Saves == 0 && f.Dns.Pauses == 0, "Gate performed effects.");
                });
                Test("prepare does not mutate network or ownership", delegate
                { Fixture f = new Fixture(); Assert(f.Runtime.Prepare(f.Request).Success, "Prepare failed."); Assert(f.Platform.Writes == 0 && f.Journal.Saves == 0 && f.Dns.Starts == 0, "Prepare mutated."); });
                Test("manual permission and administrator are mandatory", delegate
                {
                    Fixture f = new Fixture(); Assert(!f.Runtime.Start(f.Request, false).Success, "Missing permission accepted.");
                    f.Platform.Administrator = false; Assert(!f.Runtime.Start(f.Request, true).Success, "Nonadministrator accepted.");
                    Assert(f.Platform.Writes == 0 && f.Journal.Saves == 0 && f.Dns.Starts == 0, "Rejected start changed state.");
                });
                Test("arm protects internet and can wait with corporate cable absent", delegate
                {
                    Fixture f = new Fixture(); f.Platform.Snapshot.Adapters.RemoveAt(0);
                    Assert(f.Runtime.Arm(f.Request, true).Success && f.Runtime.IsArmed && f.Runtime.State == "WaitingForCorporate", "Arm waiting failed.");
                    Assert(f.Platform.Writes == 1 && f.Dns.Starts == 0, "Waiting arm changed unavailable corporate/DNS.");
                    Assert(f.Runtime.Stop(true).Success, "Arm rollback failed."); f.AssertClean();
                });
                Test("prepared validation reads actual role metrics without changing journal or routes", delegate
                {
                    Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored);
                    DualOperationResult result = f.Runtime.ValidateCurrent();
                    Assert(result.Success && f.Runtime.IsArmed && !f.Runtime.HasPending && f.Platform.Reads == 2, "Prepared metrics were not checked.");
                    Assert(result.VerifiedPreparationSnapshot != null && !object.ReferenceEquals(result.VerifiedPreparationSnapshot, f.Platform.Snapshot) &&
                        !object.ReferenceEquals(result.VerifiedPreparationSnapshot.Adapters[0], f.Platform.Snapshot.Adapters[0]), "Verified display snapshot was absent or shared mutable state.");
                    AssertPreparedPreserved(f, original);
                });
                Test("prepared unplugged company adapter remains valid with the same GUID and metric", delegate
                {
                    Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored);
                    f.Platform.Snapshot.Adapters[0].IsUp = false; f.Platform.Snapshot.StableSeconds = 0;
                    f.Platform.Snapshot.CorporateAdmissionVerified = f.Platform.Snapshot.InternetReachabilityVerified = false;
                    Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.IsArmed, "Unplugged same-GUID preparation was revoked.");
                    AssertPreparedPreserved(f, original);
                });
                Test("prepared originally absent company adapter can still wait without inventing its metric", delegate
                {
                    Fixture f = new Fixture(); f.Platform.Snapshot.Adapters.RemoveAt(0);
                    Assert(f.Runtime.Arm(f.Request, true).Success, "Waiting arm failed.");
                    f.Platform.Writes = f.Platform.Removes = f.Platform.Reads = f.Journal.Saves = f.Journal.Deletes = 0;
                    string original = DualJournalFingerprint.Compute(f.Journal.Stored);
                    Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.IsArmed && f.Platform.Reads == 1, "Absent corporate adapter was guessed or invalidated.");
                    AssertPreparedPreserved(f, original);
                });
                foreach (string changed in new[] { Corp, Internet })
                    Test("prepared metric drift pauses without cleanup or priority restoration " + changed, delegate
                    {
                        Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored);
                        string metric = Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = changed });
                        f.Platform.Values[metric] = "automatic=1;metric=25";
                        DualOperationResult result = f.Runtime.ValidateCurrent();
                        Assert(!result.Success && result.Pending && result.State == "PreparedInvalidated" && !f.Runtime.IsArmed, "Drift retained prepared success.");
                        Assert(f.Platform.Values[metric] == "automatic=1;metric=25", "External metric was overwritten.");
                        if (changed == Corp) Assert(f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] == "automatic=0;metric=55", "Internet priority restored.");
                        for (int i = 0; i < 3; i++) Assert(f.Runtime.ValidateCurrent().State == "PreparedInvalidated", "Pending cause disappeared.");
                        Assert(f.Runtime.Stop(false).State == "EgressConfirmationRequired", "Explicit default restore no longer requires approval.");
                        AssertPreparedPreserved(f, original);
                    });
                foreach (bool replace in new[] { false, true })
                    Test("prepared company GUID loss or replacement is not a read timeout replace=" + replace, delegate
                    {
                        Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored);
                        if (replace) f.Platform.Snapshot.Adapters[0].Id = "33333333-3333-3333-3333-333333333333";
                        else f.Platform.Snapshot.Adapters.RemoveAt(0);
                        Assert(f.Runtime.ValidateCurrent().State == "PreparedInvalidated" && !f.Runtime.LastFailure.Deferred, "Missing GUID deferred or substituted by name.");
                        AssertPreparedPreserved(f, original);
                    });
                Test("prepared unowned preexisting correct metric is still checked by GUID", delegate
                {
                    Fixture f = new Fixture();
                    f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] = "automatic=0;metric=5";
                    Assert(f.Runtime.Arm(f.Request, true).Success, "Preexisting metric arm failed.");
                    f.Platform.Writes = f.Platform.Removes = f.Journal.Saves = f.Journal.Deletes = 0;
                    string original = DualJournalFingerprint.Compute(f.Journal.Stored); f.Platform.Snapshot.Adapters.RemoveAt(0);
                    Assert(f.Runtime.ValidateCurrent().State == "PreparedInvalidated", "GUID without owned metric was not checked.");
                    AssertPreparedPreserved(f, original);
                });
                Test("prepared unknown read failure invalidates without cleanup", delegate
                {
                    Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored); f.Platform.FailRead = true;
                    Assert(f.Runtime.ValidateCurrent().State == "PreparedInvalidated" && !f.Runtime.LastFailure.Deferred, "Unknown read was successful or deferred.");
                    AssertPreparedPreserved(f, original);
                });
                Test("prepared confirmed read timeout has cooldown and requires a successful metric retry", delegate
                {
                    Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored); int attempts = 0;
                    f.Platform.BeforeRead = delegate { if (++attempts == 1) throw new DualReadUnavailableException("worker_timeout:response"); };
                    DualOperationResult result = f.Runtime.ValidateCurrent();
                    Assert(!result.Success && result.State == "ReadDeferred" && f.Runtime.IsArmed, "Read timeout claimed preparation success.");
                    int captures = f.Platform.Captures;
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Platform.Captures == captures && attempts == 1, "Cooldown retried IO or claimed success.");
                    f.Now = f.Now.AddSeconds(5);
                    Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.LastFailure == null && attempts == 3, "Metrics were not actually rechecked.");
                    AssertPreparedPreserved(f, original);
                });
                foreach (bool expire in new[] { false, true })
                    Test("prepared typed read failure is bounded without automatic rollback expire=" + expire, delegate
                    {
                        Fixture f = PreparedReadFixture(); string original = DualJournalFingerprint.Compute(f.Journal.Stored);
                        f.Platform.CaptureOverride = delegate { throw new DualReadUnavailableException("worker_timeout:response"); };
                        Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred", "First timeout not deferred.");
                        if (!expire) { f.Now = f.Now.AddSeconds(5); Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred", "Second timeout not deferred."); }
                        f.Now = f.Now.AddSeconds(expire ? 31 : 5);
                        Assert(f.Runtime.ValidateCurrent().State == "PreparedInvalidated" && !f.Runtime.IsArmed, "Uncertainty budget was extended indefinitely.");
                        AssertPreparedPreserved(f, original);
                    });
                Test("IPv6 default is rejected even when preview safety boolean is true", delegate
                {
                    Fixture f = new Fixture(); f.Platform.Snapshot.Adapters[1].HasIpv6Default = true; f.Platform.Snapshot.Ipv6SafetyVerified = true;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Platform.Writes == 0, "IPv6 apply accepted.");
                });
                Test("connected preparation routes authentication networks before admission without DNS interception", delegate
                {
                    Fixture f = new Fixture(); f.Request.CorporateCidrs.Add("10.0.0.0/8");
                    f.Platform.Snapshot.CorporateAdmissionVerified = false;
                    Assert(f.Runtime.Arm(f.Request, true).Success, "Authentication preparation failed.");
                    Assert(!f.Platform.Snapshot.CorporateAdmissionVerified && f.Dns.Starts == 0, "Preparation fabricated admission or started DNS.");
                    Assert(f.Journal.Stored.Entries.Any(e => e.Resource.Kind == DualResourceKind.Route4 && e.Resource.Destination == "10.0.0.0/8"), "Company aggregate missing before admission.");
                    Assert(!f.Journal.Stored.Entries.Any(e => e.Resource.Kind == DualResourceKind.Nrpt), "Preparation intercepted DNS prematurely.");
                    Assert(f.Runtime.Stop(true).Success, "Prepared resources failed cleanup."); f.AssertClean();
                });
                Test("company prefix answers use verified route without per-IP writes and keep expiry protection", delegate
                {
                    Fixture f = new Fixture(); f.Request.CorporateCidrs.Add("10.0.0.0/8"); f.Start();
                    int reads=f.Platform.Reads, writes=f.Platform.Writes, captures=f.Platform.Captures;
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"10.66.16.104"}), "Covered answer rejected.");
                    Assert(f.Platform.Reads==reads && f.Platform.Writes==writes && f.Platform.Captures==captures, "Covered answer performed slow commands.");
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Internet, new[]{"10.66.16.104"}), "Shared IP switched target.");
                    f.Now=f.Now.AddSeconds(61);
                    DualResource prefix=new DualResource{Kind=DualResourceKind.Route4,InterfaceId=Corp,Destination="10.0.0.0/8",NextHop="192.0.2.1"};
                    f.Platform.Values.Remove(Key(prefix));
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"10.66.16.104"}), "Removed company prefix was accepted.");
                    Assert(f.Platform.Writes==writes, "Failure rewrote a prefix or restored default-route priority."); f.AssertProtected();
                });
                Test("unsafe proxy tunnel DNS policy and unstable snapshots block arm", delegate
                {
                    Action<NetworkSnapshot>[] mutations = { delegate(NetworkSnapshot s) { s.SystemProxyActive = true; }, delegate(NetworkSnapshot s) { s.TunnelActive = true; },
                        delegate(NetworkSnapshot s) { s.OtherDnsPolicyPresent = true; }, delegate(NetworkSnapshot s) { s.CleanupPending = true; },
                        delegate(NetworkSnapshot s) { s.StableSeconds = 7; }, delegate(NetworkSnapshot s) { s.DualConnectionAllowed = false; }, delegate(NetworkSnapshot s) { s.InternetReachabilityVerified = false; } };
                    foreach (Action<NetworkSnapshot> change in mutations) { Fixture f = new Fixture(); change(f.Platform.Snapshot); Assert(!f.Runtime.Arm(f.Request, true).Success && f.Platform.Writes == 0, "Unsafe arm accepted."); }
                });
                Test("successful start readbacks all owned states and duplicate start is inert", delegate
                {
                    Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes, starts = f.Dns.Starts, captures = f.Platform.Captures;
                    Assert(f.Runtime.Start(f.Request, true).Success && f.Platform.Writes == writes && f.Dns.Starts == starts && f.Platform.Captures == captures, "Duplicate start mutated.");
                    Assert(f.Journal.Stored.Entries.All(delegate(DualJournalEntry e) { return e.Applied; }), "Unverified entries reported active.");
                    Assert(f.Runtime.Stop(true).Success, "Stop failed."); f.AssertClean();
                });
                Test("startup DNS admission fails fast until NRPT final snapshot and Running save finish", delegate
                {
                    Fixture f = new Fixture(); ManualResetEvent entered = new ManualResetEvent(false), release = new ManualResetEvent(false);
                    bool finalSnapshot = false, queryAccepted = true; DualOperationResult result = null; Exception startError = null;
                    f.Platform.CaptureOverride = delegate { if (f.Dns.Running) finalSnapshot = true; return f.Platform.Snapshot; };
                    f.Platform.BeforeWrite = delegate
                    {
                        if (f.Dns.Running && !entered.WaitOne(0)) { entered.Set(); if (!release.WaitOne(5000)) throw new Exception("fixture startup wait"); }
                    };
                    f.Dns.BeforeResume = delegate
                    {
                        Assert(finalSnapshot && f.Journal.Stored.Phase == "Running", "DNS opened before final snapshot or Running persistence.");
                        Assert(f.Journal.Stored.Entries.Count(e => e.Resource.Kind == DualResourceKind.Nrpt && e.Applied && !e.Restored) == 2, "DNS opened before all NRPT readbacks.");
                    };
                    Thread starter = new Thread(delegate() { try { result = f.Runtime.Start(f.Request, true); } catch (Exception ex) { startError = ex; } });
                    Thread query = new Thread(delegate() { queryAccepted = f.Dns.ResolveRoute("192.0.2.90"); });
                    starter.Start();
                    try
                    {
                        Assert(entered.WaitOne(2000), "Startup did not reach frozen NRPT write.");
                        Assert(f.Journal.Stored.Phase == "Starting" && f.Dns.Resumes == 0, "Startup admitted queries early.");
                        query.Start(); Assert(query.Join(1000) && !queryAccepted, "DNS query waited behind the startup lock or returned an unverified answer.");
                    }
                    finally
                    {
                        release.Set(); Assert(starter.Join(5000), "Startup worker did not finish.");
                        if (query.ThreadState != System.Threading.ThreadState.Unstarted) Assert(query.Join(5000), "Query worker did not finish.");
                        f.Platform.BeforeWrite = null;
                        entered.Dispose(); release.Dispose();
                    }
                    Assert(startError == null && result != null && result.Success && f.Dns.Resumes == 1, "Startup failed after releasing the gate.");
                    Assert(f.Dns.ResolveRoute("192.0.2.90"), "Completed startup did not retain the route ownership gate.");
                });
                Test("same-thread DNS callbacks cannot write routes before startup persistence commits", delegate
                {
                    Fixture f = new Fixture(); int rejected = 0;
                    Action probe = delegate
                    {
                        int writes = f.Platform.Writes, reads = f.Platform.Reads, captures = f.Platform.Captures;
                        Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Startup callback was accepted.");
                        Assert(f.Platform.Writes == writes && f.Platform.Reads == reads && f.Platform.Captures == captures, "Startup callback performed route work."); rejected++;
                    };
                    f.Dns.AfterStartPaused = probe;
                    f.Journal.BeforeSave = delegate(DualJournalDocument value) { if (value.Phase == "Running") probe(); };
                    f.Start(); f.Journal.BeforeSave = null;
                    Assert(rejected == 2 && f.Dns.ResolveRoute("192.0.2.90"), "Committed callback did not retain route validation.");
                });
                Test("startup failures before activation never open DNS admission", delegate
                {
                    for (int stage = 0; stage < 4; stage++)
                    {
                        Fixture f = new Fixture();
                        if (stage == 0) f.Platform.FailWriteKind = DualResourceKind.Nrpt;
                        if (stage == 1) f.Platform.CaptureOverride = delegate
                        { if (f.Dns.Running) { f.Platform.CaptureOverride = null; throw new Exception("fixture final snapshot"); } return f.Platform.Snapshot; };
                        if (stage == 2) f.Journal.BeforeSave = delegate(DualJournalDocument value)
                        { if (value.Phase == "Running") { f.Journal.BeforeSave = null; throw new Exception("fixture Running save"); } };
                        if (stage == 3) f.Dns.FailResume = true;
                        Assert(!f.Runtime.Start(f.Request, true).Success && f.Dns.Resumes == 0 && !f.Dns.ResolveRoute("192.0.2.90"), "Failed startup admitted DNS at stage " + stage);
                        f.AssertProtected();
                    }
                });
                Test("activation cancelled by Pause cannot reopen and NRPT cleanup still precedes DNS stop", delegate
                {
                    Fixture f = new Fixture(); f.Dns.BeforeResume = delegate { f.Dns.Pause(); };
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Dns.Resumes == 0, "Cancelled activation reopened DNS.");
                    Assert(f.Platform.Calls.IndexOf("remove:Nrpt") < f.Platform.Calls.IndexOf("dns:stop"), "Activation failure stopped DNS before NRPT removal.");
                    f.AssertProtected();
                });
                Test("activation failure with NRPT cleanup pending retains a paused listener", delegate
                {
                    Fixture f = new Fixture(); f.Dns.FailResume = true; f.Platform.FailRemoveKind = DualResourceKind.Nrpt;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending && f.Dns.Running && f.Dns.Stops == 0, "Pending NRPT lost its listener.");
                    Assert(f.Dns.Resumes == 0 && !f.Dns.ResolveRoute("192.0.2.90"), "Pending startup admitted a DNS answer.");
                    Assert(f.Runtime.Stop(true).Success, "Explicit cleanup failed."); f.AssertClean();
                });
                Test("send drain failure leaves NRPT DNS routes and priorities pending on Stop and Recover", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Dns.FailPause = true;
                    string entries = new JavaScriptSerializer().Serialize(f.Journal.Stored.Entries); int writes = f.Platform.Writes, removes = f.Platform.Removes;
                    Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending && f.Dns.Running && f.Dns.Stops == 0, "Stop ignored send drain failure.");
                    Assert(f.Platform.Writes == writes && f.Platform.Removes == removes && new JavaScriptSerializer().Serialize(f.Journal.Stored.Entries) == entries &&
                        f.Journal.Stored.Phase == "RecoveryRequired", "Stop removed dependencies or failed to persist paused phase after failed drain.");
                    Assert(!f.Dns.ResolveRoute("192.0.2.90"), "Failed drain kept DNS admission open.");
                    Assert(!f.Runtime.Recover(f.Request, true, true).Success && f.Dns.Stops == 0 && f.Platform.Writes == writes && f.Platform.Removes == removes, "Recover ignored send drain failure.");
                    f.Dns.FailPause = false; Assert(f.Runtime.Stop(true).Success, "Later explicit cleanup failed."); f.AssertClean();
                });
                Test("failed activation plus failed send drain cannot continue automatic dependency cleanup", delegate
                {
                    Fixture f = new Fixture(); f.Dns.FailResume = true; f.Dns.FailPause = true;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending && f.Dns.Running && f.Dns.Stops == 0 && f.Platform.Removes == 0, "Automatic rollback ignored send drain failure.");
                    Assert(f.Journal.Stored.Entries.Any(e => e.Resource.Kind == DualResourceKind.Nrpt && e.Applied && !e.Restored), "Pending NRPT journal was discarded.");
                    Assert(!f.Dns.ResolveRoute("192.0.2.90"), "Automatic failure admitted an answer.");
                    f.Dns.FailPause = false; Assert(f.Runtime.Stop(true).Success, "Later explicit cleanup failed."); f.AssertClean();
                });
                Test("cleanup order keeps DNS until NRPT verified then routes then metrics", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.Calls.Clear(); Assert(f.Runtime.Stop(true).Success, "Stop failed.");
                    int pause = f.Platform.Calls.IndexOf("dns:pause"), nrpt = f.Platform.Calls.IndexOf("remove:Nrpt"), dns = f.Platform.Calls.IndexOf("dns:stop"), routes = f.Platform.Calls.IndexOf("remove:Route4"), metric = f.Platform.Calls.IndexOf("write:Metric4");
                    Assert(pause < nrpt && nrpt < dns && dns < routes && routes < metric, "Unsafe cleanup order.");
                });
                Test("tunnel failure releases owned NRPT before egress protection check without changing metrics", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes;
                    var metrics = f.Platform.Values.Where(p => p.Key.StartsWith("Metric4|", StringComparison.Ordinal)).ToArray();
                    f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.HasPending && !f.Runtime.IsActive &&
                        f.Runtime.State == "CleanupPending" && f.Journal.Stored.Phase == "RecoveryRequired", "Tunnel was accepted or egress falsely protected.");
                    Assert(!f.Dns.Running && f.Platform.Values.Count == 2 &&
                        f.Journal.Stored.Entries.Where(e => e.Resource.Kind != DualResourceKind.Metric4).All(e => e.Restored), "Tunnel stranded owned DNS dependencies.");
                    Assert(f.Platform.Writes == writes && metrics.All(p => f.Platform.Values[p.Key] == p.Value) &&
                        f.Platform.Snapshot.TunnelActive, "Automatic failure changed priority or VPN.");
                    Assert(f.Platform.Calls.IndexOf("dns:pause") < f.Platform.Calls.IndexOf("remove:Nrpt") &&
                        f.Platform.Calls.LastIndexOf("remove:Nrpt") < f.Platform.Calls.IndexOf("dns:stop") &&
                        f.Platform.Calls.IndexOf("dns:stop") < f.Platform.Calls.IndexOf("remove:Route4"), "Dependency order changed.");
                    int captures = f.Platform.Captures, removes = f.Platform.Removes, saves = f.Journal.Saves;
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Platform.Captures == captures && f.Platform.Removes == removes &&
                        f.Journal.Saves == saves, "Paused state retried cleanup automatically.");
                });
                Test("metric drift releases DNS dependencies but preserves external metric and original undo baseline", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes;
                    DualJournalEntry metric = f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Metric4);
                    f.Platform.Values[Key(metric.Resource)] = "automatic=0;metric=88";
                    f.Platform.Snapshot.DefaultExitVerified = false;
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.HasPending && !f.Dns.Running, "Metric drift stranded DNS.");
                    Assert(f.Platform.Writes == writes && f.Platform.Values[Key(metric.Resource)] == "automatic=0;metric=88" &&
                        f.Journal.Stored.Entries.First(e => Key(e.Resource) == Key(metric.Resource)).Before == metric.Before &&
                        f.Journal.Stored.Entries.Where(e => e.Resource.Kind != DualResourceKind.Metric4).All(e => e.Restored), "Drift was overwritten or baseline lost.");
                    Assert(f.Runtime.State != "InternetProtected", "Unknown external priority was called protected.");
                });
                Test("foreign same-namespace NRPT keeps listener and routes during automatic cleanup", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops;
                    DualJournalEntry nrpt = f.Journal.Stored.Entries.Last(e => e.Resource.Kind == DualResourceKind.Nrpt);
                    f.Platform.Values[Key(nrpt.Resource)] = "server=192.0.2.54;owner=foreign";
                    f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Conflicting NRPT was accepted.");
                    AssertPendingDependencies(f, writes, stops);
                    Assert(f.Platform.Values[Key(nrpt.Resource)] == "server=192.0.2.54;owner=foreign" && f.Platform.Removes == 0,
                        "Foreign rule was removed or overwritten.");
                });
                Test("unrelated foreign NRPT does not block releasing owned DNS dependencies", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes;
                    string foreign = Key(new DualResource { Kind = DualResourceKind.Nrpt, Namespace = "foreign.example.test" });
                    f.Platform.Values[foreign] = "server=192.0.2.54;owner=foreign";
                    f.Platform.Snapshot.OtherDnsPolicyPresent = true;
                    Assert(!f.Runtime.ValidateCurrent().Success && !f.Dns.Running && f.Runtime.HasPending &&
                        f.Runtime.State != "InternetProtected", "Foreign policy stranded helper NRPT or falsely protected egress.");
                    Assert(f.Platform.Values[foreign] == "server=192.0.2.54;owner=foreign" && f.Platform.Values.Count == 3 &&
                        f.Platform.Writes == writes, "Unrelated policy or metrics changed.");
                });
                Test("NRPT read failure preserves listener routes and ownership during automatic cleanup", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops;
                    f.Platform.BeforeResourceRead = delegate(DualResource r) { if (r.Kind == DualResourceKind.Nrpt) throw new IOException("fixture NRPT read"); };
                    f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Failed NRPT read was accepted.");
                    AssertPendingDependencies(f, writes, stops);
                    Assert(f.Platform.Removes == 0, "Read failure mutated dependencies.");
                });
                Test("partial NRPT removal never stops DNS or deletes routes and explicit retry accepts prior removal", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops, removals = 0;
                    f.Platform.BeforeRemove = delegate { if (++removals == 2) throw new IOException("fixture second NRPT removal"); };
                    f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Partial removal was called successful.");
                    AssertPendingDependencies(f, writes, stops);
                    Assert(f.Journal.Stored.Entries.Count(e => e.Resource.Kind == DualResourceKind.Nrpt && e.Restored) == 1 &&
                        f.Journal.Stored.Entries.Count(e => e.Resource.Kind == DualResourceKind.Nrpt && !e.Restored) == 1, "Partial progress not journaled.");
                    f.Platform.BeforeRemove = null; f.Platform.Snapshot.TunnelActive = false;
                    Assert(f.Runtime.Stop(true).Success, "Explicit retry rejected already-restored NRPT."); f.AssertClean();
                });
                Test("automatic cleanup rechecks restored NRPT before stopping listener", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops, removals = 0;
                    DualJournalEntry firstRemoved = f.Journal.Stored.Entries.Last(e => e.Resource.Kind == DualResourceKind.Nrpt);
                    f.Platform.BeforeRemove = delegate { if (++removals == 2) f.Platform.Values[Key(firstRemoved.Resource)] = firstRemoved.After; };
                    f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Reappearing dependency was accepted.");
                    AssertPendingDependencies(f, writes, stops);
                    Assert(f.Platform.Values[Key(firstRemoved.Resource)] == firstRemoved.After, "Reappearing rule was overwritten.");
                });
                Test("automatic cleanup final NRPT read failure keeps listener and routes", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops;
                    f.Platform.BeforeResourceRead = delegate(DualResource r)
                    {
                        if (r.Kind == DualResourceKind.Nrpt && f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Nrpt).All(e => e.Restored))
                            throw new IOException("fixture final NRPT verification");
                    };
                    f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Final read failure was ignored.");
                    AssertPendingDependencies(f, writes, stops);
                });
                Test("automatic tunnel cleanup pause drain failure leaves every dependency intact", delegate
                {
                    Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops;
                    var before = f.Platform.Values.ToArray();
                    f.Dns.FailPause = true; f.Platform.Snapshot.TunnelActive = true;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Failed pause was accepted.");
                    AssertPendingDependencies(f, writes, stops);
                    Assert(f.Platform.Removes == 0 && before.All(p => f.Platform.Values[p.Key] == p.Value), "Pause failure changed dependencies.");
                });
                foreach (string raceStage in new[] { "pause", "nrpt-read", "nrpt-remove", "nrpt-final-read" })
                {
                    Test("automatic cleanup preserves same-owner journal edits after entry at " + raceStage, delegate
                    {
                        Fixture f = ModeThreeCleanupFixture(); int writes = f.Platform.Writes, stops = f.Dns.Stops;
                        string changedFingerprint = null, changedOwner = null; long changedGeneration = 0;
                        Action changeJournal = delegate
                        {
                            if (changedFingerprint != null) return;
                            changedOwner = f.Journal.Stored.Owner; changedGeneration = f.Journal.Stored.Generation;
                            f.Journal.Stored.Phase = "concurrent-" + raceStage;
                            changedFingerprint = DualJournalFingerprint.Compute(f.Journal.Stored);
                        };
                        if (raceStage == "pause") f.Dns.AfterPause = changeJournal;
                        else if (raceStage == "nrpt-read")
                            f.Platform.BeforeResourceRead = delegate(DualResource r) { if (r.Kind == DualResourceKind.Nrpt) changeJournal(); };
                        else if (raceStage == "nrpt-remove")
                            f.Platform.BeforeRemove = delegate { if (f.Platform.Calls.Last() == "remove:Nrpt") changeJournal(); };
                        else
                            f.Platform.BeforeResourceRead = delegate(DualResource r)
                            {
                                if (r.Kind == DualResourceKind.Nrpt && f.Journal.Stored.Entries.Where(e => e.Resource.Kind == DualResourceKind.Nrpt).All(e => e.Restored))
                                    changeJournal();
                            };
                        f.Platform.Snapshot.TunnelActive = true;
                        Assert(!f.Runtime.ValidateCurrent().Success && changedFingerprint != null, "Concurrent journal hook was not exercised.");
                        Assert(f.Journal.Stored.Owner == changedOwner && f.Journal.Stored.Generation == changedGeneration &&
                            DualJournalFingerprint.Compute(f.Journal.Stored) == changedFingerprint, "Same-owner external journal was overwritten after entry.");
                        Assert(f.Runtime.HasPending && !f.Runtime.IsActive && !f.Runtime.CanExplicitRecovery &&
                            f.Dns.Running && f.Dns.Stops == stops && !f.Dns.ResolveRoute("192.0.2.90"), "Uncertain journal lost listener or allowed recovery/admission.");
                        Assert(f.Platform.Writes == writes && !f.Platform.Calls.Contains("remove:Route4"), "Journal race touched metrics or routes.");
                        int expectedRemoves = raceStage == "nrpt-remove" ? 1 : raceStage == "nrpt-final-read" ? 2 : 0;
                        Assert(f.Platform.Removes == expectedRemoves, "Cleanup continued removing resources after a journal conflict.");
                    });
                }
                Test("write-ahead save failure performs no network write", delegate
                { Fixture f = new Fixture(); f.Journal.FailSaveAt = 2; Assert(!f.Runtime.Start(f.Request, true).Success && f.Platform.Writes == 0, "Wrote without journal."); f.AssertClean(); });
                Test("failures before metrics clean up while later failures retain internet protection", delegate
                {
                    foreach (DualResourceKind kind in new[] { DualResourceKind.Metric4, DualResourceKind.Route4, DualResourceKind.Nrpt })
                    { Fixture f = new Fixture(); f.Platform.FailWriteKind = kind; Assert(!f.Runtime.Start(f.Request, true).Success, "Injected write failure accepted."); if (kind == DualResourceKind.Metric4) f.AssertClean(); else f.AssertProtected(); }
                    Fixture dnsFixture = new Fixture(); dnsFixture.Dns.FailStart = true; Assert(!dnsFixture.Runtime.Start(dnsFixture.Request, true).Success, "DNS start failure accepted."); dnsFixture.AssertProtected();
                });
                Test("readback mismatch remains pending without clobbering external value", delegate
                {
                    Fixture f = new Fixture(); f.Platform.CorruptWriteKind = DualResourceKind.Nrpt;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending && f.Dns.Running, "Unverified NRPT stopped DNS.");
                    Assert(f.Platform.Values.Values.Contains("external-readback") && f.Journal.Stored != null, "Unknown state overwritten.");
                });
                Test("unconfirmed same-value concurrent route creation is never deleted", delegate
                {
                    Fixture f = new Fixture(); f.Platform.ConcurrentSameValueKind = DualResourceKind.Route4;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending, "Ambiguous write accepted.");
                    Assert(f.Platform.Values.Values.Contains("metric=1") && f.Platform.Removes == 0, "Externally created same-value route deleted.");
                    Assert(f.Journal.Stored.Entries.Any(delegate(DualJournalEntry e) { return e.Resource.Kind == DualResourceKind.Route4 && !e.Applied && !e.Restored; }), "Ambiguous ownership was discarded.");
                    Assert(!f.Runtime.Stop(true).Success && f.Platform.Removes == 0, "Retry guessed ambiguous route ownership.");
                });
                Test("unconfirmed same-value concurrent metric modification is not restored", delegate
                {
                    Fixture f = new Fixture(); f.Platform.ConcurrentSameValueKind = DualResourceKind.Metric4;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending, "Ambiguous metric accepted.");
                    Assert(f.Platform.Values.Values.Contains("automatic=0;metric=55") && f.Platform.Writes == 1, "Concurrent metric was overwritten.");
                });
                Test("failed NRPT cleanup retains listener and later retry succeeds", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.FailRemoveKind = DualResourceKind.Nrpt;
                    Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending && f.Dns.Running, "Failure stopped required listener.");
                    Assert(f.Runtime.Stop(true).Success, "Cleanup retry failed."); f.AssertClean();
                });
                Test("failed DNS stop prevents route cleanup", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.Calls.Clear(); f.Dns.FailStop = true;
                    Assert(!f.Runtime.Stop(true).Success && !f.Platform.Calls.Contains("remove:Route4"), "Routes removed before DNS stop.");
                    f.Dns.FailStop = false; Assert(f.Runtime.Stop(true).Success, "DNS retry failed."); f.AssertClean();
                });
                Test("route cleanup failure retains journal for explicit retry", delegate
                { Fixture f = new Fixture(); f.Start(); f.Platform.FailRemoveKind = DualResourceKind.Route4; Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending && !f.Dns.Running, "Route failure mishandled."); Assert(f.Runtime.Stop(true).Success, "Route retry failed."); f.AssertClean(); });
                Test("external manual metric modification is not overwritten", delegate
                {
                    Fixture f = new Fixture(); f.Start(); string key = Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp }); f.Platform.Values[key] = "automatic=0;metric=99";
                    Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending && f.Platform.Values[key] == "automatic=0;metric=99", "External metric overwritten.");
                });
                Test("automatic metric restoration permits Windows numeric recalculation", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.RecomputeAutomatic = true;
                    Assert(f.Runtime.Stop(true).Success, "Automatic metric recalculation rejected."); f.AssertClean();
                    Assert(f.Platform.Values.Values.All(delegate(string v) { return v == "automatic=1;metric=77"; }), "Automatic mode not restored.");
                });
                Test("equal metric semantics never equate manual and automatic modes", delegate
                {
                    DualResource metric = new DualResource { Kind = DualResourceKind.Metric4 };
                    Assert(DualNetworkRuntime.ResourceValuesEqual(metric, "automatic=1;metric=25", "automatic=1;metric=77"), "Auto values not semantically equal.");
                    Assert(!DualNetworkRuntime.ResourceValuesEqual(metric, "automatic=0;metric=25", "automatic=1;metric=25"), "Manual mode mistaken as auto.");
                    Assert(!DualNetworkRuntime.ResourceValuesEqual(metric, "automatic=1;metric=0", "automatic=1;metric=77"), "Invalid auto metric accepted.");
                });
                Test("mode three audits all 11 borrowed local subnets for two simulated hours without claiming them", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p);
                    f.Request.Mode = WorkMode.WifiCorporateWiredInternet;
                    p.Snapshot.DefaultExitVerified = true; p.Snapshot.ExternalDefaultPreferred = false;
                    p.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
                    AdapterSnapshot wifi = p.Snapshot.Adapters[0];
                    wifi.Kind = LinkKind.Wifi; wifi.Address = "10.83.10.42";
                    wifi.PrefixLength = 21; wifi.Gateway = "10.83.8.1";
                    wifi.DnsServers = new List<string> { "203.0.113.54" };
                    for (int i = 0; i < 50; ++i)
                        f.Request.Rules.Add(new ModeRule { Pattern = "case" + i + ".example.test", Target = RuleTarget.Corporate });
                    // Excluding a single local IPv4 from a /21 leaves 11 local prefixes.
                    // Use the address range independently of the route builder's hop choice.
                    var borrowed = new HashSet<string>();
                    foreach (string cidr in CorporateCidrPlanner.Build(f.Request, p.Snapshot).Routes)
                    {
                        uint first, last; string normalized;
                        Assert(PlanningValidation.TryCidr(cidr, out first, out last, out normalized), "invalid CIDR");
                        if (first < 0x0a530800u || last > 0x0a530fffu) continue;
                        string k = Key(new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp,
                            Destination = normalized, NextHop = "0.0.0.0" });
                        borrowed.Add(k); p.Values[k] = "metric=1";
                    }
                    Assert(borrowed.Count == 11, "fixture must contain eleven distinct on-link routes");
                    f.Start();
                    Assert(f.Journal.Stored.Entries.All(e => !borrowed.Contains(Key(e.Resource))), "borrowed route claimed");
                    var audited = new HashSet<string>(); int reads = 0;
                    p.BeforeResourceRead = delegate(DualResource r) {
                        if (r.Kind != DualResourceKind.Route4) return;
                        ++reads;
                        if (borrowed.Contains(Key(r))) audited.Add(Key(r));
                    };
                    for (int i = 0; i < 720; ++i)
                    {
                        f.Now = f.Now.AddSeconds(10);
                        Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.IsActive, "periodic verification paused a healthy session");
                    }
                    p.BeforeResourceRead = null;
                    Assert(audited.SetEquals(borrowed) && reads >= 120, "periodic checks never reached the local prefixes");
                    Assert(f.Runtime.Stop(true).Success, "stop failed after repeated verification");
                    Assert(borrowed.All(k => p.Values.ContainsKey(k) && p.Values[k] == "metric=1"), "pre-existing route changed");
                    foreach (string k in borrowed) p.Values.Remove(k);
                    f.AssertClean();
                });
                Test("batch shares gateway routes only for this session and records correct on-link owner", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p);
                    var foreign = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp,
                        Destination = "10.0.0.0/8", NextHop = "192.0.2.1" };
                    p.Values[Key(foreign)] = "metric=1";
                    f.Start();
                    Assert(p.RouteBatches == 1 && p.Specs.Any(x => x.Destination == "192.0.2.81/32" && x.NextHop == "0.0.0.0"),
                        "duplicated batch or incorrect gateway");
                    Assert(f.Journal.Stored.Entries.All(e => e.Resource.Owner == f.Journal.Stored.Owner && e.Applied)
                        && !f.Journal.Stored.Entries.Any(e => Key(e.Resource) == Key(foreign)), "borrowed or unverified entry persisted");
                    Assert(f.Runtime.Stop(true).Success && p.Values.ContainsKey(Key(foreign)), "borrowed gateway removed");
                    p.Values.Remove(Key(foreign));
                    f.Start();
                    Assert(f.Journal.Stored.Entries.Any(e => Key(e.Resource) == Key(foreign) && e.Applied), "borrowed flag leaked across sessions");
                    Assert(f.Runtime.Stop(true).Success, "new session stop failed"); f.AssertClean();
                });
                Test("prepared batch is reverified without per-route duplicate writes", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p);
                    Assert(f.Runtime.Arm(f.Request, true).Success, "prepare failed"); f.Start();
                    Assert(p.RouteBatches == 1 && p.RouteVerifications == 1, "full verification lost or writes duplicated");
                    Assert(f.Runtime.Stop(true).Success, "batch stop failed"); f.AssertClean();
                });
                Test("confirmed zero-write batch conflicts do not leave cleanup claims on other resources", delegate
                {
                    foreach (bool route in new[] { true, false })
                    {
                        BatchPlatform p; Fixture f = BatchFixture(out p);
                        p.RejectRoutes = route; p.RejectNrpt = !route;
                        Assert(!f.Runtime.Start(f.Request,true).Success, "preflight conflict admitted");
                        f.AssertProtected();
                        Assert(!f.Journal.Stored.Entries.Any(e => Key(e.Resource) == p.ForeignKey)
                            && p.Values[p.ForeignKey] == (route ? "metric=37" : "server=192.0.2.53;owner=foreign"),
                            "foreign resource journaled or removed");
                        Assert(f.Runtime.Stop(true).Success && p.Values.ContainsKey(p.ForeignKey), "phantom cleanup claim remained");
                    }
                });
                Test("a no-write receipt cannot overwrite another journal generation", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p);
                    p.RejectRoutes = p.ChangeJournal = true;
                    Assert(!f.Runtime.Start(f.Request,true).Success && f.Runtime.State == "CleanupPending" &&
                        p.Removes == 0 && f.Journal.Stored.Entries.Any(e => Key(e.Resource) == p.ForeignKey && !e.Applied),
                        "external journal overwritten");
                });
                Test("second observation before a single write cannot create a phantom claim", delegate
                {
                    Fixture f = new Fixture(); int seen = 0; string foreign = null;
                    f.Platform.BeforeResourceRead = delegate(DualResource r)
                    {
                        if (r.Kind != DualResourceKind.Route4 || ++seen != 2) return;
                        foreign = Key(r); f.Platform.Values[foreign] = "metric=29";
                    };
                    Assert(!f.Runtime.Start(f.Request,true).Success && f.Platform.Values[foreign] == "metric=29" &&
                        !f.Journal.Stored.Entries.Any(e => Key(e.Resource) == foreign), "read race claimed");
                    f.AssertProtected();
                });
                Test("truncated batch receipt cannot authorize deletion after failed start or restart", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); p.PartialRoute = true;
                    Assert(!f.Runtime.Start(f.Request,true).Success && f.Runtime.HasPending, "partial batch admitted");
                    var unknown = f.Journal.Stored.Entries.Single(e => e.Resource.Destination == "10.0.0.0/8");
                    Assert(!unknown.Applied && p.Values.ContainsKey(Key(unknown.Resource)), "partial batch claimed");
                    var next = new DualNetworkRuntime(p, f.Journal, f.Dns, delegate { return f.Now; });
                    Assert(!next.Stop(true).Success && p.Values.ContainsKey(Key(unknown.Resource)), "restart deleted unknown route");
                });
                Test("partial DNS reconciles exact owner but reappearance keeps listener and routes", delegate
                {
                    foreach (bool reappear in new[] { false, true })
                    {
                        BatchPlatform p; Fixture f = BatchFixture(out p); p.PartialNrpt = true; p.Reappear = reappear;
                        Assert(!f.Runtime.Start(f.Request,true).Success && !f.Runtime.IsActive, "partial DNS admitted");
                        if (!reappear) f.AssertProtected();
                        else Assert(f.Runtime.HasPending && f.Dns.Running && !p.Calls.Contains("remove:Route4"), "DNS dependency stranded");
                    }
                });
                Test("no journal reports untracked DNS and does not remove it", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); p.Orphans = 2;
                    Assert(!f.Runtime.Stop(true).Success && p.Removes == 0 && f.Runtime.HasPending, "orphan sweep");
                });
                Test("explicit stop rejects changed journal before any network removal and distinguishes conflict", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Journal.Stored.Entries[0].After = "changed";
                    DualOperationResult result = f.Runtime.Stop(true);
                    Assert(!result.Success && !result.Message.Contains("写盘失败") && result.Message.Contains("journal_changed")
                        && f.Platform.Removes == 0 && f.Dns.Running, "journal competition not preserved");
                });
                Test("single gateway route remains external and a creation conflict cannot be called success", delegate
                {
                    Fixture f = new Fixture();
                    var route = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Internet,
                        Destination = "203.0.113.53/32", NextHop = "198.51.100.1" };
                    f.Platform.Values[Key(route)] = "metric=1"; f.Start();
                    Assert(f.Runtime.Stop(true).Success && f.Platform.Values.ContainsKey(Key(route)), "external gateway was adopted");
                    f.Platform.Values.Remove(Key(route)); f.Platform.ConflictingRoutes.Add(route.Destination);
                    Assert(!f.Runtime.Start(f.Request,true).Success && f.Platform.Skipped == 1 && !f.Runtime.IsActive,
                        "competing DNS route silently skipped");
                });
                Test("arm then start never recreates an externally removed or altered borrowed DNS host route", delegate
                {
                    foreach (bool onLink in new[] { true, false })
                    foreach (string change in new[] { null, "metric=99" })
                    {
                        BatchPlatform p; Fixture f = BatchFixture(out p);
                        var shared = new DualResource { Kind = DualResourceKind.Route4,
                            InterfaceId = onLink ? Corp : Internet,
                            Destination = onLink ? "192.0.2.53/32" : "203.0.113.53/32",
                            NextHop = onLink ? "0.0.0.0" : "198.51.100.1" };
                        string key = Key(shared);
                        p.Values[key] = "metric=1";
                        Assert(f.Runtime.Arm(f.Request, true).Success &&
                            !f.Journal.Stored.Entries.Any(e => Key(e.Resource) == key), "arm claimed borrowed DNS");
                        int writes = p.Writes;
                        if (change == null) p.Values.Remove(key); else p.Values[key] = change;
                        var result = f.Runtime.Start(f.Request, true);
                        Assert(!result.Success && !f.Runtime.IsActive && f.Dns.Starts == 0 && p.Writes == writes &&
                            p.Read(shared) == change && f.Journal.Stored != null &&
                            !f.Journal.Stored.Entries.Any(e => Key(e.Resource) == key), "start recreated or claimed changed DNS route");
                        f.AssertProtected();
                    }
                });
                Test("routing diagnostics omit raw addresses and exception text", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    var messages = new List<string>();
                    Action<string> previous = DualNetworkRuntime.RouteAnswersDiagnostic;
                    try
                    {
                        DualNetworkRuntime.RouteAnswersDiagnostic = messages.Add;
                        Assert(!f.Dns.ResolveRoute("127.0.0.1"), "unsafe address unexpectedly accepted");
                        f.Platform.BeforeWrite = delegate { throw new IOException("fixture_private_detail 192.0.2.90"); };
                        Assert(!f.Dns.ResolveRoute("192.0.2.90"), "simulated failure accepted");
                    }
                    finally { DualNetworkRuntime.RouteAnswersDiagnostic = previous; }
                    Assert(messages.Contains("reject:unsafe-or-conflict") && messages.Any(m => m.Contains("exception stage=dns_route_write"))
                        && messages.All(m => !m.Contains("127.0.0.1") && !m.Contains("192.0.2.90") && !m.Contains("fixture_private_detail")),
                        "missing stage or private diagnostic data leaked");
                });
                Test("shared exact route is not claimed or deleted", delegate
                {
                    Fixture f = new Fixture(); DualResource shared = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp, Destination = "192.0.2.53/32", NextHop = "0.0.0.0" };
                    f.Platform.Values[Key(shared)] = "metric=1"; f.Start(); Assert(!f.Journal.Stored.Entries.Any(delegate(DualJournalEntry e) { return Key(e.Resource) == Key(shared); }), "Shared route claimed.");
                    Assert(f.Runtime.Stop(true).Success && f.Platform.Values[Key(shared)] == "metric=1", "Shared route removed.");
                });
                Test("conflicting or differently weighted existing route is rejected", delegate
                {
                    foreach (string existing in new[] { "metric=2", "conflict", "invalid" })
                    {
                        Fixture f = new Fixture(); DualResource shared = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp, Destination = "192.0.2.53/32", NextHop = "0.0.0.0" };
                        f.Platform.Values[Key(shared)] = existing; Assert(!f.Runtime.Start(f.Request, true).Success && f.Platform.Values[Key(shared)] == existing, "Invalid shared route borrowed/modified.");
                    }
                });
                Test("late DNS callback after stop and new generation is inert", delegate
                {
                    Fixture f = new Fixture(); f.Start(); long old = f.Dns.Generation; Func<long, RuleTarget, string[], bool> callback = f.Dns.Callback;
                    Assert(f.Runtime.Stop(true).Success, "Stop failed."); f.Start(); int writes = f.Platform.Writes, captures = f.Platform.Captures;
                    Assert(!callback(old, RuleTarget.Corporate, new[] { "192.0.2.90" }) && f.Platform.Writes == writes && f.Platform.Captures == captures, "Late callback escaped generation gate.");
                });
                Test("DNS multi-address response uses one checked write and one expiry read", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    int before = p.RouteBatches, captures = p.Captures, reads = p.Reads, saves = f.Journal.Saves;
                    string[] ips = { "192.0.2.90", "192.0.2.91", "192.0.2.90" };
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips), "first callback failed");
                    Assert(p.RouteBatches == before + 1 && p.Captures == captures + 1 && p.Reads == reads
                        && f.Journal.Saves == saves + 2, "per-address calls or wrong journal count");
                    Assert(f.Journal.Stored.Entries.Count(e => (e.Resource.Destination == "192.0.2.90/32" ||
                        e.Resource.Destination == "192.0.2.91/32") && e.Applied && e.Resource.NextHop == "0.0.0.0") == 2,
                        "batch missed ownership or local subnet");
                    f.Now = f.Now.AddSeconds(59);
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips) && p.Reads == reads, "cache missed");
                    f.Now = f.Now.AddSeconds(1);
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips) && p.RouteVerifications == 1 &&
                        p.Reads == reads + 2 && p.RouteBatches == before + 1, "incomplete expiry verification");
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Internet, ips) && p.RouteBatches == before + 1, "changed target");
                    Assert(f.Runtime.Stop(true).Success, "cleanup failed"); f.AssertClean();
                });
                Test("DNS write receipt separates owned and borrowed destinations", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    string borrowed = Key(new DualResource {Kind=DualResourceKind.Route4, InterfaceId=Corp,
                        Destination="192.0.2.90/32",NextHop="0.0.0.0"});
                    p.Values[borrowed] = "metric=1";
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"192.0.2.90","192.0.2.91"}), "mixed batch");
                    Assert(!f.Journal.Stored.Entries.Any(e => Key(e.Resource) == borrowed), "borrowed route claimed");
                    Assert(f.Runtime.Stop(true).Success && p.Values[borrowed]=="metric=1", "borrowed route removed");
                    p.Values.Remove(borrowed); f.AssertClean();
                });
                Test("DNS batch receipt loss cannot trigger a second attempt or an ownership claim", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    int before = p.RouteBatches; p.PartialRoute = true;
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"192.0.2.90","192.0.2.91"}),
                        "partial route receipt accepted");
                    Assert(!f.Runtime.IsActive && p.RouteBatches == before+1 &&
                        f.Journal.Stored.Entries.Count(e => !e.Applied && (e.Resource.Destination=="192.0.2.90/32" ||
                        e.Resource.Destination=="192.0.2.91/32")) == 2, "provisional routes claimed or replayed");
                });
                Test("DNS rejected route batch leaves a foreign destination untouched", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    int before = p.RouteBatches; p.RejectRoutes = true;
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"192.0.2.90","192.0.2.91"}), "conflict accepted");
                    Assert(!f.Runtime.IsActive && p.RouteBatches == before+1 && p.Values[p.ForeignKey]=="metric=37" &&
                        !f.Journal.Stored.Entries.Any(e => Key(e.Resource)==p.ForeignKey), "foreign route claimed or replayed");
                });
                Test("DNS single new address keeps its deferrable initial read", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    int before=p.RouteBatches;
                    p.BeforeResourceRead = delegate(DualResource r) {
                        if (r.Destination=="192.0.2.90/32") throw new DualReadUnavailableException("worker_timeout:response");
                    };
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}) &&
                        f.Runtime.IsActive && f.Runtime.LastFailure.Deferred && p.RouteBatches==before, "lost read deferral");
                    p.BeforeResourceRead=null;
                    f.Now=f.Now.AddSeconds(5);
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}) &&
                        f.Runtime.LastFailure==null,"single read not recovered");
                    Assert(f.Runtime.Stop(true).Success,"stop failed"); f.AssertClean();
                });
                Test("single and batch DNS additions refuse an existing same-generation journal edit before writing", delegate
                {
                    foreach (var ips in new[] { new[] { "192.0.2.90" }, new[] { "192.0.2.90", "192.0.2.91" } })
                    {
                        BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                        int writes = p.Writes, batches = p.RouteBatches, removes = p.Removes;
                        f.Journal.Stored.Phase = "ForeignWriter";
                        string edited = DualJournalFingerprint.Compute(f.Journal.Stored);
                        Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips) &&
                            !f.Runtime.IsActive && f.Runtime.HasPending, "DNS accepted an edited journal");
                        Assert(p.Writes == writes && p.RouteBatches == batches && p.Removes == removes &&
                            f.Journal.Stored != null && DualJournalFingerprint.Compute(f.Journal.Stored) == edited,
                            "Pre-existing journal edit was replaced or network resources changed");
                    }
                });
                Test("DNS save rejects same-generation edits at both write-ahead and receipt commit", delegate
                {
                    foreach (var ips in new[] { new[] { "192.0.2.90" }, new[] { "192.0.2.90", "192.0.2.91" } })
                    foreach (int conflictAt in new[] { 1, 2 })
                    {
                        BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                        int calls = 0, writes = p.Writes, batches = p.RouteBatches, removes = p.Removes;
                        string edited = null;
                        f.Journal.BeforeSave = delegate
                        {
                            if (++calls != conflictAt) return;
                            f.Journal.Stored.Phase = "ForeignWriter";
                            edited = DualJournalFingerprint.Compute(f.Journal.Stored);
                        };
                        bool accepted = f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips);
                        Assert(edited != null && !accepted && !f.Runtime.IsActive && f.Runtime.HasPending &&
                            f.Journal.Stored != null && DualJournalFingerprint.Compute(f.Journal.Stored) == edited,
                            "Commit failed to preserve the concurrent edit");
                        Assert(p.Writes == writes + (conflictAt == 2 && ips.Length == 1 ? 1 : 0) &&
                            p.RouteBatches == batches + (conflictAt == 2 && ips.Length > 1 ? 1 : 0) &&
                            p.Removes == removes, "Unsafe write, replay or cleanup after journal conflict");
                        var entries = f.Journal.Stored.Entries.Where(e => ips.Any(ip => e.Resource.Destination == ip + "/32")).ToList();
                        Assert(entries.Count == (conflictAt == 1 ? 0 : ips.Length) && entries.All(e => !e.Applied && !e.Restored),
                            "Missing or incorrectly claimed provisional routes");
                    }
                });
                Test("DNS batch receipt cannot replace a same-generation external journal edit", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    p.EditReceipt=true;
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90","192.0.2.91"}) &&
                        !f.Runtime.IsActive && f.Runtime.HasPending && f.Journal.Stored.Phase=="ForeignWriter" &&
                        p.Removes==0, "concurrent journal clobbered");
                });
                Test("DNS late successful batch read cannot clear the read deadline", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    string[] ips={"192.0.2.90","192.0.2.91"};
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,ips),"first answer");
                    f.Now=f.Now.AddSeconds(60);
                    p.BeforeResourceRead = delegate(DualResource r) { throw new DualReadUnavailableException("worker_timeout:response"); };
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,ips) && f.Runtime.IsActive,"timeout not deferred");
                    f.Now=f.Now.AddSeconds(29);
                    p.BeforeResourceRead = delegate(DualResource r) { f.Now=f.Now.AddSeconds(1); };
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,ips) && !f.Runtime.IsActive,
                        "expired callback authorized a response");
                    f.AssertProtected();
                });
                Test("DNS deferred batch verifies all stale destinations before clearing the failure", delegate
                {
                    BatchPlatform p; Fixture f = BatchFixture(out p); f.Start();
                    string[] ips = {"192.0.2.90","192.0.2.91"};
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips), "first response");
                    f.Now=f.Now.AddSeconds(60); int before=p.RouteBatches;
                    p.BeforeResourceRead = delegate(DualResource route) {
                        if(route.Destination=="192.0.2.91/32") throw new DualReadUnavailableException("worker_timeout:response");
                    };
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, ips) && f.Runtime.LastFailure!=null,
                        "timeout accepted");
                    f.Now=f.Now.AddSeconds(5);
                    var touched=new HashSet<string>();
                    p.BeforeResourceRead = delegate(DualResource route) {touched.Add(route.Destination);};
                    Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.LastFailure==null &&
                        touched.Contains("192.0.2.90/32") && touched.Contains("192.0.2.91/32") &&
                        p.RouteBatches==before && p.RouteVerifications==2, "partial recovery or rewrite");
                    p.BeforeResourceRead = null;
                    Assert(f.Runtime.Stop(true).Success, "stop failed"); f.AssertClean();
                });
                Test("DNS timing isolates lock acquisition, new routes, expiry read and failure without additional calls", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    long wait = DualDnsCounters.RouteWait.Calls, capture = DualDnsCounters.RouteCapture.Calls,
                        apply = DualDnsCounters.RouteApply.Calls, renew = DualDnsCounters.RouteRecheck.Calls;
                    var target = new[] { "192.0.2.90" };
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, target), "First route rejected.");
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, target), "Fresh route rejected.");
                    Assert(DualDnsCounters.RouteWait.Calls == wait + 2 && DualDnsCounters.RouteRecheck.Calls == renew &&
                        DualDnsCounters.RouteCapture.Calls == capture + 1 && DualDnsCounters.RouteApply.Calls == apply + 1, "Cache counted as route creation.");
                    f.Now = f.Now.AddSeconds(61);
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, target), "Expired route rejected.");
                    f.Now = f.Now.AddSeconds(61);
                    f.Platform.BeforeRead = delegate { f.Platform.BeforeRead = null; throw new DualReadUnavailableException("worker_timeout:response"); };
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, target) && f.Runtime.IsActive, "Lost transient read failure.");
                    Assert(DualDnsCounters.RouteWait.Calls == wait + 4 && DualDnsCounters.RouteRecheck.Calls == renew + 2 &&
                        DualDnsCounters.RouteCapture.Calls == capture + 1 && DualDnsCounters.RouteApply.Calls == apply + 1, "Lost recheck or counted extra work.");
                });
                Test("cached DNS address hot path performs zero Windows calls", delegate
                {
                    Fixture f = new Fixture(); f.Start(); int captures = f.Platform.Captures;
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "First callback failed.");
                    Assert(f.Platform.Captures == captures + 1, "New destination captured topology more than once.");
                    captures = f.Platform.Captures; int reads = f.Platform.Reads, writes = f.Platform.Writes;
                    for (int i = 0; i < 50; i++) Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Cached callback failed.");
                    Assert(f.Platform.Captures == captures && f.Platform.Reads == reads && f.Platform.Writes == writes, "DNS hot path called Windows.");
                });
                Test("same resolved IP cannot switch to the opposite target", delegate
                {
                    Fixture f = new Fixture(); f.Start(); Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "203.0.113.90" }), "Initial destination rejected.");
                    int writes = f.Platform.Writes; Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Internet, new[] { "203.0.113.90" }) && f.Platform.Writes == writes, "Shared IP changed egress.");
                });
                Test("route confirmation expires after 60 seconds without losing target ownership", delegate
                {
                    Fixture f = new Fixture(); f.Start(); Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "203.0.113.90" }), "First route failed.");
                    int reads = f.Platform.Reads, captures = f.Platform.Captures, writes = f.Platform.Writes, saves = f.Journal.Saves;
                    f.Now = f.Now.AddSeconds(59);
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "203.0.113.90" }) && f.Platform.Reads == reads, "Fresh route re-read.");
                    f.Now = f.Now.AddSeconds(1);
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "203.0.113.90" }) && f.Platform.Reads == reads + 1, "Expired route not checked exactly once.");
                    Assert(f.Platform.Captures == captures && f.Platform.Writes == writes && f.Journal.Saves == saves, "Expiry rewrote or captured unnecessarily.");
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Internet, new[] { "203.0.113.90" }), "Expiry forgot original egress.");
                });
                Test("expired deleted owned route stops without silently recreating it", delegate
                {
                    Fixture f = new Fixture(); f.Start(); Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "First route failed.");
                    DualResource route = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp, Destination = "192.0.2.90/32", NextHop = "0.0.0.0" };
                    f.Platform.Values.Remove(Key(route)); f.Now = f.Now.AddSeconds(60);
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Deleted cached route accepted."); f.AssertProtected();
                });
                Test("expired modified borrowed route is preserved and session stops", delegate
                {
                    Fixture f = new Fixture(); DualResource route = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = Corp, Destination = "192.0.2.90/32", NextHop = "0.0.0.0" };
                    f.Platform.Values[Key(route)] = "metric=1"; f.Start(); Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Borrow failed.");
                    f.Platform.Values[Key(route)] = "metric=20"; f.Now = f.Now.AddSeconds(60);
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }) && !f.Runtime.IsActive && f.Runtime.HasPending && f.Platform.Values[Key(route)] == "metric=20", "Borrowed edit overwritten."); f.AssertProtected();
                });
                Test("backward clock invalidates confirmation instead of extending it", delegate
                {
                    Fixture f = new Fixture(); f.Start(); Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "First route failed.");
                    int reads = f.Platform.Reads; f.Now = f.Now.AddSeconds(-1);
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }) && f.Platform.Reads == reads + 1, "Backward clock retained stale confirmation.");
                });
                Test("UI status reads do not wait behind blocked platform write", delegate
                {
                    Fixture f = new Fixture(); f.Start(); ManualResetEvent entered = new ManualResetEvent(false), release = new ManualResetEvent(false);
                    f.Platform.BeforeWrite = delegate { entered.Set(); if (!release.WaitOne(5000)) throw new Exception("fixture wait expired"); };
                    Thread worker = new Thread(delegate() { f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }); });
                    worker.Start();
                    try
                    {
                        Assert(entered.WaitOne(2000), "Write not entered."); Stopwatch timer = Stopwatch.StartNew();
                        bool active = f.Runtime.IsActive, armed = f.Runtime.IsArmed, pending = f.Runtime.HasPending; string state = f.Runtime.State; long generation = f.Runtime.Generation;
                        timer.Stop(); Assert(timer.ElapsedMilliseconds < 100 && pending && active && armed && state == "Running" && generation > 0, "Status read blocked or did not conservatively gate.");
                    }
                    finally { release.Set(); worker.Join(5000); entered.Dispose(); release.Dispose(); }
                });
                Test("low frequency route audit catches deletion with no DNS queries", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    foreach (DualJournalEntry entry in f.Journal.Stored.Entries.Where(delegate(DualJournalEntry e) { return e.Resource.Kind == DualResourceKind.Route4; })) f.Platform.Values.Remove(Key(entry.Resource));
                    int reads = f.Platform.Reads;
                    for (int i = 0; i < 5; i++) Assert(f.Runtime.ValidateCurrent().Success, "Audit ran too early.");
                    Assert(f.Platform.Reads == reads && !f.Runtime.ValidateCurrent().Success, "Round-robin route audit missing."); f.AssertProtected();
                });
                Test("dynamic answers cannot hijack protected external or company addresses", delegate
                {
                    Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes;
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "203.0.113.53" }), "External DNS hijacked.");
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Internet, new[] { "192.0.2.53" }), "Corporate DNS hijacked.");
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "198.18.0.8" }), "Fake IP accepted.");
                    Assert(f.Platform.Writes == writes, "Rejected answer wrote network state.");
                });
                Test("resource cap prevents unbounded routes and safely stops session", delegate
                {
                    Fixture f = new Fixture(); f.Start(); string[] addresses = Enumerable.Range(1, 4097).Select(delegate(int i) { return "100.64." + (i / 250) + "." + (i % 250 + 1); }).ToArray();
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, addresses), "Over-limit routes accepted."); f.AssertProtected();
                });
                Test("topology drift on new DNS answer rolls back instead of writing old path", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.Snapshot.Adapters[0].Gateway = "192.0.2.2";
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.91" }), "Stale topology accepted."); f.AssertProtected();
                });
                Test("low-frequency topology check detects loss without DNS query", delegate
                { Fixture f = new Fixture(); f.Start(); f.Platform.Snapshot.Adapters[1].IsUp = false; Assert(!f.Runtime.ValidateCurrent().Success, "Lost network accepted."); Assert(f.Runtime.HasPending && f.Runtime.State == "CleanupPending", "Unknown topology claimed protected or silently restored metrics."); });
                Test("blocked topology Capture does not block cached DNS answers", delegate
                {
                    Fixture f = new Fixture(); f.Start(); Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Initial route failed.");
                    ManualResetEvent entered = new ManualResetEvent(false), release = new ManualResetEvent(false);
                    f.Platform.CaptureOverride = delegate { entered.Set(); if (!release.WaitOne(5000)) throw new Exception("fixture capture wait"); return f.Platform.Snapshot; };
                    DualOperationResult checkedResult = null;
                    Thread checker = new Thread(delegate() { checkedResult = f.Runtime.ValidateCurrent(); }); checker.Start();
                    try
                    {
                        Assert(entered.WaitOne(2000), "Capture not entered."); Stopwatch timer = Stopwatch.StartNew();
                        bool ok = f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }); timer.Stop();
                        Assert(ok && timer.ElapsedMilliseconds < 100, "Cached DNS blocked behind Capture.");
                    }
                    finally { release.Set(); Assert(checker.Join(5000), "Capture worker did not finish."); entered.Dispose(); release.Dispose(); }
                    Assert(checkedResult != null && checkedResult.Success && f.Runtime.IsActive, "Passive check unexpectedly stopped session.");
                });
                Test("late Capture failure cannot stop a new generation", delegate
                {
                    Fixture f = new Fixture(); f.Start(); long previous = f.Runtime.Generation;
                    ManualResetEvent entered = new ManualResetEvent(false), release = new ManualResetEvent(false); int first = 0;
                    f.Platform.CaptureOverride = delegate
                    {
                        if (Interlocked.CompareExchange(ref first, 1, 0) == 0)
                        { entered.Set(); if (!release.WaitOne(5000)) throw new Exception("fixture capture wait"); throw new Exception("old generation capture failure"); }
                        return f.Platform.Snapshot;
                    };
                    DualOperationResult checkedResult = null;
                    Thread checker = new Thread(delegate() { checkedResult = f.Runtime.ValidateCurrent(); }); checker.Start();
                    try
                    {
                        Assert(entered.WaitOne(2000), "Capture not entered."); DualOperationResult stopResult = f.Runtime.Stop(true); Assert(stopResult.Success, "Stop blocked or failed during Capture. " + stopResult.Message); f.Start();
                        Assert(f.Runtime.Generation > previous, "Generation not advanced.");
                    }
                    finally { release.Set(); Assert(checker.Join(5000), "Capture worker did not finish."); entered.Dispose(); release.Dispose(); }
                    Assert(checkedResult != null && checkedResult.Success && f.Runtime.IsActive && !f.Runtime.HasPending && f.Dns.Running, "Stale capture failure affected new generation.");
                });
                Test("DNS rollback cause survives a concurrently completing older validation", delegate
                {
                    Fixture f = new Fixture(); f.Request.CorporateCidrs.Add("10.0.0.0/8"); f.Start();
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"10.66.16.104"}), "Covered route fixture failed.");
                    DualResource covering = f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Route4 && e.Resource.Destination == "10.0.0.0/8").Resource;
                    f.Now = f.Now.AddSeconds(61);
                    using(ManualResetEvent entered = new ManualResetEvent(false))
                    using(ManualResetEvent release = new ManualResetEvent(false))
                    {
                        int first = 0;
                        f.Platform.CaptureOverride = delegate
                        {
                            if(Interlocked.CompareExchange(ref first, 1, 0) == 0)
                            { entered.Set(); if(!release.WaitOne(5000))throw new Exception("fixture capture wait"); }
                            return f.Platform.Snapshot;
                        };
                        DualOperationResult result = null;
                        Thread checker = new Thread(delegate(){result=f.Runtime.ValidateCurrent();});checker.Start();
                        try
                        {
                            Assert(entered.WaitOne(2000), "Concurrent validation did not enter Capture.");
                            f.Platform.Values.Remove(Key(covering));
                            Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[]{"10.66.16.104"}), "Deleted covering route was accepted.");
                            f.AssertProtected();
                        }
                        finally{release.Set();Assert(checker.Join(5000),"Concurrent validation did not finish.");}
                        Assert(result!=null&&!result.Success&&result.Pending&&result.State=="InternetProtected", "Background failure state was lost.");
                        Assert(result.Message.Contains("已确认的路由已被删除或修改"), "The original DNS rollback cause was replaced by a stale-generation message.");
                    }
                });
                Test("late invalid Capture result after Stop does not resurrect or clean twice", delegate
                {
                    Fixture f = new Fixture(); f.Start(); ManualResetEvent entered = new ManualResetEvent(false), release = new ManualResetEvent(false);
                    f.Platform.CaptureOverride = delegate { entered.Set(); if (!release.WaitOne(5000)) throw new Exception("fixture capture wait"); return new NetworkSnapshot(); };
                    DualOperationResult checkedResult = null; Thread checker = new Thread(delegate() { checkedResult = f.Runtime.ValidateCurrent(); }); checker.Start();
                    int writes = 0, removes = 0;
                    try
                    { Assert(entered.WaitOne(2000), "Capture not entered."); Assert(f.Runtime.Stop(true).Success, "Stop failed."); writes = f.Platform.Writes; removes = f.Platform.Removes; }
                    finally { release.Set(); Assert(checker.Join(5000), "Capture worker did not finish."); entered.Dispose(); release.Dispose(); }
                    Assert(checkedResult != null && checkedResult.Success && f.Platform.Writes == writes && f.Platform.Removes == removes, "Late result changed stopped session."); f.AssertClean();
                });
                Test("confirmed read-only timeout rejects one DNS answer without rolling back and retry recovers", delegate
                {
                    Fixture f=new Fixture();f.Start();int captures=0;
                    f.Platform.CaptureOverride=delegate{if(++captures==1)throw new DualReadUnavailableException("worker_timeout:response");return f.Platform.Snapshot;};
                    int writes=f.Platform.Writes,removes=f.Platform.Removes,entries=f.Journal.Stored.Entries.Count,saves=f.Journal.Saves;
                    long epoch=f.Runtime.Generation;
                    Assert(!f.Dns.Callback(epoch,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Unverified DNS answer escaped.");
                    Assert(f.Runtime.IsActive&&!f.Runtime.HasPending&&f.Dns.Running&&f.Runtime.Generation==epoch&&f.Platform.Writes==writes&&f.Platform.Removes==removes&&f.Journal.Saves==saves&&f.Journal.Stored.Entries.Count==entries,"Read-only failure mutated the session.");
                    DualRuntimeFailure failure=f.Runtime.LastFailure;
                    Assert(failure!=null&&failure.Deferred&&failure.Stage=="dns_capture"&&!object.ReferenceEquals(failure,f.Runtime.LastFailure),"Failure context missing or not copied.");
                    Assert(!f.Dns.Callback(epoch,RuleTarget.Corporate,new[]{"192.0.2.90"})&&captures==1,"Read cooldown retried too early.");
                    f.Now=f.Now.AddSeconds(5);
                    Assert(f.Dns.Callback(epoch,RuleTarget.Corporate,new[]{"192.0.2.90"})&&f.Runtime.LastFailure==null&&f.Runtime.IsActive,"Successful real retry did not clear warning.");
                });
                Test("cached-route read timeout retains route but changed ownership on retry remains fatal", delegate
                {
                    Fixture f=new Fixture();f.Start();Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Initial DNS route failed.");f.Now=f.Now.AddSeconds(61);
                    int writes=f.Platform.Writes,removes=f.Platform.Removes;
                    f.Platform.BeforeRead=delegate{f.Platform.BeforeRead=null;throw new DualReadUnavailableException("worker_timeout:response");};
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"})&&f.Runtime.IsActive&&f.Platform.Writes==writes&&f.Platform.Removes==removes,"Transient read tore down cached routes.");
                    DualResource route=f.Journal.Stored.Entries.First(e=>e.Resource.Destination=="192.0.2.90/32").Resource;
                    f.Platform.Values.Remove(Key(route));f.Now=f.Now.AddSeconds(5);
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Deleted route was accepted on retry.");f.AssertProtected();
                    Assert(f.Runtime.LastFailure.Code=="route_readback_changed"&&!f.Runtime.LastFailure.Deferred,"Ownership mismatch was softened.");
                });
                Test("periodic validation has read-only bounded backoff and resumes only after actual capture", delegate
                {
                    Fixture f=new Fixture();f.Start();int attempts=0;
                    f.Platform.CaptureOverride=delegate{if(++attempts==1)throw new DualReadUnavailableException("worker_timeout:startup");return f.Platform.Snapshot;};
                    int writes=f.Platform.Writes,removes=f.Platform.Removes;
                    DualOperationResult deferred=f.Runtime.ValidateCurrent();
                    Assert(!deferred.Success&&!deferred.Pending&&deferred.State=="ReadDeferred"&&f.Runtime.IsActive,"Validation claimed success or stopped on one confirmed timeout.");
                    Assert(f.Runtime.ValidateCurrent().State=="ReadDeferred"&&attempts==1&&f.Platform.Writes==writes&&f.Platform.Removes==removes,"Cooldown did IO or changed routes.");
                    f.Now=f.Now.AddSeconds(5);Assert(f.Runtime.ValidateCurrent().Success&&f.Runtime.LastFailure==null&&attempts==2,"Successful capture did not restore validation.");
                });
                Test("third consecutive confirmed read timeout falls back to protected cleanup", delegate
                {
                    Fixture f=new Fixture();f.Start();int attempts=0;
                    f.Platform.CaptureOverride=delegate{if(++attempts<=3)throw new DualReadUnavailableException("worker_timeout:response");return f.Platform.Snapshot;};
                    for(int i=0;i<2;i++){Assert(f.Runtime.ValidateCurrent().State=="ReadDeferred"&&f.Runtime.IsActive,"Early timeout was not deferred.");f.Now=f.Now.AddSeconds(5);}
                    DualOperationResult fatal=f.Runtime.ValidateCurrent();Assert(!fatal.Success&&fatal.Pending,"Unbounded read failures retained active DNS.");f.AssertProtected();
                });
                Test("read deferral has a total-time limit and cannot be extended by fresh cached answers", delegate
                {
                    Fixture f=new Fixture();f.Start();Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Cache fixture failed.");int attempts=0;
                    f.Platform.CaptureOverride=delegate{if(++attempts==1)throw new DualReadUnavailableException("worker_timeout:response");return f.Platform.Snapshot;};
                    Assert(f.Runtime.ValidateCurrent().State=="ReadDeferred","Missing timeout warning.");
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"})&&f.Runtime.LastFailure!=null,"Cache hit falsely renewed verification.");
                    f.Now=f.Now.AddSeconds(31);Assert(!f.Runtime.ValidateCurrent().Success,"Expired uncertainty retained active service.");f.AssertProtected();
                });
                Test("unknown CIM error remains fatal and pending diagnostics never reexecute network operations", delegate
                {
                    Fixture f=new Fixture();f.Start();int attempts=0;
                    f.Platform.CaptureOverride=delegate{if(++attempts==1)throw new InvalidOperationException("fixture [worker_command:CimException]");return f.Platform.Snapshot;};
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Unknown failure escaped.");f.AssertProtected();
                    int captures=f.Platform.Captures,reads=f.Platform.Reads,writes=f.Platform.Writes,removes=f.Platform.Removes;
                    for(int i=0;i<5;i++)Assert(f.Runtime.ValidateCurrent().Message.Contains("worker_command:CimException"),"Pending cause disappeared.");
                    Assert(f.Platform.Captures==captures&&f.Platform.Reads==reads&&f.Platform.Writes==writes&&f.Platform.Removes==removes,"Reading pending status performed network operations.");
                });
                Test("unrelated expired cache read cannot reset another DNS operation timeout budget", delegate
                {
                    Fixture f=new Fixture();f.Start();
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"})&&f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.91"}),"Cache fixtures failed.");
                    f.Now=f.Now.AddSeconds(61);f.Platform.BeforeRead=delegate{f.Platform.BeforeRead=null;throw new DualReadUnavailableException("worker_timeout:response");};
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Unverified cached answer escaped.");
                    f.Now=f.Now.AddSeconds(5);
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.91"})&&f.Runtime.LastFailure!=null,"Unrelated real read cleared the pending operation warning.");
                    f.Platform.BeforeRead=delegate{f.Platform.BeforeRead=null;throw new DualReadUnavailableException("worker_timeout:send");};
                    Assert(f.Runtime.ValidateCurrent().State=="ReadDeferred"&&f.Runtime.LastFailure.Stage=="validate_deferred_dns_route","Unrelated topology success cleared outstanding DNS read uncertainty.");
                    f.Now=f.Now.AddSeconds(26);Assert(!f.Runtime.ValidateCurrent().Success,"Other cache traffic extended the total uncertainty budget.");f.AssertProtected();
                    Assert(f.Runtime.LastFailure.Code=="read_verification_deadline"&&f.Runtime.LastFailure.Message.Contains("worker_timeout:send"),"Read deadline fabricated a new timeout or lost the original operation.");
                });
                Test("successful retry clears only its own failure when two DNS operations are unverified", delegate
                {
                    Fixture f=new Fixture();f.Start();int failures=0;
                    f.Platform.CaptureOverride=delegate{if(++failures<=2)throw new DualReadUnavailableException("worker_timeout:response");return f.Platform.Snapshot;};
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"First timeout escaped.");f.Now=f.Now.AddSeconds(5);
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.91"}),"Second timeout escaped.");f.Now=f.Now.AddSeconds(5);
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"})&&f.Runtime.LastFailure!=null,"One retry cleared another outstanding timeout.");
                    Assert(f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.91"})&&f.Runtime.LastFailure==null,"Both recovered operations did not clear warning.");
                });
                Test("validation rechecks a timed out cached route when the DNS client never repeats", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    long epoch = f.Runtime.Generation;
                    Assert(f.Dns.Callback(epoch, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Initial DNS route failed.");
                    f.Now = f.Now.AddSeconds(61);
                    int writes = f.Platform.Writes, removes = f.Platform.Removes, saves = f.Journal.Saves;
                    f.Platform.BeforeRead = delegate { f.Platform.BeforeRead = null; throw new DualReadUnavailableException("worker_timeout:send"); };
                    Assert(!f.Dns.Callback(epoch, RuleTarget.Corporate, new[] { "192.0.2.90" }), "Timed out DNS answer escaped.");
                    int reads = f.Platform.Reads, captures = f.Platform.Captures;
                    Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred" && f.Platform.Reads == reads && f.Platform.Captures == captures, "Cooldown performed I/O.");
                    f.Now = f.Now.AddSeconds(5);
                    Assert(f.Runtime.ValidateCurrent().Success && f.Platform.Reads == reads + 1 && f.Platform.Captures == captures + 1 && f.Runtime.LastFailure == null, "A successful targeted recheck did not clear the deferred warning.");
                    f.Now = f.Now.AddSeconds(31);
                    Assert(f.Runtime.ValidateCurrent().Success && f.Runtime.IsActive && f.Runtime.Generation == epoch && f.Platform.Writes == writes &&
                        f.Platform.Removes == removes && f.Journal.Saves == saves, "Retried DNS callback or retained a stale deadline.");
                });
                Test("validation verifies the exact failed DNS route and preserves external removal", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.91" }), "Initial DNS route failed.");
                    DualResource route = f.Journal.Stored.Entries.Single(e => e.Resource.Destination == "192.0.2.91/32").Resource;
                    f.Now = f.Now.AddSeconds(61);
                    f.Platform.BeforeRead = delegate { f.Platform.BeforeRead = null; throw new DualReadUnavailableException("worker_timeout:send"); };
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.91" }), "Timed out DNS answer escaped.");
                    int writes = f.Platform.Writes;
                    f.Platform.Values.Remove(Key(route));
                    f.Now = f.Now.AddSeconds(5);
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.LastFailure.Code == "route_readback_changed" &&
                        f.Platform.Writes == writes && !f.Platform.Values.ContainsKey(Key(route)), "Changed route was ignored or recreated.");
                    f.AssertProtected();
                });
                Test("validation cannot acknowledge an unissued DNS route or a late read", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    int writes = f.Platform.Writes;
                    f.Platform.CaptureOverride = delegate { f.Platform.CaptureOverride = null; throw new DualReadUnavailableException("worker_timeout:send"); };
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.90" }), "New destination accepted without proof.");
                    f.Now = f.Now.AddSeconds(5);
                    Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred" && f.Platform.Writes == writes, "Background check created or accepted a new route.");
                    f.Platform.CaptureOverride = delegate { f.Now = f.Now.AddSeconds(26); return f.Platform.Snapshot; };
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.LastFailure.Code == "read_verification_deadline" &&
                        f.Runtime.LastFailure.Message.Contains("dns_capture/worker_timeout:send"), "Long capture overran the original bounded deadline.");
                    f.AssertProtected();
                });
                Test("periodic route-read timeout retries the same audit before clearing deferred verification", delegate
                {
                    Fixture f=new Fixture();f.Start();for(int i=0;i<5;i++)Assert(f.Runtime.ValidateCurrent().Success,"Initial validation failed.");
                    f.Platform.BeforeRead=delegate{f.Platform.BeforeRead=null;throw new DualReadUnavailableException("worker_timeout:response");};
                    Assert(f.Runtime.ValidateCurrent().State=="ReadDeferred","Audit timeout was not deferred.");int reads=f.Platform.Reads;
                    f.Now=f.Now.AddSeconds(5);Assert(f.Runtime.ValidateCurrent().Success&&f.Platform.Reads==reads+1&&f.Runtime.LastFailure==null,"Retry skipped the still-unverified route audit.");
                });
                Test("periodic route retry must return before the original 30-second deadline", delegate
                {
                    foreach (int readMillis in new[] { 999, 1000, 1001 })
                    {
                        Fixture f = new Fixture(); f.Start();
                        for (int i = 0; i < 5; i++) Assert(f.Runtime.ValidateCurrent().Success, "Initial validation failed.");
                        f.Platform.BeforeRead = delegate
                        {
                            f.Platform.BeforeRead = null;
                            throw new DualReadUnavailableException("worker_timeout:response");
                        };
                        Assert(f.Runtime.ValidateCurrent().State == "ReadDeferred", "Audit timeout was not deferred.");
                        f.Now = f.Now.AddSeconds(29);
                        bool retried = false;
                        f.Platform.BeforeRead = delegate
                        {
                            f.Platform.BeforeRead = null;
                            retried = true;
                            f.Now = f.Now.AddMilliseconds(readMillis);
                        };
                        var result = f.Runtime.ValidateCurrent();
                        Assert(retried, "Deferred audit did not retry the route read.");
                        if (readMillis < 1000)
                        {
                            Assert(result.Success && f.Runtime.IsActive && f.Runtime.LastFailure == null,
                                "Audit completed before the deadline but failed to clear the warning.");
                            Assert(f.Runtime.Stop(true).Success, "Stop failed."); f.AssertClean();
                        }
                        else
                        {
                            Assert(!result.Success && f.Runtime.LastFailure != null && !f.Runtime.LastFailure.Deferred &&
                                f.Runtime.LastFailure.Code == "read_verification_deadline", "Late audit cleared its own deadline.");
                            f.AssertProtected();
                        }
                    }
                });
                Test("read timeout after new write-ahead entry is not treated as harmless read-only failure", delegate
                {
                    Fixture f=new Fixture();f.Start();int reads=0;
                    f.Platform.BeforeRead=delegate{if(++reads==2){f.Platform.BeforeRead=null;throw new DualReadUnavailableException("worker_timeout:response");}};
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Uncertain write-ahead was accepted.");f.AssertProtected();
                    Assert(!f.Runtime.LastFailure.Deferred,"Write-ahead uncertainty was softened.");
                });
                Test("typed read timeout after a network write cannot preserve an uncertain partial update", delegate
                {
                    Fixture f=new Fixture();f.Start();
                    f.Platform.BeforeWrite=delegate{f.Platform.BeforeWrite=null;f.Platform.BeforeRead=delegate{f.Platform.BeforeRead=null;throw new DualReadUnavailableException("worker_timeout:response");};};
                    Assert(!f.Dns.Callback(f.Dns.Generation,RuleTarget.Corporate,new[]{"192.0.2.90"}),"Unverified written route was accepted.");f.AssertProtected();
                    Assert(!f.Runtime.LastFailure.Deferred,"Post-write uncertainty was softened.");
                });
                Test("crash journal startup gate reads only and Stop auto-loads own scope", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Dns.Running = false;
                    DualNetworkRuntime restarted = new DualNetworkRuntime(f.Platform, f.Journal, new FakeDns { Calls = f.Platform.Calls });
                    int captures = f.Platform.Captures, writes = f.Platform.Writes, saves = f.Journal.Saves;
                    Assert(restarted.HasPending && f.Platform.Captures == captures && f.Platform.Writes == writes && f.Journal.Saves == saves, "Pending gate changed network.");
                    Assert(restarted.Stop(true).Success && !restarted.HasPending && f.Journal.Stored == null && f.Platform.Values.Count == 2, "Crash cleanup failed.");
                });
                Test("different user machine or interface scope cannot recover journal", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.Identity = "another-machine-user";
                    DualNetworkRuntime other = new DualNetworkRuntime(f.Platform, f.Journal, new FakeDns { Calls = f.Platform.Calls });
                    int writes = f.Platform.Writes, removes = f.Platform.Removes;
                    Assert(!other.Recover(f.Request, true, true).Success && !other.Stop(true).Success && f.Platform.Writes == writes && f.Platform.Removes == removes, "Foreign scope recovered.");
                });
                Test("journal read failures do not look like successful empty cleanup", delegate
                {
                    Fixture f = new Fixture(); f.Journal.FailLoad = true; Assert(f.Runtime.HasPending && !f.Runtime.Stop(true).Success && f.Platform.Writes == 0, "Unreadable journal ignored.");
                });
                Test("cleanup reads exact owned route without deleting a foreign same-destination route", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    Assert(f.Platform.CleanupReads == 0, "Start used undo-only reads.");
                    DualResource own = f.Journal.Stored.Entries.Last(e => e.Resource.Kind == DualResourceKind.Route4).Resource;
                    DualResource foreign = new DualResource { Kind = DualResourceKind.Route4, InterfaceId = "33333333-3333-3333-3333-333333333333", Destination = own.Destination, NextHop = "203.0.113.1" };
                    f.Platform.Values[Key(foreign)] = "metric=7";
                    f.Platform.ConflictingDestination = own.Destination;
                    bool strictRejected = false; try { f.Platform.Read(own); } catch (InvalidOperationException) { strictRejected = true; }
                    Assert(strictRejected, "Ordinary route read accepted competitor.");
                    Assert(f.Runtime.Stop(true).Success, "Foreign destination prevented exact owned cleanup.");
                    Assert(f.Platform.CleanupReads > 0 && f.Platform.Values[Key(foreign)] == "metric=7", "Cleanup removed foreign route.");
                    Assert(f.Platform.Values.Count == 3 && f.Journal.Stored == null && !f.Dns.Running, "Cleanup did not finish exactly owned dependencies.");
                });
                Test("cleanup preserves externally changed exact route despite a foreign destination", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    DualJournalEntry own = f.Journal.Stored.Entries.Last(e => e.Resource.Kind == DualResourceKind.Route4);
                    f.Platform.ConflictingDestination = own.Resource.Destination;
                    f.Platform.Values[Key(own.Resource)] = "metric=77";
                    Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending, "Changed exact route silently adopted.");
                    Assert(f.Platform.Values[Key(own.Resource)] == "metric=77" && f.Journal.Stored != null, "Changed route or recovery journal was lost.");
                    Assert(!f.Journal.Stored.Entries.First(e => Key(e.Resource) == Key(own.Resource)).Restored, "Changed route marked restored.");
                });
                Test("cleanup-only read errors never mean a route is absent", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.FailCleanupRead = true;
                    int removes = f.Platform.Calls.Count(c => c == "remove:Route4");
                    Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending && f.Journal.Stored != null, "Uncertain cleanup read ignored.");
                    Assert(f.Platform.Calls.Count(c => c == "remove:Route4") == removes, "Unknown route deleted.");
                    f.Platform.FailCleanupRead = false;
                    Assert(f.Runtime.Stop(true).Success, "Verified explicit cleanup retry failed."); f.AssertClean();
                });
                Test("cleanup readback still rejects an exact route remaining after removal", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    // Leave only route removal ineffective, not NRPT removal.
                    f.Platform.BeforeRemove = delegate { f.Platform.LeaveRemovedResource = f.Platform.Calls.Last() == "remove:Route4"; };
                    Assert(!f.Runtime.Stop(true).Success && f.Journal.Stored != null, "Failed route deletion was called clean.");
                    Assert(f.Journal.Stored.Entries.Any(e => e.Resource.Kind == DualResourceKind.Route4 && !e.Restored), "Unremoved route abandoned.");
                });
                Test("cleanup-only read cannot bypass default-egress approval or DNS removal failure", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    Assert(!f.Runtime.Stop(false).Success && f.Platform.CleanupReads == 0, "Unapproved stop entered route cleanup.");
                    f.Platform.FailRemoveKind = DualResourceKind.Nrpt;
                    Assert(!f.Runtime.Stop(true).Success && f.Platform.CleanupReads == 0 && f.Dns.Running, "Route cleanup or DNS stop preceded dependency removal.");
                });
                Test("worker guard reason survives structured runtime failure reporting", delegate
                {
                    Fixture f = new Fixture(); f.Start();
                    f.Platform.BeforeRead = delegate
                    {
                        f.Platform.BeforeRead = null;
                        throw new InvalidOperationException("双网命令失败；保留事务记录。 [worker_command:interface_identity_changed]");
                    };
                    Assert(!f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "192.0.2.94" }), "Guard failure was treated as success.");
                    Assert(f.Runtime.LastFailure != null && f.Runtime.LastFailure.Code == "worker_command:interface_identity_changed", "Guard reason collapsed to exception type.");
                    Assert(!f.Runtime.LastFailure.Deferred, "Identity failure was misclassified as transient timeout.");
                });
                Test("journal delete failure keeps retryable restored state", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Journal.FailDelete = true; Assert(!f.Runtime.Stop(true).Success && f.Runtime.HasPending, "Delete failure ignored.");
                    int writes = f.Platform.Writes, removes = f.Platform.Removes; f.Journal.FailDelete = false;
                    Assert(f.Runtime.Stop(true).Success && f.Platform.Writes == writes && f.Platform.Removes == removes, "Restored resources changed again."); f.AssertClean();
                });
                Test("platform read failure retains unresolved journal without mutation", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.FailRead = true; int writes = f.Platform.Writes, removes = f.Platform.Removes;
                    Assert(!f.Runtime.Stop(true).Success && f.Dns.Running && f.Platform.Writes == writes && f.Platform.Removes == removes, "Read failure treated as absent.");
                    f.Platform.FailRead = false; Assert(f.Runtime.Stop(true).Success, "Read retry failed."); f.AssertClean();
                });
                Test("armed admission rejection preserves every prepared resource without writes", delegate
                {
                    Fixture f = new Fixture(); Assert(f.Runtime.Arm(f.Request, true).Success, "Arm failed.");
                    f.Platform.Snapshot.CorporateAdmissionVerified = false;
                    int writes = f.Platform.Writes, removes = f.Platform.Removes, saves = f.Journal.Saves;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.IsArmed && !f.Runtime.HasPending, "Rejected start damaged preparation.");
                    Assert(f.Platform.Writes == writes && f.Platform.Removes == removes && f.Journal.Saves == saves && f.Dns.Pauses == 0, "Read-only rejection changed state.");
                });
                Test("fresh start without admission has zero writes", delegate
                {
                    Fixture f = new Fixture(); f.Platform.Snapshot.CorporateAdmissionVerified = false;
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Platform.Writes == 0 && f.Journal.Saves == 0, "Admission checked after mutation.");
                });
                Test("different request cannot tear down existing armed protection", delegate
                {
                    Fixture f = new Fixture(); Assert(f.Runtime.Arm(f.Request, true).Success, "Arm failed.");
                    int writes = f.Platform.Writes, saves = f.Journal.Saves;
                    f.Request.Rules.Add(new ModeRule { Pattern = "new.example.test", Target = RuleTarget.Corporate });
                    Assert(!f.Runtime.Arm(f.Request, true).Success && f.Runtime.IsArmed && f.Platform.Writes == writes && f.Journal.Saves == saves, "Different request tore down protection.");
                });
                Test("unapproved dual-up stop does not pause DNS or change resources", delegate
                {
                    Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes, removes = f.Platform.Removes, saves = f.Journal.Saves, pauses = f.Dns.Pauses;
                    DualOperationResult result = f.Runtime.Stop();
                    Assert(!result.Success && result.State == "EgressConfirmationRequired", "Missing egress confirmation accepted.");
                    Assert(f.Runtime.IsActive && f.Dns.Running && f.Runtime.State == "Running" && f.Platform.Writes == writes && f.Platform.Removes == removes && f.Journal.Saves == saves && f.Dns.Pauses == pauses, "Rejected stop mutated state.");
                    Assert(f.Runtime.Stop(true).Success, "Explicit stop failed."); f.AssertClean();
                });
                Test("crash recovery does not restore unsafe baseline without separate approval", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Dns.Running = false;
                    DualNetworkRuntime recovered = new DualNetworkRuntime(f.Platform, f.Journal, f.Dns);
                    int writes = f.Platform.Writes, saves = f.Journal.Saves, pauses = f.Dns.Pauses;
                    DualOperationResult result = recovered.Recover(f.Request, true);
                    Assert(!result.Success && result.State == "EgressConfirmationRequired" && f.Platform.Writes == writes && f.Journal.Saves == saves && f.Dns.Pauses == pauses, "Recovery changed egress before consent.");
                    Assert(recovered.Recover(f.Request, true, true).Success && f.Journal.Stored == null, "Approved recovery failed.");
                });
                Test("unplugged company interface allows ordinary full cleanup", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.Snapshot.Adapters[0].IsUp = false;
                    Assert(f.Runtime.Stop().Success, "Confirmed disconnected company path blocked cleanup."); f.AssertClean();
                });
                Test("missing interface or failed snapshot cannot grant egress approval", delegate
                {
                    foreach (bool throwCapture in new[] { false, true })
                    {
                        Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes, pauses = f.Dns.Pauses, saves = f.Journal.Saves;
                        if (throwCapture) f.Platform.CaptureOverride = delegate { throw new Exception("fixture snapshot failure"); };
                        else f.Platform.Snapshot.Adapters.RemoveAt(0);
                        Assert(!f.Runtime.Stop().Success && f.Runtime.IsActive && f.Platform.Writes == writes && f.Dns.Pauses == pauses && f.Journal.Saves == saves, "Unknown topology triggered cleanup.");
                    }
                });
                Test("explicit mode three Start resumes protected metrics on warm and cold owners", delegate
                {
                    foreach (bool cold in new[] { false, true })
                    {
                        Fixture f = ProtectedModeThree();
                        string owner = f.Journal.Stored.Owner;
                        long generation = f.Journal.Stored.Generation;
                        if (cold) f.Runtime = new DualNetworkRuntime(f.Platform, f.Journal, f.Dns, delegate { return f.Now; });
                        int oldMetricWrites = f.Platform.Calls.Count(c => c == "write:Metric4");
                        Assert(f.Runtime.HasPending && !f.Runtime.Start(f.Request, false).Success && !f.Runtime.Arm(f.Request, true).Success,
                            "pending protection accepted automatic Start/Arm");
                        f.Start();
                        Assert(!f.Runtime.HasPending && f.Runtime.IsActive && f.Journal.Stored.Owner == owner &&
                            f.Journal.Stored.Generation > generation && f.Journal.Stored.Phase == "Running", "transaction not resumed");
                        Assert(f.Platform.Calls.Count(c => c == "write:Metric4") == oldMetricWrites, "retry rewrote or restored egress");
                        Assert(f.Journal.Stored.Entries.GroupBy(e => Key(e.Resource)).All(g => g.Count() == 1), "retry duplicated a journal key");
                        int saves = f.Journal.Saves, writes = f.Platform.Writes;
                        f.Start();
                        Assert(f.Journal.Saves == saves && f.Platform.Writes == writes, "running Start was not idempotent");
                        Assert(f.Runtime.Stop(true).Success, "original baselines could not be recovered");
                        f.AssertClean();
                        Assert(f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] == "automatic=1;metric=25" &&
                            f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] == "automatic=1;metric=40",
                            "original metric baselines lost");
                    }
                });
                Test("mode three protected retry rejects conflicting policy, resources and evidence without writes", delegate
                {
                    foreach (string conflict in new[] { "tunnel", "admission", "reachability", "permission", "default", "ipv6", "thirdPartyDns", "residual", "partial", "foreignOwner", "metric", "role", "journalRace", "saveFailure" })
                    {
                        Fixture f = ProtectedModeThree();
                        f.Runtime = new DualNetworkRuntime(f.Platform, f.Journal, f.Dns, delegate { return f.Now; });
                        switch (conflict)
                        {
                            case "tunnel": f.Platform.Snapshot.TunnelActive = true; break;
                            case "admission": f.Platform.Snapshot.CorporateAdmissionVerified = false; break;
                            case "reachability": f.Platform.Snapshot.InternetReachabilityVerified = false; break;
                            case "permission": f.Platform.Snapshot.DualConnectionAllowed = false; break;
                            case "default": f.Platform.Snapshot.DefaultExitVerified = false; f.Platform.Snapshot.ExternalDefaultPreferred = true; break;
                            case "ipv6": f.Platform.Snapshot.Adapters[0].HasIpv6Default = true; break;
                            case "thirdPartyDns": f.Platform.Snapshot.OtherDnsPolicyPresent = true; break;
                            case "residual":
                                DualJournalEntry old = f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Route4);
                                f.Platform.Values[Key(old.Resource)] = old.After; break;
                            case "partial": f.Journal.Stored.Entries.First(e => e.Resource.Kind == DualResourceKind.Nrpt).Restored = false; break;
                            case "foreignOwner": f.Journal.Stored.Scope += "-foreign"; break;
                            case "metric": f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] = "automatic=0;metric=8"; break;
                            case "role": f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Ethernet; break;
                            case "journalRace": f.Platform.BeforeRead = delegate { f.Journal.Stored.Generation++; f.Platform.BeforeRead = null; }; break;
                            case "saveFailure": f.Journal.FailSaveAt = f.Journal.Saves + 1; break;
                        }
                        string fingerprint = DualJournalFingerprint.Compute(f.Journal.Stored);
                        int writes = f.Platform.Writes, removes = f.Platform.Removes, starts = f.Dns.Starts;
                        Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending && !f.Dns.Running, "accepted " + conflict);
                        Assert(f.Platform.Writes == writes && f.Platform.Removes == removes && f.Dns.Starts == starts, "changed network for " + conflict);
                        Assert(conflict == "journalRace" || DualJournalFingerprint.Compute(f.Journal.Stored) == fingerprint, "lost original record for " + conflict);
                    }
                });
                Test("failed resumed DNS start can retry again without accumulating stale resource keys", delegate
                {
                    Fixture f = ProtectedModeThree();
                    int oldMetricWrites = f.Platform.Calls.Count(c => c == "write:Metric4");
                    f.Dns.FailStart = true;
                    Assert(!f.Runtime.Start(f.Request, true).Success, "failed resumed DNS accepted"); f.AssertProtected();
                    f.Dns.FailStart = false; f.Start();
                    Assert(f.Platform.Calls.Count(c => c == "write:Metric4") == oldMetricWrites, "failure touched egress");
                    Assert(f.Runtime.Stop(true).Success, "failed retry left unrecoverable journal"); f.AssertClean();
                });
                Test("failed DNS start retains protection through repeated validation and restart", delegate
                {
                    Fixture f = new Fixture(); f.Dns.FailStart = true;
                    Assert(!f.Runtime.Start(f.Request, true).Success, "Injected DNS start accepted."); f.AssertProtected();
                    int writes = f.Platform.Writes, removes = f.Platform.Removes, saves = f.Journal.Saves;
                    for (int i = 0; i < 5; i++) Assert(!f.Runtime.ValidateCurrent().Success, "Pending reported running.");
                    Assert(!f.Runtime.Start(f.Request, true).Success && !f.Runtime.Arm(f.Request, true).Success, "Pending silently restarted.");
                    DualNetworkRuntime recovered = new DualNetworkRuntime(f.Platform, f.Journal, f.Dns);
                    Assert(recovered.HasPending && !recovered.Stop().Success, "Restart silently dropped protection.");
                    Assert(f.Platform.Writes == writes && f.Platform.Removes == removes && f.Journal.Saves == saves, "Protected idle mutated itself.");
                    Assert(recovered.Stop(true).Success, "Explicit protected cleanup failed.");
                });
                Test("partial metric write never claims complete internet protection", delegate
                {
                    Fixture f = new Fixture(); int count = 0;
                    f.Platform.BeforeWrite = delegate { if (++count == 2) throw new Exception("fixture company metric failure"); };
                    Assert(!f.Runtime.Start(f.Request, true).Success && f.Runtime.HasPending && f.Runtime.State == "CleanupPending", "Partial metrics claimed protected.");
                    Assert(f.Platform.Writes == 2 && f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] == "automatic=0;metric=55", "Partial failure restored external priority.");
                    f.Platform.BeforeWrite = null; Assert(f.Runtime.Stop(true).Success, "Partial cleanup failed."); f.AssertClean();
                });
                Test("unverified external default or external metric edit never reports protection", delegate
                {
                    foreach (bool edited in new[] { false, true })
                    {
                        Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes;
                        if (edited) f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Internet })] = "automatic=0;metric=88";
                        else f.Platform.Snapshot.ExternalDefaultPreferred = false;
                        f.Platform.Snapshot.CorporateAdmissionVerified = false;
                        Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.HasPending && f.Runtime.State == "CleanupPending" && f.Platform.Writes == writes, "Unknown egress overwritten or claimed protected.");
                    }
                });
                Test("company reconnection during cleanup cannot silently restore default metrics", delegate
                {
                    Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes, captures = 0;
                    f.Platform.CaptureOverride = delegate
                    {
                        f.Platform.Snapshot.Adapters[0].IsUp = ++captures > 1;
                        return f.Platform.Snapshot;
                    };
                    Assert(!f.Runtime.Stop().Success && f.Runtime.HasPending && f.Platform.Writes == writes, "Reconnected company path silently restored defaults.");
                    Assert(f.Journal.Stored != null && f.Journal.Stored.Entries.Any(e => !e.Restored && e.Resource.Kind == DualResourceKind.Metric4), "Metric ownership lost.");
                    Assert(f.Runtime.Stop(true).Success, "Explicit retry failed."); f.AssertClean();
                });
                Test("third active gateway prevents implicit egress restoration", delegate
                {
                    Fixture f = new Fixture(); f.Start(); f.Platform.Snapshot.Adapters[0].IsUp = false;
                    f.Platform.Snapshot.Adapters.Add(new AdapterSnapshot { Id = "dddddddd-dddd-dddd-dddd-dddddddddddd", IsUp = true, IsPhysical = true, Gateway = "203.0.113.1" });
                    int writes = f.Platform.Writes, pauses = f.Dns.Pauses;
                    Assert(!f.Runtime.Stop().Success && f.Platform.Writes == writes && f.Dns.Pauses == pauses, "Unknown third exit allowed metric restore.");
                });
                Test("new proxy tunnel foreign DNS or IPv6 cannot be called internet protected", delegate
                {
                    Action<NetworkSnapshot>[] changes = {
                        s => s.SystemProxyActive = true, s => s.TunnelActive = true,
                        s => s.OtherDnsPolicyPresent = true, s => s.Adapters[0].HasIpv6Default = true
                    };
                    foreach (Action<NetworkSnapshot> change in changes)
                    {
                        Fixture f = new Fixture(); f.Start(); int writes = f.Platform.Writes;
                        change(f.Platform.Snapshot);
                        Assert(!f.Runtime.ValidateCurrent().Success && f.Runtime.State == "CleanupPending" && f.Runtime.HasPending && f.Platform.Writes == writes, "Conflict reported a protected egress or changed priority.");
                    }
                });
                Test("read-only stale review permits absent paths and recomputed automatic policy", delegate
                {
                    Fixture f = StaleFixture(false); f.Platform.Snapshot.TunnelActive = true; f.Platform.Snapshot.Adapters[0].HasIpv6Default = true;
                    f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] = "automatic=1;metric=77";
                    string before = DualJournalFingerprint.Compute(f.Journal.Stored);
                    DualReconciliationReport report = f.Runtime.ReviewStaleSession();
                    Assert(report.CanArchive && report.HasJournal && report.Entries.Count == f.Journal.Stored.Entries.Count, report.Message);
                    Assert(report.Entries.Where(e => e.Resource.Kind == DualResourceKind.Metric4).All(e => e.Disposition == "AlreadyAtOriginalPolicy"), "Automatic policy was treated as a manual change.");
                    Assert(DualJournalFingerprint.Compute(f.Journal.Stored) == before && f.Runtime.State == "Idle" && f.Journal.Archives == 0, "Review modified state."); AssertNoReconciliationEffects(f);
                });
                Test("explicit archive preserves external metric and unlocks a new mode", delegate
                {
                    Fixture f = StaleFixture(false); f.Platform.Values[Key(new DualResource { Kind = DualResourceKind.Metric4, InterfaceId = Corp })] = "automatic=0;metric=19";
                    Assert(f.Runtime.HasPending, "Stale journal gate missing.");
                    Assert(!f.Runtime.ArchiveStaleSession(false).Success && f.Journal.Archives == 0, "Consent omitted.");
                    Assert(f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Archives == 1 && f.Journal.Stored == null && !f.Runtime.HasPending, "Archive failed.");
                    Assert(f.Journal.Archived != null && f.Journal.Evidence.Entries.Any(e => e.Disposition == "ExternallyChangedPreserved"), "Original or evidence lost.");
                    Assert(f.Platform.Values.Values.Contains("automatic=0;metric=19"), "New external metric overwritten."); AssertNoReconciliationEffects(f);
                });
                Test("live armed active or DNS-running session cannot be archived", delegate
                {
                    foreach (int variant in new[] { 0, 1, 2 })
                    {
                        Fixture f = new Fixture();
                        if (variant == 0) Assert(f.Runtime.Arm(f.Request, true).Success, "fixture arm");
                        else if (variant == 1) f.Start(); else f.Dns.Running = true;
                        string state = f.Runtime.State; int writes = f.Platform.Writes, saves = f.Journal.Saves;
                        Assert(!f.Runtime.ReviewStaleSession().CanArchive && !f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Archives == 0, "Live session abandoned.");
                        Assert(f.Runtime.State == state && f.Platform.Writes == writes && f.Journal.Saves == saves, "Rejected archive changed live state.");
                    }
                });
                Test("any existing route NRPT or owned metric prevents retirement", delegate
                {
                    foreach (int variant in new[] { 0, 1, 2, 3 })
                    {
                        Fixture f = StaleFixture(true);
                        DualJournalEntry e = f.Journal.Stored.Entries.First(x => x.Resource.Kind == (variant == 0 ? DualResourceKind.Metric4 : variant == 3 ? DualResourceKind.Nrpt : DualResourceKind.Route4));
                        f.Platform.Values[Key(e.Resource)] = variant == 2 ? "metric=99" : variant == 3 ? "server=192.0.2.53;owner=external" : e.After;
                        Assert(!f.Runtime.ReviewStaleSession().CanArchive && !f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Stored != null && f.Journal.Archives == 0, "Present resource abandoned."); AssertNoReconciliationEffects(f);
                    }
                });
                Test("restored flags cannot hide a still-existing resource", delegate
                {
                    Fixture f = StaleFixture(false); DualJournalEntry e = f.Journal.Stored.Entries.First(x => x.Resource.Kind == DualResourceKind.Route4);
                    e.Restored = true; f.Platform.Values[Key(e.Resource)] = e.After;
                    Assert(!f.Runtime.ReviewStaleSession().CanArchive && !f.Runtime.ArchiveStaleSession(true).Success, "Restored flag trusted without readback."); AssertNoReconciliationEffects(f);
                });
                Test("missing duplicate or nonphysical role blocks stale archive", delegate
                {
                    foreach (int variant in new[] { 0, 1, 2 })
                    {
                        Fixture f = StaleFixture(false);
                        if (variant == 0) f.Platform.Snapshot.Adapters.RemoveAt(1);
                        else if (variant == 1) f.Platform.Snapshot.Adapters.Add(f.Platform.Snapshot.Adapters[1]);
                        else f.Platform.Snapshot.Adapters[1].IsPhysical = false;
                        Assert(!f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Stored != null && f.Journal.Archives == 0, "Unverified role accepted."); AssertNoReconciliationEffects(f);
                    }
                });
                Test("read errors invalid metric and foreign scope retain journal", delegate
                {
                    foreach (int variant in new[] { 0, 1, 2, 3, 4 })
                    {
                        Fixture f = StaleFixture(false);
                        if (variant == 0) f.Platform.FailRead = true;
                        else if (variant == 1) f.Journal.FailLoad = true;
                        else if (variant == 2) f.Platform.Values[Key(f.Journal.Stored.Entries.First(x => x.Resource.Kind == DualResourceKind.Metric4).Resource)] = "automatic=1;metric=0";
                        else if (variant == 3) f.Platform.Identity = "another-user";
                        else f.Platform.CaptureOverride = delegate { throw new IOException("capture failure"); };
                        Assert(!f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Stored != null && f.Journal.Archives == 0, "Uncertain record retired."); AssertNoReconciliationEffects(f);
                    }
                });
                Test("resource changes between complete reads prevent archive", delegate
                {
                    Fixture f = StaleFixture(false); int count = f.Journal.Stored.Entries.Count;
                    DualJournalEntry metric = f.Journal.Stored.Entries.First(x => x.Resource.Kind == DualResourceKind.Metric4);
                    f.Platform.BeforeRead = delegate { if (f.Platform.Reads == count + 1) f.Platform.Values[Key(metric.Resource)] = "automatic=0;metric=22"; };
                    Assert(!f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Stored != null && f.Journal.Archives == 0, "Changed observations accepted."); AssertNoReconciliationEffects(f);
                });
                Test("whole-journal CAS rejects concurrent phase or entry edit", delegate
                {
                    foreach (int variant in new[] { 0, 1 })
                    {
                        Fixture f = StaleFixture(false); f.Journal.BeforeArchive = delegate { if (variant == 0) f.Journal.Stored.Phase = "new-phase"; else f.Journal.Stored.Entries[0].Applied = false; };
                        Assert(!f.Runtime.ArchiveStaleSession(true).Success && f.Journal.Stored != null && f.Journal.Archives == 0, "Concurrent journal edit ignored."); AssertNoReconciliationEffects(f);
                    }
                });
                Test("archive failure retains original and a retry rereads everything", delegate
                {
                    Fixture f = StaleFixture(false); f.Journal.FailArchive = true; string before = DualJournalFingerprint.Compute(f.Journal.Stored);
                    Assert(!f.Runtime.ArchiveStaleSession(true).Success && DualJournalFingerprint.Compute(f.Journal.Stored) == before, "Failed archive lost original.");
                    f.Journal.FailArchive = false; int reads = f.Platform.Reads;
                    Assert(f.Runtime.ArchiveStaleSession(true).Success && f.Platform.Reads >= reads + 2 * f.Journal.Archived.Entries.Count, "Retry reused stale review."); AssertNoReconciliationEffects(f);
                });
                Test("no-journal review is inert and archive needs administrator", delegate
                {
                    Fixture f = new Fixture(); Assert(!f.Runtime.ReviewStaleSession().HasJournal && f.Platform.Captures == 0, "Empty review performed network queries.");
                    f.Platform.Administrator = false; Assert(!f.Runtime.ArchiveStaleSession(true).Success && f.Runtime.State == "Idle", "Nonadministrator archive attempted."); AssertNoReconciliationEffects(f);
                });
                Test("mode three prepares external wire then company wifi and DNS with guarded stop", delegate
                {
                    Fixture f = new Fixture(); f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
                    f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi; f.Platform.Snapshot.Adapters[0].IsUp = false;
                    f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
                    f.Platform.Snapshot.CorporateAdmissionVerified = false;
                    Assert(f.Runtime.Arm(f.Request, true).Success && f.Runtime.State == "WaitingForCorporate", "External-only arm failed.");
                    Assert(f.Journal.Stored.Entries.Count == 2 && f.Dns.Starts == 0, "Disconnected company got paths or DNS.");
                    f.Platform.Snapshot.Adapters[0].IsUp = true;
                    Assert(f.Runtime.Arm(f.Request, true).Success && f.Runtime.State == "Armed" && f.Journal.Stored.Entries.Any(e => e.Resource.Kind == DualResourceKind.Route4) && f.Dns.Starts == 0, "Company preparation failed.");
                    f.Platform.Snapshot.CorporateAdmissionVerified = true; f.Start();
                    Assert(f.Dns.Callback(f.Dns.Generation, RuleTarget.Corporate, new[] { "10.20.30.40" }), "Mode three DNS route callback failed.");
                    Assert(f.Journal.Stored.Entries.Any(e => e.Resource.Kind == DualResourceKind.Route4 && e.Resource.Destination == "10.20.30.40/32" && e.Resource.InterfaceId == Corp), "Company answer routed to wrong role.");
                    int writes = f.Platform.Writes, pauses = f.Dns.Pauses;
                    Assert(!f.Runtime.Stop().Success && f.Platform.Writes == writes && f.Dns.Pauses == pauses, "Unapproved stop changed mode-three egress.");
                    Assert(f.Runtime.Stop(true).Success, "Approved stop failed."); f.AssertClean();
                });
                Test("mode three failure retains confirmed interface settings and late answers cannot write", delegate
                {
                    Fixture f = new Fixture(); f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
                    f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi; f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
                    f.Start(); var callback = f.Dns.Callback; long epoch = f.Dns.Generation;
                    f.Platform.Snapshot.CorporateAdmissionVerified = false;
                    Assert(!f.Runtime.ValidateCurrent().Success, "Admission change ignored."); f.AssertProtected();
                    int writes = f.Platform.Writes;
                    Assert(!callback(epoch, RuleTarget.Corporate, new[] { "10.20.30.41" }) && f.Platform.Writes == writes, "Late callback changed retained wired egress.");
                });
                Test("file archive atomically preserves original bytes and durable evidence", delegate
                {
                    WithJournalDirectory(delegate(string directory)
                    {
                        Fixture f = StaleFixture(false); string path = Path.Combine(directory, "dual-session.json");
                        DualFileJournal journal = new DualFileJournal(path); journal.Save(f.Journal.Stored);
                        byte[] original = File.ReadAllBytes(path);
                        DualNetworkRuntime runtime = new DualNetworkRuntime(f.Platform, journal, f.Dns, delegate { return f.Now; });
                        DualOperationResult result = runtime.ArchiveStaleSession(true); Assert(result.Success, result.Message);
                        Assert(!File.Exists(path) && !runtime.HasPending && runtime.State == "Idle", "Active journal not retired.");
                        string[] archives = Directory.GetDirectories(Path.Combine(directory, "journal-archive")); Assert(archives.Length == 1, "Archive count wrong.");
                        Assert(original.SequenceEqual(File.ReadAllBytes(Path.Combine(archives[0], "dual-session.json"))), "Original bytes changed.");
                        var evidence = new JavaScriptSerializer().Deserialize<DualReconciliationReport>(File.ReadAllText(Path.Combine(archives[0], "reconciliation.json")));
                        Assert(evidence.CanArchive && evidence.JournalFingerprint == DualJournalFingerprint.Compute(f.Journal.Stored) && evidence.Entries.Count == f.Journal.Stored.Entries.Count, "Durable evidence incomplete."); AssertNoReconciliationEffects(f);
                    });
                });
                Test("archive compares exact bytes even when the typed journal is unchanged", delegate
                {
                    foreach (var edit in new [] { "space", "future" }) WithJournalDirectory(delegate(string directory)
                    {
                        Fixture f = StaleFixture(false); string path = Path.Combine(directory, "dual-session.json");
                        DualFileJournal journal = new DualFileJournal(path); journal.Save(f.Journal.Stored);
                        var runtime = new DualNetworkRuntime(f.Platform, journal, f.Dns, delegate { return f.Now; });
                        var evidence = runtime.ReviewStaleSession();
                        var original = journal.Load();
                        Assert(evidence.CanArchive && evidence.JournalBytesSha256 == original.LoadedBytesSha256 &&
                            original.LoadedBytesSha256.Length == 64, "Raw archive evidence missing.");
                        var json = File.ReadAllText(path);
                        Assert(!json.Contains("LoadedBytesSha256"), "Observation metadata leaked into session.");
                        File.WriteAllText(path, edit == "space" ? json + " " : json.Insert(1, "\"FutureOnly\":true,"));
                        var altered = journal.Load();
                        Assert(DualJournalFingerprint.Compute(original) == DualJournalFingerprint.Compute(altered) &&
                            original.LoadedBytesSha256 != altered.LoadedBytesSha256, "Test must change only raw bytes.");
                        byte[] newer = File.ReadAllBytes(path);
                        bool refused = false;
                        try { journal.ArchiveVerified(original, evidence); } catch (InvalidDataException) { refused = true; }
                        Assert(refused && newer.SequenceEqual(File.ReadAllBytes(path)) &&
                            !Directory.Exists(Path.Combine(directory, "journal-archive")), "Archive lost newer file.");
                    });
                });
                Test("changed bytes during a read-only review invalidate it", delegate
                {
                    WithJournalDirectory(delegate(string directory)
                    {
                        Fixture f = StaleFixture(false);
                        string path = Path.Combine(directory, "dual-session.json");
                        var file = new DualFileJournal(path); file.Save(f.Journal.Stored);
                        var runtime = new DualNetworkRuntime(f.Platform, file, f.Dns, delegate { return f.Now; });
                        f.Platform.BeforeRead = delegate { f.Platform.BeforeRead = null; File.AppendAllText(path, " "); };
                        Assert(!runtime.ReviewStaleSession().CanArchive && File.Exists(path), "File drift ignored.");
                        AssertNoReconciliationEffects(f);
                    });
                });
                Test("file archive CAS refuses modified original and retains it", delegate
                {
                    WithJournalDirectory(delegate(string directory)
                    {
                        Fixture f = StaleFixture(false); string path = Path.Combine(directory, "dual-session.json");
                        DualFileJournal journal = new DualFileJournal(path); journal.Save(f.Journal.Stored);
                        var original = journal.Load();
                        DualReconciliationReport report = new DualNetworkRuntime(f.Platform, journal, f.Dns, delegate { return f.Now; }).ReviewStaleSession();
                        DualJournalDocument changed = journal.Load(); changed.Entries[0].Applied = !changed.Entries[0].Applied; journal.Save(changed);
                        byte[] bytes = File.ReadAllBytes(path); bool failed = false;
                        try { journal.ArchiveVerified(original, report); } catch { failed = true; }
                        Assert(failed && File.Exists(path) && bytes.SequenceEqual(File.ReadAllBytes(path)), "CAS changed or lost newer original."); AssertNoReconciliationEffects(f);
                    });
                });
                Test("file archive evidence failure or locked original never deletes journal", delegate
                {
                    foreach (bool lockOriginal in new[] { false, true }) WithJournalDirectory(delegate(string directory)
                    {
                        Fixture f = StaleFixture(false); string path = Path.Combine(directory, "dual-session.json");
                        DualFileJournal journal = new DualFileJournal(path); journal.Save(f.Journal.Stored); byte[] bytes = File.ReadAllBytes(path);
                        var original = journal.Load();
                        DualReconciliationReport report = new DualNetworkRuntime(f.Platform, journal, f.Dns, delegate { return f.Now; }).ReviewStaleSession(); bool failed = false;
                        if (lockOriginal)
                        {
                            using (FileStream busy = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
                                try { journal.ArchiveVerified(original, report); } catch { failed = true; }
                        }
                        else
                        {
                            File.WriteAllText(Path.Combine(directory, "journal-archive"), "fixture directory blocker");
                            try { journal.ArchiveVerified(original, report); } catch { failed = true; }
                        }
                        Assert(failed && File.Exists(path) && bytes.SequenceEqual(File.ReadAllBytes(path)), "Failed archive removed original."); AssertNoReconciliationEffects(f);
                    });
                });
                Test("mode three permits verified external IPv6 without changing its routes", delegate
                {
                    Fixture f = new Fixture(); f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
                    f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi; f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
                    f.Platform.Snapshot.Adapters[1].HasIpv6Default = true; f.Platform.Snapshot.Adapters[1].Ipv6RouteSignature = "::/0|fe80::1|256|25";
                    f.Start(); Assert(f.Runtime.IsActive && f.Platform.Snapshot.Adapters[1].Ipv6RouteSignature == "::/0|fe80::1|256|25", "External IPv6 start failed or altered route.");
                    Assert(f.Runtime.Stop(true).Success, "IPv6 mode three cleanup failed."); f.AssertClean();
                });
                Test("mode three IPv6 gateway change stops DNS but keeps external metric", delegate
                {
                    Fixture f = new Fixture(); f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
                    f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi; f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
                    f.Platform.Snapshot.Adapters[1].HasIpv6Default = true; f.Platform.Snapshot.Adapters[1].Ipv6RouteSignature = "::/0|fe80::1|256|25";
                    f.Start(); int writes = f.Platform.Writes;
                    f.Platform.Snapshot.Adapters[1].Ipv6RouteSignature = "::/0|fe80::2|256|25";
                    Assert(!f.Runtime.ValidateCurrent().Success && f.Platform.Writes == writes, "IPv6 drift ignored or default metric restored."); f.AssertProtected();
                });
                Test("mode three company or third IPv6 route blocks all writes", delegate
                {
                    foreach (bool third in new[] { false, true })
                    {
                        Fixture f = new Fixture(); f.Request.Mode = WorkMode.WifiCorporateWiredInternet; f.Platform.Snapshot.DefaultExitVerified = true; f.Platform.Snapshot.ExternalDefaultPreferred = false;
                        f.Platform.Snapshot.Adapters[0].Kind = LinkKind.Wifi; f.Platform.Snapshot.Adapters[1].Kind = LinkKind.Ethernet;
                        AdapterSnapshot changed = third ? new AdapterSnapshot { Id = "33333333-3333-3333-3333-333333333333", Kind = LinkKind.Ethernet, IsPhysical = true, IsUp = true } : f.Platform.Snapshot.Adapters[0];
                        changed.HasIpv6Default = true; changed.Ipv6RouteSignature = "::/0|fe80::1|256|25";
                        if (third) f.Platform.Snapshot.Adapters.Add(changed);
                        Assert(!f.Runtime.Arm(f.Request, true).Success && !f.Runtime.Start(f.Request, true).Success && f.Platform.Writes == 0 && f.Journal.Saves == 0, "Unsafe IPv6 topology mutated network.");
                    }
                });
                Console.WriteLine("DUAL_RUNTIME_TESTS_PASSED=" + passed); return 0;
            }
            catch (Exception error) { Console.Error.WriteLine("FAIL " + error); return 1; }
        }
    }
}
