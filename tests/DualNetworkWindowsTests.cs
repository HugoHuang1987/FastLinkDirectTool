using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using FastLinkDirectTool.Modes;

namespace FastLinkDirectTool.Tests
{
    internal static class DualNetworkWindowsTests
    {
        private const string Corp = "11111111-1111-1111-1111-111111111111";
        private const string Internet = "22222222-2222-2222-2222-222222222222";
        private const string Owner = "FastLinkDirectTool.DualNetwork:33333333-3333-3333-3333-333333333333";
        private static int count, failed;
        private static readonly List<string> scripts = new List<string>();
        private static void Assert(bool value, string text) { if (!value) throw new Exception(text); }
        private static void Throws(Action action) { bool threw = false; try { action(); } catch { threw = true; } Assert(threw, "expected rejection"); }
        private static void Test(string name, Action test)
        { count++; try { test(); Console.WriteLine("PASS " + name); } catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error); } }
        private static DualCommandResult Json(object value)
        { return new DualCommandResult { Output = "DUAL_JSON:" + new JavaScriptSerializer().Serialize(value) }; }
        private static DualCommandResult Value(string value) { return Json(new { Value = value }); }

        private static DualCommandResult CaptureJson(int corporateIndex, string corporateAddress, bool ipv6, bool proxy)
        {
            return Json(new
            {
                Adapters = new[]
                {
                    new { Id=Corp,Name="Corp",Index=corporateIndex,Kind="Ethernet",IsUp=true,IsPhysical=true,Address=corporateAddress,PrefixLength=24,Gateway="192.0.2.1",DnsServers=new[]{"192.0.2.53"},Ipv4RouteSignature="0.0.0.0/0|192.0.2.1|5",HasIpv6Default=ipv6,Ipv6RouteSignature=ipv6?"::/0|fe80::1|256|25":"",Metric=55,Automatic=1 },
                    new { Id=Internet,Name="Internet",Index=20,Kind="Wifi",IsUp=true,IsPhysical=true,Address="198.51.100.20",PrefixLength=24,Gateway="198.51.100.1",DnsServers=new[]{"203.0.113.53"},Ipv4RouteSignature="0.0.0.0/0|198.51.100.1|5",HasIpv6Default=false,Ipv6RouteSignature="",Metric=5,Automatic=0 }
                },
                Defaults = new[] { new { Id=Corp,Cost=60L },new {Id=Internet,Cost=10L}},
                SystemProxyActive=proxy,TunnelActive=false,OtherDnsPolicyPresent=false
            });
        }

        private static Dictionary<string, object> RawCapture()
        { return (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(CaptureJson(10, "192.0.2.20", false, false).Output.Substring("DUAL_JSON:".Length)); }
        private static Dictionary<string, object> AddSpectator(Dictionary<string, object> raw)
        {
            var spectator = new Dictionary<string, object> {
                {"Id", "44444444-4444-4444-4444-444444444444"}, {"Name", "Spectator"}, {"Index", 30},
                {"Kind", "Ethernet"}, {"IsUp", false}, {"IsPhysical", true}, {"Address", ""}, {"PrefixLength", 0},
                {"Gateway", ""}, {"DnsServers", new string[0]}, {"Ipv4RouteSignature", ""},
                {"HasIpv6Default", false}, {"Ipv6RouteSignature", ""}, {"Metric", 25}, {"Automatic", 1}
            };
            raw["Adapters"] = ((object[])raw["Adapters"]).Concat(new object[] { spectator }).ToArray();
            return spectator;
        }

        private static Dictionary<string, object> ModeThreeIpv6Capture(string signature)
        {
            DualCommandResult original = CaptureJson(10, "192.0.2.20", false, false);
            Dictionary<string, object> raw = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(original.Output.Substring("DUAL_JSON:".Length));
            object[] adapters = (object[])raw["Adapters"];
            ((Dictionary<string, object>)adapters[0])["Kind"] = "Wifi";
            Dictionary<string, object> internet = (Dictionary<string, object>)adapters[1];
            internet["Kind"] = "Ethernet"; internet["HasIpv6Default"] = true; internet["Ipv6RouteSignature"] = signature;
            return raw;
        }

        private sealed class Fake
        {
            internal readonly Queue<DualCommandResult> Results = new Queue<DualCommandResult>();
            internal readonly List<string> Commands = new List<string>();
            internal bool Admin = true;
            internal DateTime Now = new DateTime(2026, 11, 24, 1, 0, 0, DateTimeKind.Utc);
            internal readonly DualNetworkWindowsPlatform Platform;
            internal Fake(Action<IDictionary<string, object>> sink = null, DualWorkerRecovery recovery = null)
            {
                Platform = new DualNetworkWindowsPlatform(delegate(string command, int timeout)
                {
                    Assert(timeout >= 1000 && timeout <= 20000, "unbounded timeout");
                    Commands.Add(command); scripts.Add(command);
                    Assert(Results.Count > 0, "unexpected command execution"); return Results.Dequeue();
                }, delegate { return Admin; }, delegate { return Now; }, "fake-machine-user", sink, recovery);
                Platform.CorporateAdapterId = Corp; Platform.InternetAdapterId = Internet;
            }
            internal void Capture() { Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false)); Platform.Capture(); }
        }

        private static DualResource Metric() { return new DualResource { Kind=DualResourceKind.Metric4, InterfaceId=Corp }; }
        private static DualResource Route(string next, string destination)
        { return new DualResource { Kind=DualResourceKind.Route4, InterfaceId=Corp, NextHop=next, Destination=destination }; }
        private static DualResource Nrpt() { return new DualResource { Kind=DualResourceKind.Nrpt, Namespace=".corp.example.test", Owner=Owner }; }

        private static DualRouteSpec[] BatchRoutes()
        {
            return new[] {
                new DualRouteSpec { InterfaceId = Corp, Destination = "10.20.0.50/32", NextHop = "192.0.2.1", Metric = 1 },
                new DualRouteSpec { InterfaceId = Corp, Destination = "192.0.2.81/32", NextHop = "0.0.0.0", Metric = 1 }
            };
        }

        private static DualJournalEntry BatchEntry(DualResource resource, bool applied)
        {
            resource.Owner = Owner;
            return new DualJournalEntry { Resource = resource, Applied = applied, After = resource.Kind == DualResourceKind.Route4
                ? "metric=1" : "server=127.0.0.1;owner=" + Owner };
        }

        private static void PlatformTests()
        {
            Test("DNS release needs a valid session and a unique exact success receipt", delegate
            {
                Fake f = new Fake();
                IDualDnsReleaseInspectionPlatform inspection = f.Platform;
                Throws(delegate { inspection.VerifyDnsRelease(null); });
                Throws(delegate { inspection.VerifyDnsRelease("foreign"); });
                Assert(f.Commands.Count == 0, "invalid owner reached the worker");
                foreach (var bad in new DualCommandResult[] {
                    null, new DualCommandResult { Output = "" }, Value(null), Value("count=0"),
                    Value("DNS_RELEASE_CLEAR"), Value("dns_release_clear "), Json(new { Value = true }),
                    new DualCommandResult { Output = Value("dns_release_clear").Output + "\n" + Value("dns_release_clear").Output },
                    new DualCommandResult { ExitCode = 1, Output = Value("dns_release_clear").Output } })
                {
                    f.Results.Enqueue(bad);
                    Throws(delegate { inspection.VerifyDnsRelease(Owner); });
                    Assert(f.Results.Count == 0, "release used a cached result");
                }
                f.Results.Enqueue(new DualCommandResult { ExitCode = -1, TimedOut = true, ErrorCode = "worker_timeout:response" });
                bool unavailable = false;
                try { inspection.VerifyDnsRelease(Owner); }
                catch (DualReadUnavailableException) { unavailable = true; }
                Assert(unavailable, "release timeout lost its read-only classification");
                f.Results.Enqueue(Value("dns_release_clear"));
                inspection.VerifyDnsRelease(Owner);
                f.Results.Enqueue(Value("count=0"));
                Throws(delegate { inspection.VerifyDnsRelease(Owner); });
                Assert(f.Results.Count == 0 && f.Commands.Distinct().Count() == 1, "release touched unrelated command paths");
            });
            Test("DNS release timing keeps only the fixed operation name", delegate
            {
                IDictionary<string, object> window = null;
                var t = new DualCommandTiming(delegate(IDictionary<string, object> e) { window = e; }, delegate { return 1L; });
                t.Observe("batch_release.Nrpt", 12, false, false);
                Assert(window != null && (string)window["command_max_operation"] == "batch_release.Nrpt" &&
                    ((Dictionary<string, long>)window["operation_error_counts"])["batch_release.Nrpt"] == 1, "release timing lost");
            });
            Test("batch creation receipts are ordered complete and scoped to a single call", delegate
            {
                Fake f = new Fake(); f.Capture(); var specs = BatchRoutes();
                f.Results.Enqueue(Value("BC")); var a = f.Platform.WriteRouteBatch(specs);
                f.Results.Enqueue(Value("CB")); var b = f.Platform.WriteRouteBatch(specs);
                Assert(!a[specs[0].Destination] && a[specs[1].Destination] && b[specs[0].Destination] && !b[specs[1].Destination],
                    "borrowed state leaked");
                foreach (string bad in new[] { "", "C", "CX", "CCC" })
                { f.Results.Enqueue(Value(bad)); Throws(delegate { f.Platform.WriteRouteBatch(specs); }); }
                int commands = f.Commands.Count;
                Throws(delegate { f.Platform.WriteRouteBatch(new[] { specs[0], specs[0] }); });
                specs[1].Destination = "203.0.113.1/32";
                Throws(delegate { f.Platform.WriteRouteBatch(specs); });
                Assert(f.Commands.Count == commands, "bad on-link or duplicate destination reached worker");
            });
            Test("batch verification has no mutation and setup rechecks each physical adapter once", delegate
            {
                Fake f = new Fake(); f.Capture(); var specs = BatchRoutes();
                f.Results.Enqueue(Value("count=2")); f.Platform.VerifyRouteBatch(specs);
                string script = f.Commands.Last();
                Assert(!script.Contains("New-NetRoute") && !script.Contains("Remove-NetRoute") &&
                    script.Split(new[]{"physical_identity_unverified"},StringSplitOptions.None).Length == 2 &&
                    script.Contains("interface_address_changed") && script.Contains("interface_dns_changed") &&
                    script.Contains("interface_gateway_changed"), "identity or read-only verification failed");
            });
            Test("NRPT 79-name plan bounds commands and checks all rules before and after chunks", delegate
            {
                Fake f = new Fake(); f.Capture();
                var spaces = Enumerable.Range(0,79).Select(i => "mock" + i + ".example.test").ToList();
                foreach (int n in new[] {79,24,24,24,7,79}) f.Results.Enqueue(Value("count=" + n));
                f.Platform.WriteNrptBatch(spaces, Owner);
                Assert(f.Commands.Count == 7 && !f.Commands[1].Contains("Add-Dns") && !f.Commands.Last().Contains("Add-Dns"),
                    "missing global preflight or readback");
                foreach (string script in f.Commands.Skip(2).Take(4))
                    Assert(script.Split(new[]{"Get-DnsClientNrptRule"},StringSplitOptions.None).Length == 3 &&
                        script.Contains("interface_gateway_changed") && !script.Contains("Remove-Dns"), "per-name enumeration or blind rollback");
            });
            Test("only an explicit conflict before the first write may withdraw a batch", delegate
            {
                foreach (string phase in new[] { "route", "global", "first", "later", "unknown" })
                {
                    Fake f = new Fake(); f.Capture();
                    bool known = false, failed = false;
                    try
                    {
                        if (phase == "route")
                        {
                            f.Results.Enqueue(Value("no_write:route_batch_conflict"));
                            f.Platform.WriteRouteBatch(BatchRoutes());
                        }
                        else
                        {
                            if (phase != "global") f.Results.Enqueue(Value("count=25"));
                            if (phase == "later") f.Results.Enqueue(Value("count=24"));
                            f.Results.Enqueue(Value(phase == "unknown" ? "no_write:other" : "no_write:nrpt_ownership_conflict"));
                            f.Platform.WriteNrptBatch(Enumerable.Range(1,25).Select(i=>"mock"+i+".example.test").ToList(), Owner);
                        }
                    }
                    catch (DualNoWriteConflictException) { failed = known = true; }
                    catch (InvalidOperationException) { failed = true; }
                    Assert(failed && known == (phase != "later" && phase != "unknown"), "incorrect conflict classification " + phase);
                }
            });
            Test("single write refusal only accepts the matching zero-write receipt", delegate
            {
                Fake f = new Fake(); f.Capture();
                var route = Route("192.0.2.1", "10.20.0.50/32");
                f.Results.Enqueue(Value(null)); f.Platform.Read(route);
                f.Results.Enqueue(Value("no_write:existing_route_not_owned"));
                Assert(!f.Platform.TryWriteOwnership(route,"metric=1",true),"route conflict promoted");
                f.Results.Enqueue(Value(null)); f.Platform.Read(route);
                f.Results.Enqueue(Value("no_write:existing_nrpt_not_claimed"));
                Throws(delegate { f.Platform.TryWriteOwnership(route,"metric=1",true); });
            });
            Test("archive absence rejects invalid batches before executing and checks the exact receipt", delegate
            {
                Fake f=new Fake(); f.Capture();
                var rules=Enumerable.Range(0,97).Select(i=>{
                    var rule=Nrpt(); rule.Namespace="host"+i+".example.test"; return BatchEntry(rule,true);
                }).ToArray();
                var changed=BatchEntry(Nrpt(),true); changed.Before="present";
                var foreign=BatchEntry(Nrpt(),true); foreign.Resource.Owner=Owner.Replace("33333333-","44444444-");
                var route=BatchEntry(Route("192.0.2.1","10.20.0.50/32"),true);
                foreach(var invalid in new[]{new DualJournalEntry[0],rules,new[]{rules[0],rules[0]},new[]{changed},
                    new[]{foreign},new[]{route,rules[0]},new[]{BatchEntry(Metric(),true)}})
                    Throws(delegate { f.Platform.VerifyArchiveAbsenceBatch(invalid,Owner); });
                Assert(f.Commands.Count==1,"invalid archive batch reached worker");
                var full=rules.Take(96).ToArray();
                f.Results.Enqueue(Value("count=96")); f.Platform.VerifyArchiveAbsenceBatch(full,Owner);
                Assert(f.Commands.Count==2,"archive split a bounded batch into per-entry commands");
                foreach(var failure in new[]{Value("count=95"),Value(null),new DualCommandResult{ExitCode=1}})
                {
                    f.Results.Enqueue(failure);
                    Throws(delegate { f.Platform.VerifyArchiveAbsenceBatch(full,Owner); });
                    Assert(f.Results.Count==0,"reused old archive result");
                }
            });
            Test("archive reads do not claim owners, authorize writes, or lose existing observations", delegate
            {
                Fake f=new Fake(); f.Capture();
                var dns=BatchEntry(Nrpt(),true); var route=BatchEntry(Route("192.0.2.1","10.20.0.50/32"),false);
                dns.Restored=true;
                var entries=new[]{dns,route}; var serializer=new JavaScriptSerializer();
                string before=serializer.Serialize(entries);
                foreach(var entry in entries)
                {
                    f.Results.Enqueue(Value("count=1")); f.Platform.VerifyArchiveAbsenceBatch(new[]{entry},Owner);
                    Throws(delegate { f.Platform.BuildResourceScript(entry.Resource,"write",entry.After); });
                }
                f.Capture(); Assert(!f.Commands.Last().Contains(Owner),"archive read claimed DNS owner");
                foreach(var entry in entries)
                {
                    f.Results.Enqueue(Value(null)); f.Platform.Read(entry.Resource);
                    string prior=f.Platform.BuildResourceScript(entry.Resource,"write",entry.After);
                    f.Results.Enqueue(Value("count=1")); f.Platform.VerifyArchiveAbsenceBatch(new[]{entry},Owner);
                    Assert(f.Platform.BuildResourceScript(entry.Resource,"write",entry.After)==prior,"archive changed observation");
                }
                f.Capture(); Assert(f.Commands.Last().Contains(Owner),"archive read lost prior DNS owner");
                Assert(before==serializer.Serialize(entries),"archive changed caller entries");
            });
            Test("cleanup requires correct owner and read-only orphan detection never deletes", delegate
            {
                Fake f = new Fake(); f.Capture(); var e = BatchEntry(Nrpt(), true); e.Resource.Owner += "1";
                Throws(delegate { f.Platform.CleanupBatch(new[]{e},Owner,false); });
                f.Results.Enqueue(Value("2"));
                Assert(f.Platform.CountUntrackedNrpt() == 2 && f.Commands.Count == 2 && !f.Commands.Last().Contains("Remove-"),
                    "unproven owner or orphan deletion");
            });
            Test("worker recovery requires explicit paused session and injected runners never reach real worker", delegate
            {
                int recoveries=0;
                Fake f=new Fake(null,delegate(bool allowed,out string code){recoveries++;Assert(allowed,"missing explicit request");code="worker_ready";return true;});
                Throws(delegate{f.Platform.PrepareExplicitWorkerRecovery(false,true);});
                Throws(delegate{f.Platform.PrepareExplicitWorkerRecovery(true,false);});
                f.Admin=false;Throws(delegate{f.Platform.PrepareExplicitWorkerRecovery(true,true);});
                Assert(recoveries==0&&f.Commands.Count==0,"rejected request touched worker or network");
                f.Admin=true;f.Platform.PrepareExplicitWorkerRecovery(true,true);
                Assert(recoveries==1&&f.Commands.Count==0,"explicit recovery ran a command");
                Fake missing=new Fake();Throws(delegate{missing.Platform.PrepareExplicitWorkerRecovery(true,true);});
                Assert(missing.Commands.Count==0,"fake recovery fell through to production runner");
            });
            Test("released worker discards stale read and topology proof before fresh capture", delegate
            {
                int recoveries=0;
                Fake f=new Fake(null,delegate(bool allowed,out string code){recoveries++;code="worker_recovered_exited";return true;});
                f.Capture();f.Now=f.Now.AddSeconds(20);f.Capture();f.Platform.ConfirmInternetForCurrentTopology();
                f.Results.Enqueue(Value("automatic=1;metric=35"));f.Platform.Read(Metric());int commands=f.Commands.Count;
                f.Platform.PrepareExplicitWorkerRecovery(true,true);
                Assert(recoveries==1&&f.Commands.Count==commands&&!f.Platform.InternetConfirmed,"recovery reused proof or ran command");
                Throws(delegate{f.Platform.BuildResourceScript(Metric(),"write","automatic=0;metric=55");});
                f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));NetworkSnapshot next=f.Platform.Capture();
                Assert(next.StableSeconds==0&&!next.InternetReachabilityVerified,"replacement retained old stability/proof");
            });
            Test("unverified worker recovery retains gates and reports bounded reason", delegate
            {
                Fake f=new Fake(null,delegate(bool allowed,out string code){code="worker_send_drain_pending";return false;});
                f.Capture();f.Platform.ConfirmInternetForCurrentTopology();int commands=f.Commands.Count;string message="";
                try{f.Platform.PrepareExplicitWorkerRecovery(true,true);}catch(InvalidOperationException e){message=e.Message;}
                Assert(message.Contains("[worker_send_drain_pending]")&&!f.Platform.InternetConfirmed&&f.Commands.Count==commands,"failed recovery lost reason or performed IO");
                Fake malformed=new Fake(null,delegate(bool allowed,out string code){code="worker_private[value]";return true;});
                message="";try{malformed.Platform.PrepareExplicitWorkerRecovery(true,true);}catch(InvalidOperationException e){message=e.Message;}
                Assert(message.Length>0&&!message.Contains("private"),"malformed recovery success/code accepted");
            });
            Test("known worker guards propagate through Windows read without losing safe reason", delegate
            {
                DualResource[] resources={Metric(),Route("192.0.2.1","10.20.0.50/32")};
                string[] codes={"worker_command:interface_identity_changed","worker_command:conflicting_destination_route"};
                for(int i=0;i<resources.Length;i++)
                {
                    Fake f=new Fake();f.Capture();f.Results.Enqueue(new DualCommandResult{ExitCode=1,Output="",ErrorCode=codes[i]});
                    string message="";try{f.Platform.Read(resources[i]);}catch(InvalidOperationException error){message=error.Message;Assert(!(error is DualReadUnavailableException),"guard failure became transient");}
                    Assert(message.Contains("["+codes[i]+"]"),"specific guard was collapsed into a generic exception type");
                }
            });
            Test("uncertain command timeout preserves safe worker code without classifying transient", delegate
            {
                foreach(string code in new[]{"worker_cleanup_pending","worker_timeout:unknown","worker_bad[private]","not_worker_secret"})
                {
                    Fake f=new Fake();f.Results.Enqueue(new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode=code});string message="";
                    try{f.Platform.Capture();}catch(DualReadUnavailableException){throw new Exception("uncertain timeout was transient");}catch(InvalidOperationException e){message=e.Message;}
                    bool safe=code=="worker_cleanup_pending"||code=="worker_timeout:unknown";
                    Assert(message.Length>0&&(safe?message.Contains("["+code+"]"):!message.Contains(code)),"unsafe or missing timeout code");
                }
            });
            Test("irrelevant physical and virtual adapters do not revoke topology proof", delegate
            {
                foreach(bool physical in new[]{true,false})
                {
                    Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                    var raw=RawCapture();var extra=AddSpectator(raw);extra["IsPhysical"]=physical;
                    f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));var first=f.Platform.Capture();
                    Assert(first.InternetReachabilityVerified&&first.StableSeconds==30&&first.Adapters.Count==3,"spectator appearance revoked proof or vanished from safety snapshot");
                    extra["IsUp"]=true;extra["Address"]="203.0.113.40";extra["PrefixLength"]=24;
                    extra["DnsServers"]=new[]{"203.0.113.53"};extra["Index"]=31;
                    f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));var changed=f.Platform.Capture();
                    Assert(changed.InternetReachabilityVerified&&changed.StableSeconds==60,"non-egress spectator churn revoked proof");
                    f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(RawCapture()));
                    Assert(f.Platform.Capture().InternetReachabilityVerified,"spectator removal revoked proof");
                }
            });
            Test("all selected role network fields still revoke proof", delegate
            {
                var changes=new Dictionary<string,object>{
                    {"Index",11},{"Kind","Other"},{"IsPhysical",false},{"IsUp",false},
                    {"Address","192.0.2.21"},{"PrefixLength",25},{"Gateway","192.0.2.2"},
                    {"DnsServers",new[]{"192.0.2.54"}},{"Ipv4RouteSignature","0.0.0.0/0|192.0.2.1|6"}
                };
                foreach(int role in new[]{0,1})foreach(var change in changes)
                {
                    Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                    var raw=RawCapture();((Dictionary<string,object>)((object[])raw["Adapters"])[role])[change.Key]=change.Value;
                    f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));var changed=f.Platform.Capture();
                    Assert(!changed.InternetReachabilityVerified&&changed.StableSeconds==0,"role change ignored: "+role+" "+change.Key);
                }
            });
            Test("new broad IPv4 or IPv6 spectator egress revokes proof", delegate
            {
                foreach(string route in new[]{"0.0.0.0/0","0.0.0.0/1","128.0.0.0/1","ipv6"})
                {
                    Fake f=new Fake();var raw=RawCapture();var extra=AddSpectator(raw);
                    f.Results.Enqueue(Json(raw));f.Platform.Capture();f.Platform.ConfirmInternetForCurrentTopology();
                    f.Results.Enqueue(Json(raw));f.Platform.Capture();
                    extra["IsUp"]=true;
                    if(route=="ipv6"){extra["HasIpv6Default"]=true;extra["Ipv6RouteSignature"]="::/0|fe80::1|256|25";}
                    else extra["Ipv4RouteSignature"]=route+"|203.0.113.1|5";
                    f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));var changed=f.Platform.Capture();
                    Assert(!changed.InternetReachabilityVerified&&changed.StableSeconds==0,"spectator egress ignored: "+route);
                    if(route=="ipv6")Assert(!changed.Ipv6SafetyVerified,"foreign IPv6 safety weakened");
                }
            });
            Test("existing non-role default exit remains topology bound", delegate
            {
                Fake f=new Fake();var raw=RawCapture();var extra=AddSpectator(raw);
                extra["IsUp"]=true;extra["Address"]="203.0.113.40";
                extra["Ipv4RouteSignature"]="0.0.0.0/0|203.0.113.1|100";
                f.Results.Enqueue(Json(raw));f.Platform.Capture();f.Platform.ConfirmInternetForCurrentTopology();
                f.Results.Enqueue(Json(raw));f.Platform.Capture();extra["Address"]="203.0.113.41";
                f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));
                Assert(!f.Platform.Capture().InternetReachabilityVerified,"non-role exit address ignored");
            });
            Test("default membership changes revoke proof independently of adapter set", delegate
            {
                Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                var raw=RawCapture();raw["Defaults"]=new[]{new{Id=Internet,Cost=10L}};
                f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));var changed=f.Platform.Capture();
                Assert(!changed.InternetReachabilityVerified&&changed.StableSeconds==0,"default member removal ignored");
            });
            Test("expected IPv4 metric writes preserve proof but changed winning exit remains visible", delegate
            {
                Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                var raw=RawCapture();((Dictionary<string,object>)((object[])raw["Adapters"])[0])["Metric"]=1;
                ((Dictionary<string,object>)((object[])raw["Adapters"])[0])["Automatic"]=0;
                raw["Defaults"]=new[]{new{Id=Corp,Cost=6L},new{Id=Internet,Cost=10L}};
                f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));var changed=f.Platform.Capture();
                Assert(changed.InternetReachabilityVerified&&changed.StableSeconds==30&&!changed.ExternalDefaultPreferred,"metric ownership/egress confused with topology");
            });
            Test("active tunnel proxy and foreign DNS policy each revoke proof", delegate
            {
                foreach(string field in new[]{"SystemProxyActive","TunnelActive","OtherDnsPolicyPresent"})
                {
                    Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                    var raw=RawCapture();raw[field]=true;f.Now=f.Now.AddSeconds(30);f.Results.Enqueue(Json(raw));
                    var changed=f.Platform.Capture();Assert(!changed.InternetReachabilityVerified&&changed.StableSeconds==0,"conflict did not revoke: "+field);
                }
            });
            Test("missing or malformed IPv4 egress evidence fails closed", delegate
            {
                foreach(object evidence in new object[]{null,42,"0.0.0.0/0|not-an-address|5","0.0.0.0/0|192.0.2.1|-1","10.0.0.0/8|192.0.2.1|5"})
                {
                    Fake f=new Fake();var raw=RawCapture();var a=(Dictionary<string,object>)((object[])raw["Adapters"])[0];
                    if(evidence==null)a.Remove("Ipv4RouteSignature");else a["Ipv4RouteSignature"]=evidence;
                    f.Results.Enqueue(Json(raw));Throws(delegate{f.Platform.Capture();});
                }
            });
            Test("construction is inert and injected scope is stable", delegate { Fake f = new Fake(); Assert(f.Commands.Count == 0 && f.Platform.ScopeIdentity == "fake-machine-user", "construction performed IO"); });
            Test("only exact unique active routes on the selected physical interface can renew evidence",delegate
            {
                var r = new DualResource { Kind=DualResourceKind.Route4, Destination="192.0.2.90/32", NextHop="192.0.2.1", InterfaceId=Corp };
                var good = new { Destination=r.Destination, NextHop=r.NextHop, Index=10, Metric=1 };
                for(int i=0;i<8;i++)
                {
                    var f=new Fake(); var raw=RawCapture();
                    if(i==0) raw["Readback"]=new[]{good};
                    if(i==1) raw["Readback"]=new[]{good,good};
                    if(i==2) raw["Readback"]=new[]{new{Destination=r.Destination,NextHop=r.NextHop,Index=20,Metric=1}};
                    if(i==3) raw["Readback"]=new[]{new{Destination=r.Destination,NextHop="192.0.2.2",Index=10,Metric=1}};
                    if(i==4) raw["Readback"]=new[]{new{Destination=r.Destination,NextHop=r.NextHop,Index=10,Metric=2}};
                    if(i==5) raw["Readback"]=new[]{new{Destination="192.0.2.91/32",NextHop=r.NextHop,Index=10,Metric=1}};
                    if(i==6)
                    {
                        raw["Readback"]=new[]{good};
                        ((Dictionary<string,object>)((object[])raw["Adapters"])[0])["IsPhysical"]=false;
                    }
                    f.Results.Enqueue(Json(raw)); bool[] matched;
                    f.Platform.CaptureForAudit(new[]{r},out matched);
                    Assert((matched!=null&&matched.Length==1&&matched[0])==(i==0),"unexpected route evidence "+i);
                    string command=f.Commands.Single();
                    Assert(command.Contains(r.Destination)&&command.Contains("Readback=$readback")&&command.Contains("PhysicalAdapter=True")&&
                        command.Split(new[]{"Get-NetRoute -AddressFamily IPv4"},StringSplitOptions.None).Length==2,"extra route query or missing guard");
                }
                var invalid=new Fake(); r.Destination="bad-value";
                Throws(delegate {bool[] unused;invalid.Platform.CaptureForAudit(new[]{r},out unused);});
                Assert(invalid.Commands.Count==0,"untrusted prefix reached worker");
            });
            Test("capture gates remain unconfirmed and IPv6 unverified", delegate
            { Fake f = new Fake(); f.Results.Enqueue(CaptureJson(10,"192.0.2.20",true,true)); NetworkSnapshot s=f.Platform.Capture(); Assert(!s.CorporateAdmissionVerified&&!s.DualConnectionAllowed&&!s.InternetReachabilityVerified&&!s.Ipv6SafetyVerified&&s.SystemProxyActive&&s.Adapters[0].HasIpv6Default,"invented confirmation"); });
            Test("stable signature starts at zero and reaches eight seconds", delegate
            { Fake f = new Fake(); f.Capture(); f.Now=f.Now.AddSeconds(8); f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false)); Assert(f.Platform.Capture().StableSeconds==8,"stable time wrong"); });
            Test("ifIndex reuse or address change resets stability", delegate
            { Fake f = new Fake(); f.Capture(); f.Now=f.Now.AddSeconds(30); f.Results.Enqueue(CaptureJson(11,"192.0.2.21",false,false)); Assert(f.Platform.Capture().StableSeconds==0,"changed identity treated stable"); });
            Test("changing assigned role resets stability", delegate
            { Fake f=new Fake();f.Capture();f.Now=f.Now.AddSeconds(30);f.Platform.CorporateAdapterId=Internet;f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));Assert(f.Platform.Capture().StableSeconds==0,"roles not in signature"); });
            Test("confirmation flags and observed external preference are separate", delegate
            { Fake f=new Fake();f.Platform.CorporateAdmissionConfirmed=true;f.Platform.DualConnectionConfirmed=true;f.Platform.InternetConfirmed=true;f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));NetworkSnapshot s=f.Platform.Capture();Assert(s.CorporateAdmissionVerified&&s.DualConnectionAllowed&&!s.InternetReachabilityVerified&&s.ExternalDefaultPreferred,"permission or preference was confused with HTTPS proof"); });
            Test("Internet proof requires a captured topology and remains read-only", delegate
            {
                Fake f = new Fake(); Throws(delegate { f.Platform.ConfirmInternetForCurrentTopology(); });
                f.Capture(); int commands = f.Commands.Count; f.Platform.ConfirmInternetForCurrentTopology();
                Assert(f.Commands.Count == commands, "proof changed network or probed again");
                f.Now = f.Now.AddSeconds(8); f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                Assert(f.Platform.Capture().InternetReachabilityVerified, "fresh proof rejected");
            });
            Test("Internet proof expires before first use but not during unchanged session", delegate
            {
                Fake f = new Fake(); f.Capture(); f.Platform.ConfirmInternetForCurrentTopology();
                f.Now = f.Now.AddSeconds(61); f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                Assert(!f.Platform.Capture().InternetReachabilityVerified, "stale unused proof accepted");
                f.Platform.ConfirmInternetForCurrentTopology();
                f.Now = f.Now.AddSeconds(1); f.Capture();
                f.Now = f.Now.AddHours(3); f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                Assert(f.Platform.Capture().InternetReachabilityVerified, "ongoing unchanged session lost proof by age alone");
            });
            Test("cleared Internet proof cannot be revived by setting checkbox flag", delegate
            {
                Fake f = new Fake(); f.Capture(); f.Platform.ConfirmInternetForCurrentTopology(); f.Capture();
                f.Platform.InternetConfirmed = false; f.Platform.InternetConfirmed = true;
                f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                Assert(!f.Platform.Capture().InternetReachabilityVerified, "old proof revived without new HTTPS check");
            });
            Test("changed topology invalidates Internet proof even when old topology returns", delegate
            {
                Fake f = new Fake(); f.Capture(); f.Platform.ConfirmInternetForCurrentTopology(); f.Capture();
                f.Results.Enqueue(CaptureJson(10, "192.0.2.21", false, false));
                Assert(!f.Platform.Capture().InternetReachabilityVerified, "changed address retained proof");
                f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                Assert(!f.Platform.Capture().InternetReachabilityVerified, "return to old topology revived proof");
            });
            Test("proxy conflict or unreadable snapshot permanently invalidates Internet proof", delegate
            {
                foreach (bool unreadable in new[] { false, true })
                {
                    Fake f = new Fake(); f.Capture(); f.Platform.ConfirmInternetForCurrentTopology(); f.Capture();
                    if (unreadable)
                    { f.Results.Enqueue(new DualCommandResult { TimedOut = true }); Throws(delegate { f.Platform.Capture(); }); }
                    else
                    { f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, true)); Assert(!f.Platform.Capture().InternetReachabilityVerified, "proxy conflict retained proof"); }
                    f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                    Assert(!f.Platform.Capture().InternetReachabilityVerified, "uncertain interval revived proof");
                }
            });
            Test("confirmed recycled-worker read timeouts preserve proof until next real snapshot", delegate
            {
                foreach(string code in new[]{"worker_timeout:startup","worker_timeout:send","worker_timeout:response"})
                {
                    Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                    f.Results.Enqueue(new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode=code});
                    bool typed=false;try{f.Platform.Capture();}catch(DualReadUnavailableException error){typed=error.Code==code;}
                    Assert(typed,"Confirmed read timeout lost typed evidence.");
                    f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));
                    Assert(f.Platform.Capture().InternetReachabilityVerified,"Known read-only timeout destroyed unchanged consumed proof.");
                }
            });
            Test("preserved proof after confirmed read timeout still rejects changed topology", delegate
            {
                Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                f.Results.Enqueue(new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode="worker_timeout:response"});Throws(delegate{f.Platform.Capture();});
                f.Results.Enqueue(CaptureJson(11,"192.0.2.21",false,false));Assert(!f.Platform.Capture().InternetReachabilityVerified,"Topology change retained timeout proof.");
                f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));Assert(!f.Platform.Capture().InternetReachabilityVerified,"Former topology revived invalidated proof.");
            });
            Test("unconfirmed timeout and generic CIM failures are never classified as transient reads", delegate
            {
                foreach(DualCommandResult result in new[]{
                    new DualCommandResult{TimedOut=true},
                    new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode="worker_cleanup_pending"},
                    new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode="worker_timeout:unknown"},
                    new DualCommandResult{ExitCode=1,TimedOut=false,ErrorCode="worker_command:CimException"}})
                {
                    Fake f=new Fake();f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();f.Results.Enqueue(result);
                    bool thrown=false;try{f.Platform.Capture();}catch(Exception error){thrown=true;Assert(!(error is DualReadUnavailableException),"Unconfirmed failure softened.");}
                    Assert(thrown,"Failure accepted.");f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));
                    Assert(!f.Platform.Capture().InternetReachabilityVerified,"Unsafe failure retained proof.");
                }
            });
            Test("resource read exposes confirmed timeout but writes never do", delegate
            {
                Fake f=new Fake();f.Capture();
                f.Results.Enqueue(new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode="worker_timeout:response"});
                bool typed=false;try{f.Platform.Read(Metric());}catch(DualReadUnavailableException){typed=true;}Assert(typed,"Read timeout not typed.");
                f.Results.Enqueue(Value("automatic=1;metric=25"));f.Platform.Read(Metric());
                f.Results.Enqueue(new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode="worker_timeout:response"});
                bool thrown=false;try{f.Platform.Write(Metric(),"automatic=0;metric=55");}catch(Exception error){thrown=true;Assert(!(error is DualReadUnavailableException),"Write timeout incorrectly softened.");}Assert(thrown,"Write timeout ignored.");
            });
            Test("remove timeout remains uncertain mutation even when worker exit was confirmed", delegate
            {
                Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.30.40/32");
                f.Results.Enqueue(Value("metric=1"));f.Platform.Read(r);
                f.Results.Enqueue(new DualCommandResult{ExitCode=-1,TimedOut=true,ErrorCode="worker_timeout:response"});
                bool thrown=false;try{f.Platform.Remove(r);}catch(Exception error){thrown=true;Assert(!(error is DualReadUnavailableException),"Remove timeout incorrectly softened.");}Assert(thrown,"Remove timeout ignored.");
            });
            Test("clock reversal invalidates consumed proof without periodic probes", delegate
            {
                Fake f = new Fake(); f.Capture(); f.Platform.ConfirmInternetForCurrentTopology(); f.Capture();
                f.Now = f.Now.AddMinutes(5); f.Capture(); f.Now = f.Now.AddMinutes(-1);
                f.Results.Enqueue(CaptureJson(10, "192.0.2.20", false, false));
                NetworkSnapshot s = f.Platform.Capture();
                Assert(!s.InternetReachabilityVerified && s.StableSeconds == 0, "clock reversal retained trusted interval");
            });
            Test("capture script is read-only and never prints credentials", delegate
            { string s=DualNetworkWindowsPlatform.BuildCaptureScript(new string[0]);scripts.Add(s);foreach(string bad in new[]{"Set-Net","New-Net","Remove-Net","Add-Dns","Stop-Process","Start-Process","ProxyServer","password","Credential"})Assert(s.IndexOf(bad,StringComparison.OrdinalIgnoreCase)<0,"unexpected capture capability "+bad);Assert(s.Contains("Get-NetAdapter -Physical")&&s.Contains("PhysicalAdapter=True")&&s.Contains("Get-DnsClientNrptPolicy -Effective"),"incomplete physical/policy snapshot"); });
            Test("generic virtual broad routes and IPv6 are present in read-only capture logic", delegate
            { string s=DualNetworkWindowsPlatform.BuildCaptureScript(new string[0]);Assert(s.Contains("'0.0.0.0/0','0.0.0.0/1','128.0.0.0/1'")&&s.Contains("$physicalIds -notcontains")&&s.Contains("$broad -contains"),"generic split default not checked");Assert(s.Contains("Kind='Other'")&&s.Contains("HasIpv6Default=$v6")&&s.Contains("IsPhysical=$false")&&s.Contains("Ipv4RouteSignature=$signature4"),"virtual broad egress evidence omitted"); });
            Test("nonphysical IPv6 evidence stays blocked and non-selectable", delegate
            {
                Fake f=new Fake();DualCommandResult original=CaptureJson(10,"192.0.2.20",false,false);
                Dictionary<string,object> raw=(Dictionary<string,object>)new JavaScriptSerializer().DeserializeObject(original.Output.Substring("DUAL_JSON:".Length));
                List<object> adapters=((object[])raw["Adapters"]).ToList();adapters.Add(new {Id="44444444-4444-4444-4444-444444444444",Name="Generic Adapter",Index=30,Kind="Other",IsUp=true,IsPhysical=false,Address="",PrefixLength=0,Gateway="",DnsServers=new string[0],Ipv4RouteSignature="",HasIpv6Default=true,Ipv6RouteSignature="::/0|fe80::1|256|25",Metric=0,Automatic=0});
                raw["Adapters"]=adapters;raw["TunnelActive"]=true;f.Results.Enqueue(Json(raw));NetworkSnapshot s=f.Platform.Capture();
                Assert(s.TunnelActive&&s.Adapters.Count(a=>a.IsPhysical)==2&&s.Adapters.Any(a=>!a.IsPhysical&&a.HasIpv6Default),"virtual evidence lost or offered as physical role");
            });
            Test("mode three observed external IPv6 is derived not user confirmed", delegate
            {
                Fake f = new Fake(); f.Results.Enqueue(Json(ModeThreeIpv6Capture("::/0|fe80::1|256|25")));
                NetworkSnapshot s = f.Platform.Capture();
                Assert(s.Ipv6SafetyVerified && s.Adapters[1].Ipv6RouteSignature == "::/0|fe80::1|256|25" && !s.DualConnectionAllowed, "observed evidence or permission gate lost");
            });
            Test("IPv6 gateway metric and split default changes reset stability", delegate
            {
                foreach (string changed in new[] { "::/0|fe80::2|256|25", "::/0|fe80::1|255|25", "::/0|fe80::1|256|30", "::/1|fe80::1|256|25;8000::/1|fe80::1|256|25" })
                {
                    Fake f = new Fake(); f.Results.Enqueue(Json(ModeThreeIpv6Capture("::/0|fe80::1|256|25"))); f.Platform.Capture();
                    f.Now = f.Now.AddSeconds(30); f.Results.Enqueue(Json(ModeThreeIpv6Capture(changed)));
                    Assert(f.Platform.Capture().StableSeconds == 0, "changed IPv6 evidence remained stable");
                }
            });
            Test("missing malformed IPv6 evidence is not a safe default", delegate
            {
                foreach (string bad in new[] { null, "", "confirmed", "::/0|192.0.2.1|1|25", "::/0|fe80::1|1|0" })
                { Fake f = new Fake(); f.Results.Enqueue(Json(ModeThreeIpv6Capture(bad))); Throws(delegate { f.Platform.Capture(); }); }
                Dictionary<string, object> raw = ModeThreeIpv6Capture("::/0|fe80::1|256|25");
                ((Dictionary<string, object>)((object[])raw["Adapters"])[1]).Remove("HasIpv6Default");
                Fake missing = new Fake(); missing.Results.Enqueue(Json(raw)); Throws(delegate { missing.Platform.Capture(); });
            });
            Test("IPv6 broad route capture rejects unmapped interfaces and retains signatures", delegate
            {
                string s = DualNetworkWindowsPlatform.BuildCaptureScript(new string[0]); scripts.Add(s);
                Assert(s.Contains("'::/0','::/1','8000::/1','2000::/3'") && s.Contains("ipv6_route_interface_unknown") && s.Contains("ipv6_route_metric_unknown"), "broad or unknown IPv6 routes ignored");
                Assert(s.Contains("Ipv6RouteSignature=$signature6") && s.Contains("Sort-Object DestinationPrefix,NextHop,RouteMetric"), "deterministic IPv6 evidence missing");
            });
            Test("effective NRPT must match actual sole loopback resolver", delegate
            { string s=DualNetworkWindowsPlatform.BuildCaptureScript(new[]{Owner});Assert(s.Contains("$policy.NameServers")&&s.Contains("$effectiveServers.Count -eq 1")&&s.Contains("$effectiveServers[0] -ceq '127.0.0.1'")&&s.Contains("-or -not $effectiveOwned"),"effective GPO resolver can hide behind local marker"); });
            Test("snapshot timeout is not an empty successful network", delegate { Fake f=new Fake();f.Results.Enqueue(new DualCommandResult{TimedOut=true});Throws(delegate{f.Platform.Capture();}); });
            Test("command failure is not absence", delegate { Fake f=new Fake();f.Results.Enqueue(new DualCommandResult{ExitCode=1});Throws(delegate{f.Platform.Read(Nrpt());}); });
            Test("pure NRPT read enumerates once and retains final ambiguity check", delegate
            {
                Fake f=new Fake();f.Results.Enqueue(Value(null));f.Platform.Read(Nrpt());string s=f.Commands.Last();
                Assert(s.Split(new[]{"$r=@(Read-Nrpt);"},StringSplitOptions.None).Length==2,"read duplicated enumeration");
                Assert(s.Contains("if($r.Count -gt 1){throw 'ambiguous_nrpt_namespace'};$v=$null"),"final ambiguity check lost");
                Assert(!s.Contains("Add-DnsClient")&&!s.Contains("Remove-DnsClient"),"read mutated DNS policy");
            });
            Test("pure route read enumerates once and preserves competing path and identity checks", delegate
            {
                Fake f=new Fake();f.Capture();f.Results.Enqueue(Value(null));f.Platform.Read(Route("192.0.2.1","10.20.0.50/32"));string s=f.Commands.Last();
                Assert(s.Split(new[]{"$r=@(Read-Routes);"},StringSplitOptions.None).Length==2,"read duplicated enumeration");
                Assert(s.Contains("conflicting_destination_route")&&s.Contains("physical_identity_unverified")&&s.Contains("ambiguous_exact_route"),"read guard weakened");
                Assert(!s.Contains("New-NetRoute")&&!s.Contains("Remove-NetRoute"),"read mutated routes");
            });
            Test("NRPT and route mutations retain both before and after observations", delegate
            {
                foreach(bool nrpt in new[]{true,false})foreach(string op in new[]{"write","remove"})
                {
                    Fake f=new Fake();f.Capture();DualResource r=nrpt?Nrpt():Route("192.0.2.1","10.20.0.50/32");
                    string value=nrpt?"server=127.0.0.1;owner="+Owner:"metric=1";
                    f.Results.Enqueue(Value(op=="write"?null:value));f.Platform.Read(r);
                    string s=f.Platform.BuildResourceScript(r,op,op=="write"?value:null);scripts.Add(s);
                    string read=nrpt?"$r=@(Read-Nrpt);":"$r=@(Read-Routes);";
                    Assert(s.Split(new[]{read},StringSplitOptions.None).Length==3,"mutation lost before/after observation");
                }
            });
            Test("timing batches successful commands with no target data", delegate
            {
                long now=0;var events=new List<IDictionary<string,object>>();
                var t=new DualCommandTiming(delegate(IDictionary<string,object> e){events.Add(e);},delegate{return now;});
                t.Observe("read.Nrpt",12,true,false);now=29999;t.Observe("read.Route4",20,true,false);
                Assert(events.Count==0,"success logged per command");now=30000;t.Observe("capture",30,true,false);
                Assert(events.Count==1&&(int)events[0]["command_count"]==3&&(long)events[0]["command_total_ms"]==62,"bad window totals");
                Assert(events[0].Count==13&&!events[0].ContainsKey("script")&&!events[0].ContainsKey("error"),"unsafe timing fields");
                Assert((string)events[0]["command_max_operation"]=="capture"&&((Dictionary<string,long>)events[0]["operation_total_ms"])["read.Nrpt"]==12,"per-operation cost missing");
            });
            Test("timing failure reporting is bounded and unknown operation text is discarded", delegate
            {
                long now=0;var events=new List<IDictionary<string,object>>();
                var t=new DualCommandTiming(delegate(IDictionary<string,object> e){events.Add(e);},delegate{return now;});
                for(int i=0;i<100;i++)t.Observe("sensitive text must not be retained",5,false,true);
                Assert(events.Count==1,"failure logging flooded");now=5000;t.Observe("read.Nrpt",10,false,true);
                Assert(events.Count==2&&(int)events[1]["timeout_count"]==100,"throttled failures disappeared");
                Assert(!new JavaScriptSerializer().Serialize(events).Contains("sensitive"),"untrusted text logged");
            });
            Test("timing sink failure never changes command result", delegate
            {
                var t=new DualCommandTiming(delegate(IDictionary<string,object> e){throw new Exception("sink offline");},delegate{return 1L;});
                t.Observe("capture",100,false,true);
                var p=new DualNetworkWindowsPlatform(delegate(string s,int timeout){return Value(null);},delegate{return true;},delegate{return DateTime.UtcNow;},"fixture",
                    delegate(IDictionary<string,object> e){throw new Exception("sink offline");});
                Assert(p.Read(Nrpt())==null,"observer changed result");
            });
            Test("timing reports operation failures and fixed capture and topology categories only", delegate
            {
                long now=0;var events=new List<IDictionary<string,object>>();
                var t=new DualCommandTiming(delegate(IDictionary<string,object> data){events.Add(data);},delegate{return now;});
                t.ObserveNetworkChanges(new[]{"dns_servers","dns_servers","ipv4_egress","secret.example.test"});
                t.ObserveCaptureFailure("decode");t.ObserveCaptureFailure("private script or exception");
                t.Observe("capture",15,false,true);
                var e=events.Single();
                Assert(((Dictionary<string,long>)e["operation_error_counts"])["capture"]==1&&((Dictionary<string,long>)e["operation_timeout_counts"])["capture"]==1,"failed operation identity missing");
                var changes=(Dictionary<string,long>)e["network_change_counts"];
                Assert(changes["dns_servers"]==1&&changes["ipv4_egress"]==1&&changes["other"]==1,"network classification missing or unbounded");
                var stages=(Dictionary<string,long>)e["capture_failure_stage_counts"];
                Assert(stages["decode"]==1&&stages["other"]==1,"capture stage missing");
                string json=new JavaScriptSerializer().Serialize(e);
                Assert(!json.Contains("secret")&&!json.Contains("private"),"non-allowlisted text retained");
                now=30000;t.Observe("read.Route4",10,true,false);
                Assert(((Dictionary<string,long>)events[1]["network_change_counts"]).Count==0&&((Dictionary<string,long>)events[1]["operation_error_counts"]).Count==0,"old counters leaked into next window");
            });
            Test("capture diagnostics distinguish command decode adapter and default stages", delegate
            {
                foreach(string stage in new[]{"command","decode","adapters","default_egress"})
                using(var done=new System.Threading.ManualResetEventSlim(false))
                {
                    IDictionary<string,object> received=null;
                    Fake f=new Fake(delegate(IDictionary<string,object> e){received=e;done.Set();});
                    DualCommandResult input;
                    if(stage=="command")input=new DualCommandResult{ExitCode=1,ErrorCode="worker_command:RuntimeException"};
                    else if(stage=="decode")input=new DualCommandResult{Output="private invalid data"};
                    else
                    {
                        var raw=RawCapture();
                        if(stage=="adapters")((Dictionary<string,object>)((object[])raw["Adapters"])[0])["Index"]=0;
                        else raw["Defaults"]=new[]{new{Id=Internet,Cost=-1L}};
                        input=Json(raw);
                    }
                    f.Results.Enqueue(input);Throws(delegate{f.Platform.Capture();});
                    Assert(done.Wait(2000),"capture diagnostic missing");
                    Assert(((Dictionary<string,long>)received["capture_failure_stage_counts"])[stage]==1,"wrong capture failure stage");
                    Assert(((Dictionary<string,long>)received["operation_error_counts"])["capture"]==1,"capture failure omitted");
                    Assert(!new JavaScriptSerializer().Serialize(received).Contains("private"),"capture body logged");
                }
            });
            Test("capture failure envelopes remain fail closed and sanitize unknown or malformed stages", delegate
            {
                foreach(object stage in new object[]{"ipv4_routes","nrpt_effective","private exception body",new[]{"malformed"},null})
                using(var done=new System.Threading.ManualResetEventSlim(false))
                {
                    IDictionary<string,object> received=null;
                    Fake f=new Fake(delegate(IDictionary<string,object> e){received=e;done.Set();});
                    f.Capture();f.Platform.ConfirmInternetForCurrentTopology();f.Capture();
                    // Even a complete-looking snapshot cannot override a failure marker.
                    var raw=RawCapture();raw["CaptureFailureStage"]=stage;f.Results.Enqueue(Json(raw));
                    try { f.Platform.Capture();throw new Exception("failure envelope accepted"); }
                    catch(DualCaptureException error){Assert(!error.Message.Contains("private")&&!error.Message.Contains("malformed"),"unsafe stage exposed");}
                    Assert(done.Wait(2000),"failure envelope not diagnosed");
                    string expected=stage as string;
                    if(expected!="ipv4_routes"&&expected!="nrpt_effective")expected="other";
                    Assert(((Dictionary<string,long>)received["capture_failure_stage_counts"])[expected]==1,"failure stage was not safe");
                    f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));
                    Assert(!f.Platform.Capture().InternetReachabilityVerified,"failure envelope retained or revived proof");
                    string json=new JavaScriptSerializer().Serialize(received);
                    Assert(!json.Contains("private")&&!json.Contains("malformed")&&!json.Contains("192.0.2"),"failure body leaked");
                }
            });
            Test("platform reports changed network field without private values", delegate
            {
                using(var done=new System.Threading.ManualResetEventSlim(false))
                {
                    IDictionary<string,object> received=null;
                    Fake f=new Fake(delegate(IDictionary<string,object> e){received=e;done.Set();});
                    f.Capture();var raw=RawCapture();
                    ((Dictionary<string,object>)((object[])raw["Adapters"])[0])["DnsServers"]=new[]{"192.0.2.99"};
                    f.Results.Enqueue(Json(raw));f.Platform.Capture();
                    f.Results.Enqueue(new DualCommandResult{ExitCode=1});Throws(delegate{f.Platform.Capture();});
                    Assert(done.Wait(2000),"aggregate diagnostic missing");
                    var changes=(Dictionary<string,long>)received["network_change_counts"];
                    Assert(changes.Count==1&&changes["dns_servers"]==1,"changed network field not identified");
                    string json=new JavaScriptSerializer().Serialize(received);
                    Assert(!json.Contains("192.0.2")&&!json.Contains(Corp)&&!json.Contains("DnsServers"),"private topology values logged");
                }
            });
            Test("malformed command output is counted as unverified without exporting text", delegate
            {
                var events=new List<IDictionary<string,object>>();
                var observed=new System.Threading.ManualResetEventSlim(false);
                var p=new DualNetworkWindowsPlatform(delegate(string s,int timeout){return new DualCommandResult{Output="private malformed body"};},delegate{return true;},delegate{return DateTime.UtcNow;},"fixture",
                    delegate(IDictionary<string,object> e){events.Add(e);observed.Set();});
                Throws(delegate{p.Read(Nrpt());});Assert(observed.Wait(2000)&&events.Count==1&&(int)events[0]["command_response_error_count"]==1,"invalid response counted successful");
                Assert(!new JavaScriptSerializer().Serialize(events).Contains("private"),"raw command output retained");
                observed.Dispose();
            });
            Test("blocking diagnostic sink never blocks platform and has one bounded publish slot", delegate
            {
                using(var entered=new System.Threading.ManualResetEventSlim(false))
                using(var release=new System.Threading.ManualResetEventSlim(false))
                using(var done=new System.Threading.ManualResetEventSlim(false))
                {
                    int calls=0;
                    var publisher=new DualTimingPublisher(delegate(IDictionary<string,object> e)
                    {System.Threading.Interlocked.Increment(ref calls);entered.Set();release.Wait();done.Set();});
                    try
                    {
                        publisher.Post(new Dictionary<string,object>());Assert(entered.Wait(2000),"fixture sink did not start");
                        var timer=System.Diagnostics.Stopwatch.StartNew();
                        for(int i=0;i<1000;i++)publisher.Post(new Dictionary<string,object>());
                        Assert(timer.ElapsedMilliseconds<1000&&calls==1,"blocked sink queued unbounded work or blocked caller");
                    }
                    finally{release.Set();Assert(done.Wait(2000),"fixture sink did not drain");}
                }
            });
            Test("platform command returns while its diagnostic writer is blocked", delegate
            {
                using(var entered=new System.Threading.ManualResetEventSlim(false))
                using(var release=new System.Threading.ManualResetEventSlim(false))
                using(var done=new System.Threading.ManualResetEventSlim(false))
                {
                    var p=new DualNetworkWindowsPlatform(delegate(string s,int timeout){return new DualCommandResult{ExitCode=1};},delegate{return true;},delegate{return DateTime.UtcNow;},"fixture",
                        delegate(IDictionary<string,object> e){entered.Set();release.Wait();done.Set();});
                    try
                    {
                        var first=System.Threading.Tasks.Task.Factory.StartNew(delegate{Throws(delegate{p.Read(Nrpt());});});
                        Assert(first.Wait(2000)&&entered.Wait(2000),"diagnostics blocked command completion");
                        var next=System.Threading.Tasks.Task.Factory.StartNew(delegate{Throws(delegate{p.Read(Nrpt());});});
                        Assert(next.Wait(2000),"platform lock stuck behind logger");
                    }
                    finally{release.Set();Assert(done.Wait(2000),"fixture sink did not drain");}
                }
            });
            Test("missing or duplicate completion marker rejected", delegate
            { Fake f=new Fake();f.Results.Enqueue(new DualCommandResult{Output="{}"});Throws(delegate{f.Platform.Capture();});f.Results.Enqueue(new DualCommandResult{Output="DUAL_JSON:{}\nDUAL_JSON:{}"});Throws(delegate{f.Platform.Capture();}); });
            Test("administrator failure performs no command or escalation", delegate
            { Fake f=new Fake();f.Admin=false;Throws(delegate{f.Platform.Write(Metric(),"automatic=0;metric=5");});Throws(delegate{f.Platform.Remove(Nrpt());});Assert(f.Commands.Count==0,"non-admin executed mutation"); });
            Test("resource writes need a prior observed read", delegate
            { Fake f=new Fake();f.Capture();int n=f.Commands.Count;Throws(delegate{f.Platform.Write(Metric(),"automatic=0;metric=5");});Assert(f.Commands.Count==n,"unobserved write executed"); });
            Test("metric write preserves automatic flag and compare-before-write", delegate
            { Fake f=new Fake();f.Capture();f.Results.Enqueue(Value("automatic=1;metric=55"));Assert(f.Platform.Read(Metric())=="automatic=1;metric=55","read metric lost");f.Results.Enqueue(Value("automatic=0;metric=5"));f.Platform.Write(Metric(),"automatic=0;metric=5");string s=f.Commands.Last();Assert(s.Contains("metric_concurrent_change")&&s.Contains("-AutomaticMetric Disabled")&&s.Contains("-PolicyStore ActiveStore")&&s.Contains("$ix=10"),"missing atomic identity or value guards"); });
            Test("metric restore uses original automatic setting", delegate
            { Fake f=new Fake();f.Capture();f.Results.Enqueue(Value("automatic=0;metric=5"));f.Platform.Read(Metric());f.Results.Enqueue(Value("automatic=1;metric=55"));f.Platform.Write(Metric(),"automatic=1;metric=55");string s=f.Commands.Last();Assert(s.Contains("-AutomaticMetric Enabled")&&!s.Contains("-InterfaceMetric"),"automatic restoration must not also set a manual metric"); });
            Test("both incident automatic baselines restore policy without old numeric metric", delegate
            {
                foreach (string baseline in new[] { "automatic=1;metric=5", "automatic=1;metric=35" })
                {
                    Fake f=new Fake();f.Capture();f.Results.Enqueue(Value("automatic=0;metric=55"));f.Platform.Read(Metric());
                    f.Results.Enqueue(Value("automatic=1;metric=65"));f.Platform.Write(Metric(),baseline);
                    string s=f.Commands.Last();
                    Assert(s.Contains("Set-NetIPInterface -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore ActiveStore -AutomaticMetric Enabled -ErrorAction Stop")&&!s.Contains("-InterfaceMetric"),"conflicting automatic/manual parameters generated");
                    Assert(s.Contains("metric_concurrent_change")&&s.Contains("$v=Read-Current"),"automatic restore skipped concurrency or readback guards");
                }
            });
            Test("manual baseline restoration still sets disabled and exact metric", delegate
            {
                Fake f=new Fake();f.Capture();f.Results.Enqueue(Value("automatic=0;metric=5"));f.Platform.Read(Metric());
                f.Results.Enqueue(Value("automatic=0;metric=35"));f.Platform.Write(Metric(),"automatic=0;metric=35");
                string s=f.Commands.Last();
                Assert(s.Contains("-AutomaticMetric Disabled -InterfaceMetric 35 -ErrorAction Stop")&&!s.Contains("-AutomaticMetric Enabled"),"manual restoration lost its exact policy/value");
            });
            Test("automatic metric restore accepts legitimate recomputation", delegate
            { Fake f=new Fake();f.Capture();f.Results.Enqueue(Value("automatic=0;metric=5"));f.Platform.Read(Metric());f.Results.Enqueue(Value("automatic=1;metric=65"));f.Platform.Write(Metric(),"automatic=1;metric=55");Assert(f.Commands.Last().Contains("^automatic=1;metric="),"CAS automatic semantics not preserved"); });
            Test("metric restore and preparation do not require connected IP", delegate
            { Fake f=new Fake();DualCommandResult capture=CaptureJson(10,"",false,false);capture.Output=capture.Output.Replace("\"IsUp\":true","\"IsUp\":false");f.Results.Enqueue(capture);f.Platform.Capture();f.Results.Enqueue(Value("automatic=0;metric=5"));f.Platform.Read(Metric());f.Results.Enqueue(Value("automatic=1;metric=55"));f.Platform.Write(Metric(),"automatic=1;metric=55");string s=f.Commands.Last();Assert(!s.Contains("Get-NetIPAddress")&&!s.Contains("interface_disconnected")&&s.Contains("physical_identity_unverified"),"metric restore still depends on connection"); });
            Test("post-crash resource read bootstraps bindings with read-only capture", delegate
            { Fake f=new Fake();f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));f.Results.Enqueue(Value("automatic=0;metric=5"));Assert(f.Platform.Read(Metric())=="automatic=0;metric=5"&&f.Commands.Count==2,"cold cleanup did not load identity");Assert(!f.Commands[0].Contains("Set-Net"),"cleanup bootstrap mutated network"); });
            Test("metric cannot be removed", delegate { Fake f=new Fake();Throws(delegate{f.Platform.Remove(Metric());});Assert(f.Commands.Count==0,"metric removal executed"); });
            Test("write readback mismatch fails closed", delegate
            { Fake f=new Fake();f.Capture();f.Results.Enqueue(Value("automatic=1;metric=55"));f.Platform.Read(Metric());f.Results.Enqueue(Value("automatic=0;metric=9"));Throws(delegate{f.Platform.Write(Metric(),"automatic=0;metric=5");}); });
            Test("route add uses exact tuple and never overwrites raced route", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");f.Results.Enqueue(Value(null));f.Platform.Read(r);f.Results.Enqueue(Value("metric=1"));f.Platform.Write(r,"metric=1");string s=f.Commands.Last();Assert(s.Contains("existing_route_not_owned")&&s.Contains("-NextHop $next")&&s.Contains("-DestinationPrefix $destination")&&s.Contains("interface_identity_changed")&&s.Contains("interface_address_changed"),"incomplete route safety"); });
            Test("route writes recheck current gateway and full DNS set", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");f.Results.Enqueue(Value(null));f.Platform.Read(r);string s=f.Platform.BuildResourceScript(r,"write","metric=1");scripts.Add(s);Assert(s.Contains("interface_gateway_changed")&&s.Contains("interface_dns_changed")&&s.Contains("Sort-Object -Unique")&&s.Contains("Get-DnsClientServerAddress -InterfaceIndex $ix"),"write uses stale gateway/DNS"); });
            Test("existing routes can be observed but not claimed", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");f.Results.Enqueue(Value("metric=99"));Assert(f.Platform.Read(r)=="metric=99","route metric lost");int n=f.Commands.Count;Throws(delegate{f.Platform.Write(r,"metric=1");});Assert(f.Commands.Count==n,"existing route overwritten"); });
            Test("route reads and writes reject a competing exact destination", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");f.Results.Enqueue(Value(null));f.Platform.Read(r);string read=f.Commands.Last();Assert(read.Contains("conflicting_destination_route")&&read.Contains("$_.InterfaceIndex -ne $ix -or $_.NextHop -ne $next"),"other paths were ignored");string write=f.Platform.BuildResourceScript(r,"write","metric=1");scripts.Add(write);Assert(write.Contains("conflicting_destination_route"),"write race missed competing path"); });
            Test("cleanup observation accepts only routes and never touches other resources", delegate
            {
                Fake f=new Fake();Throws(delegate{f.Platform.ReadForCleanup(Metric());});Throws(delegate{f.Platform.ReadForCleanup(Nrpt());});
                Assert(f.Commands.Count==0,"cleanup observation widened to unrelated resources");
            });
            Test("cleanup route read preserves identity exact-tuple and duplicate guards without foreign-route takeover", delegate
            {
                Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");
                f.Results.Enqueue(Value("metric=1"));Assert(f.Platform.ReadForCleanup(r)=="metric=1","cleanup value lost");
                string s=f.Commands.Last();
                Assert(s.Contains("interface_identity_changed")&&s.Contains("physical_identity_unverified")&&s.Contains("ambiguous_exact_route"),"cleanup identity/ambiguity guard weakened");
                Assert(s.Contains("$_.DestinationPrefix -eq $destination")&&s.Contains("$_.InterfaceIndex -eq $ix -and $_.NextHop -eq $next")&&s.Contains("Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop"),"cleanup did not pin exact tuple");
                Assert(!s.Contains("conflicting_destination_route")&&!s.Contains("New-NetRoute")&&!s.Contains("Remove-NetRoute")&&!s.Contains("Set-Net"),"cleanup read mutated or rejected unrelated route");
                f.Results.Enqueue(Value(null));f.Platform.Remove(r);string remove=f.Commands.Last();
                Assert(remove.Contains("route_concurrent_change")&&remove.Contains("$r[0] | Remove-NetRoute")&&remove.Contains("'metric=1'"),"remove lost observed metric or exact object");
                f.Results.Enqueue(Value(null));Assert(f.Platform.ReadForCleanup(r)==null,"post-cleanup absence was not read back");
                f.Results.Enqueue(Value(null));f.Platform.Read(r);Assert(f.Commands.Last().Contains("conflicting_destination_route"),"cleanup leaked relaxation into normal read");
            });
            Test("cleanup observation cannot relax a subsequent write", delegate
            {
                Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");f.Results.Enqueue(Value(null));f.Platform.ReadForCleanup(r);
                string write=f.Platform.BuildResourceScript(r,"write","metric=1");scripts.Add(write);
                Assert(write.Contains("conflicting_destination_route")&&write.Contains("existing_route_not_owned")&&write.Contains("interface_address_changed"),"cleanup authorized conflicting mutation");
            });
            Test("cold cleanup route read captures physical binding without network mutation", delegate
            {
                Fake f=new Fake();f.Results.Enqueue(CaptureJson(10,"192.0.2.20",false,false));f.Results.Enqueue(Value(null));
                Assert(f.Platform.ReadForCleanup(Route("192.0.2.1","10.20.0.50/32"))==null&&f.Commands.Count==2,"cold cleanup did not bind identity");
                Assert(!f.Commands.Any(s=>s.Contains("New-NetRoute")||s.Contains("Remove-NetRoute")||s.Contains("Set-NetIPInterface")),"cold cleanup mutated network");
            });
            Test("malformed value envelope is never treated as absence", delegate
            { Fake f=new Fake();f.Results.Enqueue(new DualCommandResult{Output="DUAL_JSON:{}"});Throws(delegate{f.Platform.Read(Nrpt());}); });
            Test("route removal binds exact tuple and observed metric", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Route("192.0.2.1","10.20.0.50/32");f.Results.Enqueue(Value("metric=1"));f.Platform.Read(r);f.Results.Enqueue(Value(null));f.Platform.Remove(r);string s=f.Commands.Last();Assert(s.Contains("route_concurrent_change")&&s.Contains("$r[0] | Remove-NetRoute")&&!s.Contains("0.0.0.0/0"),"broad route removal"); });
            Test("on-link route accepted only wholly inside confirmed subnet", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Route("0.0.0.0","192.0.2.53/32");f.Results.Enqueue(Value(null));f.Platform.Read(r);f.Results.Enqueue(Value("metric=1"));f.Platform.Write(r,"metric=1");DualResource bad=Route("0.0.0.0","10.20.0.0/24");Throws(delegate{f.Platform.BuildResourceScript(bad,"write","metric=1");}); });
            Test("default route, fake-IP and command injection rejected before runner", delegate
            { Fake f=new Fake();foreach(DualResource r in new[]{Route("192.0.2.1","0.0.0.0/0"),Route("192.0.2.1","198.18.0.0/15"),Route("x';Stop-Process x;#","10.20.0.50/32"),new DualResource{Kind=DualResourceKind.Metric4,InterfaceId="1;evil"}})Throws(delegate{f.Platform.Read(r);});Assert(f.Commands.Count==0,"invalid input reached runner"); });
            Test("NRPT owner must be session-specific and namespace bounded", delegate
            { Fake f=new Fake();DualResource r=Nrpt();r.Owner="FastLinkDirectTool.DualNetwork";Throws(delegate{f.Platform.Read(r);});r=Nrpt();r.Namespace="*';evil";Throws(delegate{f.Platform.Read(r);});Assert(f.Commands.Count==0,"invalid NRPT input reached runner"); });
            Test("NRPT add uses only loopback and exact session marker", delegate
            { Fake f=new Fake();f.Capture();DualResource r=Nrpt();f.Results.Enqueue(Value(null));f.Platform.Read(r);f.Results.Enqueue(Value("server=127.0.0.1;owner="+Owner));f.Platform.Write(r,"server=127.0.0.1;owner="+Owner);string s=f.Commands.Last();Assert(s.Contains("-NameServers '127.0.0.1'")&&s.Contains("-Comment $owner")&&s.Contains("existing_nrpt_not_claimed")&&s.Contains("interface_identity_changed"),"unsafe NRPT add"); });
            Test("NRPT write validates gateway and DNS of both roles", delegate
            { Fake f=new Fake();f.Capture();f.Results.Enqueue(Value(null));f.Platform.Read(Nrpt());string s=f.Platform.BuildResourceScript(Nrpt(),"write","server=127.0.0.1;owner="+Owner);scripts.Add(s);Assert(s.Split(new[]{"interface_dns_changed"},StringSplitOptions.None).Length==3&&s.Split(new[]{"interface_gateway_changed"},StringSplitOptions.None).Length==3,"both network roles not rechecked"); });
            Test("foreign NRPT remains observed not claimed", delegate
            { Fake f=new Fake();f.Results.Enqueue(Value("server=192.0.2.53;owner=corporate-policy"));Assert(f.Platform.Read(Nrpt())!=null,"foreign NRPT treated absent");int n=f.Commands.Count;Throws(delegate{f.Platform.Write(Nrpt(),"server=127.0.0.1;owner="+Owner);});Assert(f.Commands.Count==n,"foreign NRPT claimed"); });
            Test("NRPT cleanup precedes need for any connected interface", delegate
            { Fake f=new Fake();f.Results.Enqueue(Value("server=127.0.0.1;owner="+Owner));f.Platform.Read(Nrpt());f.Results.Enqueue(Value(null));f.Platform.Remove(Nrpt());string s=f.Commands.Last();Assert(!s.Contains("Get-NetAdapter")&&s.Contains("nrpt_ownership_conflict")&&s.Contains("-Name $r[0].Name"),"cleanup depends on live adapter or deletes broadly"); });
            Test("remove nonempty readback fails", delegate
            { Fake f=new Fake();f.Results.Enqueue(Value("server=127.0.0.1;owner="+Owner));f.Platform.Read(Nrpt());f.Results.Enqueue(Value("server=127.0.0.1;owner="+Owner));Throws(delegate{f.Platform.Remove(Nrpt());}); });
        }

        private static DualJournalDocument Document()
        { return new DualJournalDocument {Scope="fake-machine-user|mode|roles",Owner=Owner,Generation=1,Phase="Applying",Entries=new List<DualJournalEntry>{new DualJournalEntry{Resource=Nrpt(),Before=null,After="server=127.0.0.1;owner="+Owner,Applied=false}}}; }

        private static void JournalTests()
        {
            string configured=Environment.GetEnvironmentVariable("DUAL_JOURNAL_TEST_ROOT");
            string parent=Path.GetFullPath(string.IsNullOrWhiteSpace(configured)?Path.GetTempPath():configured).TrimEnd(Path.DirectorySeparatorChar);
            string directory=Path.Combine(parent,"DualNetworkWindowsTests-"+Guid.NewGuid().ToString("N"));
            string path=Path.Combine(directory,"dual-session.json");
            try
            {
                Test("journal construction and missing load do not create directory",delegate {DualFileJournal j=new DualFileJournal(path);Assert(j.Load()==null&&!Directory.Exists(directory),"missing journal was written");});
                Test("journal refuses other filenames and relative paths",delegate{Throws(delegate{new DualFileJournal("dual-session.json");});Throws(delegate{new DualFileJournal(Path.Combine(directory,"config.json"));});});
                Test("journal atomically saves prewrite and replacement states",delegate{DualFileJournal j=new DualFileJournal(path);DualJournalDocument d=Document();j.Save(d);Assert(!j.Load().Entries[0].Applied,"prewrite marker lost");d.Entries[0].Applied=true;d.Phase="Active";j.Save(d);Assert(j.Load().Phase=="Active"&&Directory.GetFiles(directory).Length==1,"replace or cleanup incomplete");});
                Test("conditional writer and delete reject stale same-generation edits",delegate {
                    var original=new DualFileJournal(path); var other=new DualFileJournal(path);
                    DualJournalDocument d=original.Load(); string expected=DualJournalFingerprint.Compute(d);
                    DualJournalDocument edit=other.Load(); edit.Phase="OtherWriter";
                    other.SaveIfUnchanged(edit,expected);
                    Throws(delegate{ original.SaveIfUnchanged(d,expected); });
                    Throws(delegate{ original.DeleteIfUnchanged(expected); });
                    Throws(delegate{ original.SaveIfUnchanged(d,null); });
                    Assert(original.Load().Phase=="OtherWriter","changed record overwritten");
                    original.SaveIfUnchanged(d,DualJournalFingerprint.Compute(edit));
                    Assert(original.Load().Phase==d.Phase,"fresh state not accepted");
                });
                Test("conditional writer protects intervening bytes and avoids resurrecting removed files",delegate {
                    var j=new DualFileJournal(path); DualJournalDocument d=j.Load();
                    string fp=DualJournalFingerprint.Compute(d);
                    j.SaveIfUnchanged(d,fp);
                    File.AppendAllText(path," ");
                    Throws(delegate { j.SaveIfUnchanged(d,fp); });
                    Throws(delegate { j.DeleteIfUnchanged(fp); });
                    Assert(File.ReadAllText(path).EndsWith(" "),"external bytes lost");
                    var verified=new DualFileJournal(path);
                    verified.DeleteIfUnchanged(fp);
                    Throws(delegate { verified.SaveIfUnchanged(d,fp); });
                    Assert(!File.Exists(path),"missing file resurrected");
                    verified.SaveIfUnchanged(d,null);
                });
                Test("fresh recovery reader protects unmodelled fields added after the first load",delegate {
                    var reader=new DualFileJournal(path);
                    DualJournalDocument d=reader.Load(); string fp=DualJournalFingerprint.Compute(d);
                    string original=File.ReadAllText(path);
                    string changed=original.Insert(original.IndexOf('{')+1,"\"FutureField\":true,");
                    File.WriteAllText(path,changed);
                    Assert(DualJournalFingerprint.Compute(reader.Load())==fp,"fixture changed known fields");
                    Throws(delegate {reader.SaveIfUnchanged(d,fp);});
                    Throws(delegate {reader.DeleteIfUnchanged(fp);});
                    Assert(File.ReadAllText(path)==changed,"external field lost");
                    File.WriteAllText(path,original);
                });
                Test("locked journal delete leaves original intact and permits explicit retry",delegate {
                    var j=new DualFileJournal(path); DualJournalDocument d=j.Load();
                    string fp=DualJournalFingerprint.Compute(d);
                    using(var held=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                        Throws(delegate {j.DeleteIfUnchanged(fp);});
                    Assert(File.Exists(path),"file deleted without lock");
                    j.DeleteIfUnchanged(fp);
                    Assert(!File.Exists(path),"explicit retry did not remove verified journal");
                    j.SaveIfUnchanged(d,null);
                });
                Test("concurrent journal writer cannot be bypassed and lock is not stolen",delegate {
                    var j=new DualFileJournal(path); DualJournalDocument d=j.Load();
                    string fp=DualJournalFingerprint.Compute(d), held=path+".write.lock";
                    using(var guard=new FileStream(held,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,1,FileOptions.DeleteOnClose)){
                        Throws(delegate{ j.DeleteIfUnchanged(fp); });
                        Throws(delegate{ j.SaveIfUnchanged(d,fp); });
                        Assert(File.Exists(held) && File.Exists(path),"foreign lock removed");
                    }
                    j.SaveIfUnchanged(d,fp);
                    Assert(Directory.GetFiles(directory).Length==1,"leftover writer lock or temporary file");
                });
                Test("journal cannot overwrite foreign session or scope",delegate{DualFileJournal j=new DualFileJournal(path);DualJournalDocument d=Document();d.Scope="another-user";Throws(delegate{j.Save(d);});Assert(j.Load().Scope==Document().Scope,"foreign scope overwritten");});
                Test("journal delete validates then removes only owned filename",delegate{DualFileJournal j=new DualFileJournal(path);j.Delete();Assert(j.Load()==null,"journal remains");});
                Test("corrupt journal is retained and never silently defaults",delegate{File.WriteAllText(path,"{broken");DualFileJournal j=new DualFileJournal(path);Throws(delegate{j.Load();});Throws(delegate{j.Save(Document());});Throws(delegate{j.Delete();});Assert(File.ReadAllText(path)=="{broken","corrupt ownership destroyed");});
            }
            finally
            {
                string resolved=Path.GetFullPath(directory);
                if(Path.GetDirectoryName(resolved)!=parent||!Path.GetFileName(resolved).StartsWith("DualNetworkWindowsTests-",StringComparison.Ordinal))throw new Exception("unsafe test cleanup path");
                if(Directory.Exists(resolved))Directory.Delete(resolved,true);
            }
        }

        // Every network-named command used by a generated resource script is
        // shadowed by an in-memory function. This exercises the real PowerShell
        // language/worker path without importing or invoking network cmdlets.
        private static string MockRouteEnvironment(bool ownRoute)
        {
            return @"
$mockState=@{Removed=0;Routes=@()};
" + (ownRoute ? "$mockState.Routes+=@([pscustomobject]@{InterfaceIndex=10;DestinationPrefix='10.20.0.50/32';NextHop='192.0.2.1';RouteMetric=1});\n" : "") + @"
$mockState.Routes+=@([pscustomobject]@{InterfaceIndex=30;DestinationPrefix='10.20.0.50/32';NextHop='198.51.100.1';RouteMetric=42});
$mockState.Routes+=@([pscustomobject]@{InterfaceIndex=10;DestinationPrefix='0.0.0.0/0';NextHop='192.0.2.1';RouteMetric=5});
function Get-NetAdapter {[CmdletBinding()]param([switch]$Physical) [pscustomobject]@{InterfaceGuid=[guid]'11111111-1111-1111-1111-111111111111';ifIndex=10;Status='Up'}}
function Get-CimInstance {[CmdletBinding()]param($ClassName,$Filter) [pscustomobject]@{GUID='{11111111-1111-1111-1111-111111111111}';InterfaceIndex=10}}
function Get-NetRoute {[CmdletBinding()]param($AddressFamily,$InterfaceIndex,$PolicyStore) if($PSBoundParameters.ContainsKey('InterfaceIndex')){@($mockState.Routes|Where-Object InterfaceIndex -eq $InterfaceIndex)}else{@($mockState.Routes)}}
function Get-NetIPAddress {[CmdletBinding()]param($InterfaceIndex,$AddressFamily,$PolicyStore) [pscustomobject]@{IPAddress='192.0.2.20';PrefixLength=24;AddressState='Preferred'}}
function Get-DnsClientServerAddress {[CmdletBinding()]param($InterfaceIndex,$AddressFamily) [pscustomobject]@{ServerAddresses=@('192.0.2.53')}}
function Remove-NetRoute {[CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$InputObject,[switch]$Confirm) process {
 if($InputObject.InterfaceIndex -ne 10 -or $InputObject.DestinationPrefix -cne '10.20.0.50/32' -or $InputObject.NextHop -cne '192.0.2.1'){throw 'mock_unowned_remove'};
 $mockState.Removed++;$mockState.Routes=@($mockState.Routes|Where-Object {-not($_.InterfaceIndex -eq $InputObject.InterfaceIndex -and $_.DestinationPrefix -ceq $InputObject.DestinationPrefix -and $_.NextHop -ceq $InputObject.NextHop)})
}}
function New-NetRoute {throw 'mock_unexpected_write'}
function Set-NetIPInterface {throw 'mock_unexpected_metric'}
";
        }

        private static string MockBatchEnvironment()
        {
            // No Windows network cmdlet can be reached by these generated scripts.
            return MockRouteEnvironment(true) + @"
$mockState.Routes=@($mockState.Routes | Where-Object InterfaceIndex -ne 30);
$mockState.Routes+=@([pscustomobject]@{InterfaceIndex=20;DestinationPrefix='0.0.0.0/0';NextHop='198.51.100.1';RouteMetric=5});
$mockState.Rules=@();
function Get-NetAdapter {[CmdletBinding()]param([switch]$Physical)
 [pscustomobject]@{InterfaceGuid=[guid]'11111111-1111-1111-1111-111111111111';ifIndex=10;Status='Up'}
 [pscustomobject]@{InterfaceGuid=[guid]'22222222-2222-2222-2222-222222222222';ifIndex=20;Status='Up'}}
function Get-CimInstance {[CmdletBinding()]param($ClassName,$Filter)
 [pscustomobject]@{GUID='{11111111-1111-1111-1111-111111111111}';InterfaceIndex=10}
 [pscustomobject]@{GUID='{22222222-2222-2222-2222-222222222222}';InterfaceIndex=20}}
function Get-NetRoute {[CmdletBinding()]param($AddressFamily,$InterfaceIndex,$PolicyStore,$DestinationPrefix)
 foreach($row in $mockState.Routes){
  if($InterfaceIndex -and $row.InterfaceIndex -ne $InterfaceIndex){continue}
  if($DestinationPrefix -and $row.DestinationPrefix -ne $DestinationPrefix){continue}
  $row
 }}
function Get-NetIPAddress {[CmdletBinding()]param($InterfaceIndex,$AddressFamily,$PolicyStore)
 $ip=if($InterfaceIndex -eq 10){'192.0.2.20'}else{'198.51.100.20'}
 [pscustomobject]@{IPAddress=$ip;PrefixLength=24;AddressState='Preferred'}}
function Get-DnsClientServerAddress {[CmdletBinding()]param($InterfaceIndex,$AddressFamily)
 $dns=if($InterfaceIndex -eq 10){'192.0.2.53'}else{'203.0.113.53'}
 [pscustomobject]@{ServerAddresses=@($dns)}}
function New-NetRoute {[CmdletBinding()]param($AddressFamily,$InterfaceIndex,$DestinationPrefix,$NextHop,$RouteMetric,$PolicyStore)
 $mockState.Routes+=@([pscustomobject]@{InterfaceIndex=$InterfaceIndex;DestinationPrefix=$DestinationPrefix;NextHop=$NextHop;RouteMetric=$RouteMetric})
}
function Get-DnsClientNrptRule {[CmdletBinding()]param($Name)
 foreach($row in $mockState.Rules){if(-not $Name -or $row.Name -ceq $Name){$row}}
}
function Add-DnsClientNrptRule {[CmdletBinding()]param($Namespace,$NameServers,$Comment,$DisplayName)
 $mockState.Rules+=@([pscustomobject]@{Name='mock';Namespace=@($Namespace);NameServers=@($NameServers);Comment=$Comment;DisplayName=$DisplayName})
}
function Remove-DnsClientNrptRule {[CmdletBinding()]param($Name,[switch]$Force)
 if($Name -cne 'mock'){throw 'mock_foreign_delete'}
 $mockState.Rules=@()
}
";
        }

        private static string MockArchiveEnvironment()
        {
            return MockBatchEnvironment()+@"
$mockState.Routes=@($mockState.Routes | Where-Object DestinationPrefix -eq '0.0.0.0/0')
$mockState.Persistent=@()
$mockState.Effective=@()
function Get-NetRoute {[CmdletBinding()]param($AddressFamily,$InterfaceIndex,$PolicyStore,$DestinationPrefix)
 if($PolicyStore -eq 'ActiveStore'){$mockState.Routes}
 elseif($PolicyStore -eq 'PersistentStore'){$mockState.Persistent}
 else{throw 'mock_invalid_store'}
}
function Get-DnsClientNrptPolicy {[CmdletBinding()]param([switch]$Effective)
 if(-not $Effective){throw 'mock_effective_required'}
 $mockState.Effective
}
";
        }

        private static void WorkerTests()
        {
            Test("active DNS policy proof uses one snapshot and returns no domain list", delegate
            {
                string script = DualNetworkWindowsPlatform.BuildCaptureScript(new[]{Owner});
                int first = script.IndexOf("$captureStage='dns_policy';",StringComparison.Ordinal);
                int end = script.IndexOf("$captureStage='encode';",first,StringComparison.Ordinal);
                string read = script.Substring(first,end-first);
                Assert(!read.Contains("Get-Dns") && !read.Contains("Add-Dns") && !read.Contains("Remove-Dns") &&
                    script.Contains("PolicyProof=$policyProof"), "extra policy read or write");
                string fixture = "$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0;$owned=@('"+Owner+"');"+
                    "$nrpt=@(1..86|ForEach-Object {[pscustomobject]@{Namespace=@('item'+[string]$_+'.test');NameServers=@('127.0.0.1');Comment=$owned[0]}});"+
                    "$effective=@($nrpt|ForEach-Object {[pscustomobject]@{Namespace=@(([string]$_.Namespace).ToUpperInvariant());NameServers='127.0.0.1';DirectAccessEnabled=$false}});";
                var expected = DualNetworkRuntime.PolicyProof(Owner, Enumerable.Range(1,86).Select(i=>"item"+i+".test"));
                string[] cases = { "", "$effective=$effective[85..0];", "$nrpt=@();$effective=@();",
                    "$effective=$effective[1..85];", "$nrpt=$nrpt[1..85];$effective=$effective[1..85];",
                    "$effective[0]=$effective[1];", "$nrpt[0]=$nrpt[1];", "$nrpt[0].Comment='other';",
                    "$nrpt[0].NameServers=@('127.0.0.1','192.0.2.53');", "$effective[0].DirectAccessEnabled=$true;",
                    "$effective[0].NameServers='192.0.2.53';", "$effective[0].Namespace=@('other.test');",
                    "$nrpt[0].Namespace=@('other.test');$effective[0].Namespace=@('other.test');" };
                using (var worker = new DualPowerShellWorker())
                {
                    for (int i=0; i<cases.Length; i++)
                    {
                        var result = worker.Execute(fixture+cases[i]+read+"Write-Output ('DUAL_JSON:'+(@{Value=('proof:'+$policyProof+';foreign='+[int]$foreign)}|ConvertTo-Json -Compress));",10000);
                        Assert(result.ExitCode == 0 && !result.TimedOut && !result.Output.Contains(".test") &&
                            result.Output.Contains("proof:") && result.Output.Contains(expected)==(i<2), "policy case "+i+" "+result.ErrorCode);
                        Assert(result.Output.Contains("foreign=1")== (i>=6 && i<=11), "foreign guard changed "+i);
                        if (i==2) Assert(result.Output.Contains("proof:empty;"), "empty result ambiguous");
                    }
                }
            });
            Test("mocked batch borrows exact gateway creates on-link and rejects metric hop and competing path", delegate
            {
                Fake f=new Fake();f.Capture();string script=f.Platform.DebugBuildRouteBatchScript(BatchRoutes());
                using (var worker = new DualPowerShellWorker())
                {
                    DualCommandResult ok=worker.Execute(MockBatchEnvironment()+script,10000);
                    Assert(ok.ExitCode==0 && ok.Output.Contains("\"Value\":\"BC\""),"batch receipt: "+ok.ErrorCode);
                    foreach(string change in new[]{"$mockState.Routes[0].RouteMetric=9;", "$mockState.Routes[0].NextHop='0.0.0.0';",
                        "$mockState.Routes+=@($mockState.Routes[0]);"})
                    {
                        var conflict = worker.Execute(MockBatchEnvironment()+change+"function New-NetRoute {throw 'unexpected_write'};"+script,10000);
                        Assert(conflict.ExitCode==0 && conflict.Output.Contains("no_write:route_batch_conflict"),"batch conflict accepted");
                    }
                }
            });
            Test("archive requires no route to the prefix in either store, including foreign and restored entries", delegate
            {
                Fake f=new Fake(); f.Capture();
                var first=BatchEntry(Route("192.0.2.1","10.20.0.50/32"),true);
                var second=BatchEntry(Route("192.0.2.1","10.20.0.51/32"),true); second.Restored=true;
                f.Results.Enqueue(Value("count=2")); f.Platform.VerifyArchiveAbsenceBatch(new[]{first,second},Owner);
                string script=f.Commands.Last();
                Assert(script.Contains("ActiveStore") && script.Contains("PersistentStore") && script.Contains("Get-NetRoute")
                    && !script.Contains("Remove-") && !script.Contains("New-Net") && !script.Contains("Set-Net"),"unsafe archive route script");
                using(var worker=new DualPowerShellWorker())
                {
                    string mock=MockArchiveEnvironment();
                    var absent=worker.Execute(mock+script,10000);
                    Assert(absent.ExitCode==0 && absent.Output.Contains("count=2"),"absent route rejected: "+absent.ErrorCode);
                    foreach(string change in new[]{
                        "$mockState.Routes+=@([pscustomobject]@{InterfaceIndex=10;DestinationPrefix='10.20.0.50/32';NextHop='192.0.2.1';RouteMetric=1});",
                        "$mockState.Routes+=@([pscustomobject]@{InterfaceIndex=30;DestinationPrefix='10.20.0.51/32';NextHop='198.51.100.1';RouteMetric=42});",
                        "$mockState.Persistent=@([pscustomobject]@{InterfaceIndex=10;DestinationPrefix='10.20.0.51/32';NextHop='192.0.2.1';RouteMetric=1});",
                        "function Get-NetRoute {[CmdletBinding()]param($AddressFamily,$PolicyStore) if($PolicyStore -eq 'PersistentStore'){throw 'mock_failed_read'}};"})
                        Assert(worker.Execute(mock+change+script,10000).ExitCode!=0,"present or unreadable route treated as absent");
                }
            });
            Test("DNS release checks both complete stores without removing or adopting a dependency", delegate
            {
                Fake f = new Fake();
                f.Results.Enqueue(Value("dns_release_clear"));
                f.Platform.VerifyDnsRelease(Owner);
                string script = f.Commands.Single();
                Assert(script.Contains("Get-DnsClientNrptRule -ErrorAction Stop") &&
                    script.Contains("Get-DnsClientNrptPolicy -Effective -ErrorAction Stop"), "missing release store");
                foreach (string bad in new[] { "Remove-", "Add-Dns", "Set-Dns", "Set-Net", "New-Net", "Clear-", "Get-Net" })
                    Assert(script.IndexOf(bad, StringComparison.OrdinalIgnoreCase) < 0, "release has side effects or unrelated reads");
                using (var worker = new DualPowerShellWorker())
                {
                    string mock = MockArchiveEnvironment();
                    string foreign = "$mockState.Rules=@([pscustomobject]@{Comment='foreign';NameServers=@('192.0.2.53','::1')});" +
                        "$mockState.Effective=@([pscustomobject]@{NameServers='203.0.113.1; 127.0.0.10,::1 2001:db8::53'});";
                    foreach (string change in new[] { "", foreign, foreign.Replace("foreign", Owner + "-different"),
                        "$mockState.Effective=@([pscustomobject]@{NameServers=$null});" })
                    {
                        var result = worker.Execute(mock + change + script, 10000);
                        Assert(!result.TimedOut && result.ExitCode == 0 && result.Output.Contains("dns_release_clear"),
                            "unrelated policy blocked release: " + result.ErrorCode);
                    }
                    foreach (string change in new[] {
                        "$mockState.Rules=@([pscustomobject]@{Namespace='renamed.test';Comment='" + Owner.ToLowerInvariant() + "';NameServers='192.0.2.53'});",
                        "$mockState.Rules=@([pscustomobject]@{Comment='edited';DisplayName='" + Owner + "';NameServers='192.0.2.53'});",
                        "$mockState.Rules=@([pscustomobject]@{Comment='foreign';NameServers='127.0.0.1'});",
                        foreign + "$mockState.Rules+=@([pscustomobject]@{Comment=$null;NameServers=@('192.0.2.53','127.0.0.1')});",
                        foreign + "$mockState.Effective+=@([pscustomobject]@{NameServers='127.0.0.1'});",
                        "$mockState.Effective=@([pscustomobject]@{NameServers=@('::1','203.0.113.53;127.0.0.1, 192.0.2.53')});",
                        "$mockState.Effective=@([pscustomobject]@{NameServers='::ffff:127.0.0.1'});",
                        "$mockState.Effective=@([pscustomobject]@{NameServers='unknown'});",
                        "$mockState.Rules=@([pscustomobject]@{Comment='foreign'});",
                        "$mockState.Effective=@([pscustomobject]@{Namespace='missing.test'});",
                        "function Get-DnsClientNrptRule {[CmdletBinding()]param($Name) throw 'mock_local_error'};",
                        "function Get-DnsClientNrptPolicy {[CmdletBinding()]param([switch]$Effective) throw 'mock_effective_error'};" })
                    {
                        var blocked = worker.Execute(mock + change + script, 10000);
                        Assert(!blocked.TimedOut && blocked.ExitCode != 0 && !(blocked.Output ?? "").Contains("dns_release_clear"),
                            "dependency or partial read accepted as clear");
                    }
                    Assert(worker.Execute(mock + foreign + script, 10000).ExitCode == 0, "failure poisoned subsequent read");
                }
            });
            Test("archive checks untracked same-owner DNS even with no journaled names", delegate
            {
                Fake f=new Fake(); f.Capture();
                Throws(delegate { f.Platform.VerifyArchiveOwnerAbsent("foreign"); });
                Assert(f.Commands.Count==1, "invalid owner reached worker");
                f.Results.Enqueue(Value("count=0")); f.Platform.VerifyArchiveOwnerAbsent(Owner);
                string script=f.Commands.Last();
                Assert(!script.Contains("Remove-") && !script.Contains("Add-Dns") && !script.Contains("Set-Dns"), "unexpected mutation");
                using(var worker=new DualPowerShellWorker())
                {
                    string mock=MockArchiveEnvironment();
                    string extra="$mockState.Rules=@([pscustomobject]@{Namespace=@('untracked.example.test');Comment='"+Owner+"'});";
                    Assert(worker.Execute(mock+script,10000).ExitCode==0, "empty local store rejected");
                    Assert(worker.Execute(mock+extra+script,10000).ExitCode!=0, "untracked owner ignored");
                    Assert(worker.Execute(mock+extra.Replace(Owner,Owner+"-other")+script,10000).ExitCode==0, "foreign owner confused with this owner");
                }
            });
            Test("archive requires both local and effective NRPT absence regardless of owner or restored flag", delegate
            {
                Fake f=new Fake(); f.Capture();
                var local=BatchEntry(Nrpt(),true);
                var other=BatchEntry(Nrpt(),true); other.Resource.Namespace="second.example.test"; other.Restored=true;
                f.Results.Enqueue(Value("count=2")); f.Platform.VerifyArchiveAbsenceBatch(new[]{local,other},Owner);
                string script=f.Commands.Last();
                Assert(script.Contains("Get-DnsClientNrptRule") && script.Contains("Get-DnsClientNrptPolicy") && script.Contains("-Effective")
                    && !script.Contains("Remove-") && !script.Contains("Add-Dns") && !script.Contains("Set-Dns"),"unsafe archive DNS script");
                using(var worker=new DualPowerShellWorker())
                {
                    string mock=MockArchiveEnvironment();
                    var absent=worker.Execute(mock+script,10000);
                    Assert(absent.ExitCode==0 && absent.Output.Contains("count=2"),"absent DNS rejected: "+absent.ErrorCode);
                    foreach(string change in new[]{
                        "$mockState.Rules=@([pscustomobject]@{Namespace=@('.corp.example.test');Comment='"+Owner+"';NameServers=@('127.0.0.1')});",
                        "$mockState.Rules=@([pscustomobject]@{Namespace=@('untracked.example.test');Comment='"+Owner+"';NameServers=@('127.0.0.1')});",
                        "$mockState.Rules=@([pscustomobject]@{Namespace=@('other.test','SECOND.EXAMPLE.TEST');Comment='foreign';NameServers=@('192.0.2.53')});",
                        "$mockState.Effective=@([pscustomobject]@{Namespace=@('other.test','SECOND.EXAMPLE.TEST');NameServers=@('192.0.2.53')});",
                        "function Get-DnsClientNrptPolicy {[CmdletBinding()]param([switch]$Effective) throw 'mock_failed_read'};"})
                        Assert(worker.Execute(mock+change+script,10000).ExitCode!=0,"uncertain NRPT treated as absent");
                }
            });
            Test("mocked recovery preflight rejects competing changed or reappearing dependencies and performs no write", delegate
            {
                Fake f=new Fake();f.Capture();var route=BatchEntry(Route("192.0.2.1","10.20.0.50/32"),true);
                f.Results.Enqueue(Value("count=1"));f.Platform.VerifyRecoveryBatch(new[]{route},Owner);string exact=f.Commands.Last();
                route.Restored=true;
                f.Results.Enqueue(Value("count=1"));f.Platform.VerifyRecoveryBatch(new[]{route},Owner);string restored=f.Commands.Last();
                var dns=BatchEntry(Nrpt(),true);dns.Restored=true;
                f.Results.Enqueue(Value("count=1"));f.Platform.VerifyRecoveryBatch(new[]{dns},Owner);string checkDns=f.Commands.Last();
                f.Results.Enqueue(Value("count=1"));f.Platform.WriteNrptBatch(new[]{dns.Resource.Namespace},Owner);string add=f.Commands.Last();
                foreach(string script in new[]{exact,restored,checkDns})
                    Assert(!script.Contains("Remove-") && !script.Contains("Add-Dns") && !script.Contains("New-Net"), "preflight mutated");
                using(var worker=new DualPowerShellWorker())
                {
                    Assert(worker.Execute(MockBatchEnvironment()+exact,10000).ExitCode==0,"owned route rejected");
                    Assert(worker.Execute(MockRouteEnvironment(true)+exact,10000).ExitCode!=0,"foreign competitor ignored");
                    Assert(worker.Execute(MockBatchEnvironment()+restored,10000).ExitCode!=0,"reappearing route accepted");
                    Assert(worker.Execute(MockBatchEnvironment()+checkDns,10000).ExitCode==0,"absent DNS rejected");
                    Assert(worker.Execute(MockBatchEnvironment()+add+"\\n"+checkDns,10000).ExitCode!=0,"reappearing DNS accepted");
                }
            });
            Test("mocked cleanup removes only proven exact route and rejects partial receipt", delegate
            {
                Fake f=new Fake();f.Capture();var entry=BatchEntry(Route("192.0.2.1","10.20.0.50/32"),true);
                f.Results.Enqueue(Value("count=1"));f.Platform.CleanupBatch(new[]{entry},Owner,false);string script=f.Commands.Last();
                entry.Applied=false;f.Results.Enqueue(Value("count=1"));f.Platform.CleanupBatch(new[]{entry},Owner,false);string partial=f.Commands.Last();
                using (var worker = new DualPowerShellWorker())
                {
                    DualCommandResult ok=worker.Execute(MockBatchEnvironment()+script+"\nif($mockState.Removed -ne 1){throw 'missing_remove'}",10000);
                    Assert(ok.ExitCode==0 && ok.Output.Contains("count=1"),"cleanup failed: "+ok.ErrorCode);
                    Assert(worker.Execute(MockBatchEnvironment()+partial,10000).ExitCode!=0,"unconfirmed deletion");
                    Assert(worker.Execute(MockBatchEnvironment()+"$mockState.Routes[0].RouteMetric=7;"+script,10000).ExitCode!=0,"changed route removed");
                }
            });
            Test("mocked NRPT batch install and cleanup require exact single name server and owner", delegate
            {
                Fake f=new Fake();f.Capture();var entry=BatchEntry(Nrpt(),false);
                f.Results.Enqueue(Value("count=1"));f.Platform.WriteNrptBatch(new[]{entry.Resource.Namespace},Owner);string add=f.Commands.Last();
                f.Results.Enqueue(Value("count=1"));f.Platform.CleanupBatch(new[]{entry},Owner,false);string remove=f.Commands.Last();
                using(var worker=new DualPowerShellWorker())
                {
                    DualCommandResult ok=worker.Execute(MockBatchEnvironment()+add+"\n"+remove+"\nif($mockState.Rules.Count -ne 0){throw 'not_removed'}",10000);
                    Assert(ok.ExitCode==0 && ok.Output.Contains("count=1"),"DNS batch failed: "+ok.ErrorCode);
                    foreach(string change in new[]{"$mockState.Rules[0].Comment='foreign';","$mockState.Rules[0].Namespace+=@('foreign.test');",
                        "$mockState.Rules[0].NameServers+=@('192.0.2.53');"})
                        Assert(worker.Execute(MockBatchEnvironment()+add+"\n"+change+remove,10000).ExitCode!=0,"modified namespace removed");
                }
            });
            Test("mocked zero-write DNS marker only precedes mutation and a fresh single route reads back", delegate
            {
                Fake f=new Fake();f.Capture();var entry=BatchEntry(Nrpt(),false);
                f.Results.Enqueue(Value("count=1"));f.Platform.WriteNrptBatch(new[]{entry.Resource.Namespace},Owner);string add=f.Commands.Last();
                var route=Route("192.0.2.1","10.20.0.51/32");
                f.Results.Enqueue(Value(null));f.Platform.Read(route);
                string write=f.Platform.BuildResourceScript(route,"write","metric=1");
                using(var worker=new DualPowerShellWorker())
                {
                    var conflict=worker.Execute(MockBatchEnvironment()+
                        "Add-DnsClientNrptRule -Namespace '.corp.example.test' -Comment 'foreign' -NameServers '192.0.2.53';"+
                        "function Add-DnsClientNrptRule {throw 'unexpected_write'};"+add,10000);
                    Assert(conflict.ExitCode==0 && conflict.Output.Contains("no_write:nrpt_ownership_conflict"),"NRPT conflict not identified");
                    var missing=worker.Execute(MockBatchEnvironment()+
                        "function Add-DnsClientNrptRule {[CmdletBinding()]param($Namespace,$NameServers,$Comment,$DisplayName)};"+add,10000);
                    Assert(missing.ExitCode!=0 && !missing.Output.Contains("no_write:"),"uncertain post-write readback relaxed");
                    var ok=worker.Execute(MockBatchEnvironment()+write,10000);
                    Assert(ok.ExitCode==0 && ok.Output.Contains("metric=1"),"single route did not read back");
                }
            });
            Test("real mocked route scripts reproduce competing-path cleanup failure without relaxing activation", delegate
            {
                Fake f=new Fake();f.Capture();DualResource route=Route("192.0.2.1","10.20.0.50/32");
                f.Results.Enqueue(Value(null));f.Platform.Read(route);string strict=f.Commands.Last();
                f.Results.Enqueue(Value(null));f.Platform.ReadForCleanup(route);string cleanup=f.Commands.Last();
                string write=f.Platform.BuildResourceScript(route,"write","metric=1");
                using(DualPowerShellWorker w=new DualPowerShellWorker())
                {
                    DualCommandResult normal=w.Execute(MockRouteEnvironment(false)+strict,10000);
                    Assert(normal.ExitCode!=0&&normal.Output.Length==0,"normal read accepted a foreign competing route");
                    DualCommandResult absent=w.Execute(MockRouteEnvironment(false)+cleanup,10000);
                    Assert(absent.ExitCode==0&&absent.Output.Contains("\"Value\":null"),"cleanup could not verify owned tuple absent beside foreign route: "+absent.ErrorCode);
                    DualCommandResult add=w.Execute(MockRouteEnvironment(false)+write,10000);
                    Assert(add.ExitCode==0 && add.Output.Contains("no_write:existing_route_not_owned"),"cleanup observation permitted a competing add");
                }
            });
            Test("real mocked cleanup removes only owned tuple and preserves competing route", delegate
            {
                Fake f=new Fake();f.Capture();DualResource route=Route("192.0.2.1","10.20.0.50/32");
                f.Results.Enqueue(Value("metric=1"));f.Platform.ReadForCleanup(route);string cleanup=f.Commands.Last();
                string remove=f.Platform.BuildResourceScript(route,"remove",null);
                string proof="\nif($mockState.Removed -ne 1 -or @($mockState.Routes|Where-Object {$_.InterfaceIndex -eq 30 -and $_.RouteMetric -eq 42}).Count -ne 1 -or @($mockState.Routes|Where-Object DestinationPrefix -eq '0.0.0.0/0').Count -ne 1){throw 'mock_preservation_failed'};Write-Output 'MOCK_ONLY_OWNED_REMOVED';";
                using(DualPowerShellWorker w=new DualPowerShellWorker())
                {
                    DualCommandResult result=w.Execute(MockRouteEnvironment(true)+cleanup+remove+cleanup+proof,10000);
                    Assert(result.ExitCode==0&&result.Output.Contains("MOCK_ONLY_OWNED_REMOVED"),"precise cleanup failed: "+result.ErrorCode);
                }
            });
            Test("real mocked cleanup still rejects missing identity hardware query failures and exact duplicates", delegate
            {
                Fake f=new Fake();f.Capture();DualResource route=Route("192.0.2.1","10.20.0.50/32");
                f.Results.Enqueue(Value("metric=1"));f.Platform.ReadForCleanup(route);string cleanup=f.Commands.Last();
                foreach(string change in new[]{
                    "function Get-NetAdapter {[CmdletBinding()]param([switch]$Physical) @()};\n",
                    "function Get-CimInstance {[CmdletBinding()]param($ClassName,$Filter) @()};\n",
                    "$mockState.Routes+=@($mockState.Routes[0]);\n",
                    "function Get-NetRoute {[CmdletBinding()]param($AddressFamily,$InterfaceIndex,$PolicyStore) throw 'mock_query_failure'};\n"})
                using(DualPowerShellWorker w=new DualPowerShellWorker())
                {
                    DualCommandResult result=w.Execute(MockRouteEnvironment(true)+change+cleanup,10000);
                    Assert(result.ExitCode!=0&&result.Output.Length==0,"uncertain cleanup observation was accepted");
                }
            });
            Test("real mocked cleanup metric race cannot remove a modified tuple", delegate
            {
                Fake f=new Fake();f.Capture();DualResource route=Route("192.0.2.1","10.20.0.50/32");
                f.Results.Enqueue(Value("metric=1"));f.Platform.ReadForCleanup(route);string remove=f.Platform.BuildResourceScript(route,"remove",null);
                using(DualPowerShellWorker w=new DualPowerShellWorker())
                {
                    DualCommandResult result=w.Execute(MockRouteEnvironment(true)+"$mockState.Routes[0].RouteMetric=99;\n"+remove,10000);
                    Assert(result.ExitCode!=0&&result.Output.Length==0,"changed metric route was removed");
                }
            });
            Test("worker creation and invalid inputs do not launch a process", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){Assert(w.StartedProcessCount==0,"eager child");Throws(delegate{w.Execute(new string(' ',65537),1000);});Throws(delegate{w.Execute("1",0);});Assert(w.StartedProcessCount==0,"invalid input spawned worker");} });
            Test("worker reuses one process and preserves Unicode", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){DualCommandResult a=w.Execute("Write-Output (20+22)",10000);DualCommandResult b=w.Execute("Write-Output '中文网卡'",10000);Assert(a.ExitCode==0&&a.Output.Trim()=="42"&&b.Output.Trim()=="中文网卡"&&w.StartedProcessCount==1,"reuse or UTF8 transport failed: "+a.ErrorCode+" / "+b.ErrorCode);} });
            Test("worker request scopes do not retain local variables or functions", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){Assert(w.Execute("$transientValue=17;function Test-Transient {'leak'};Write-Output 1",10000).ExitCode==0,"setup failed");DualCommandResult r=w.Execute("if(Get-Variable transientValue -ErrorAction SilentlyContinue){throw 'variable_leak'};if(Get-Command Test-Transient -ErrorAction SilentlyContinue){throw 'function_leak'};Write-Output 2",10000);Assert(r.ExitCode==0&&r.Output.Trim()=="2","child-scope leak");} });
            Test("worker command errors do not poison next response", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){Assert(w.Execute("throw 'simulated'",10000).ExitCode!=0,"throw accepted");DualCommandResult r=w.Execute("Write-Output 9",10000);Assert(r.ExitCode==0&&r.Output.Trim()=="9"&&w.StartedProcessCount==1,"error poisoned worker");} });
            Test("worker successful empty output still completes", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){DualCommandResult r=w.Execute("$local=1",10000);Assert(r.ExitCode==0&&!r.TimedOut&&r.Output.Length==0,"empty script did not complete");} });
            Test("worker timeout stops only own child and never reuses stale response", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){Assert(w.Execute("Write-Output 'warm'",10000).ExitCode==0,"warmup failed");DualCommandResult timed=w.Execute("Start-Sleep -Milliseconds 1500;Write-Output 'stale'",200);Assert(timed.TimedOut&&w.StartedProcessCount==1,"timeout auto retried");DualCommandResult next=w.Execute("Write-Output 'fresh'",10000);Assert(next.ExitCode==0&&next.Output.Trim()=="fresh"&&w.StartedProcessCount==2,"stale response reached new request");} });
            Test("unconfirmed worker termination poisons transport and forbids replacement", delegate
            {
                bool allowStop=false;int stopAttempts=0;
                DualPowerShellWorker w=new DualPowerShellWorker(delegate(System.Diagnostics.Process owned)
                {stopAttempts++;if(!allowStop)return false;if(!owned.HasExited)owned.Kill();return owned.WaitForExit(1500);});
                try
                {
                    Assert(w.Execute("Write-Output 'warm'",10000).ExitCode==0,"warmup failed");
                    DualCommandResult first=w.Execute("Start-Sleep -Milliseconds 2000;Write-Output 'late'",150);
                    Assert(first.TimedOut&&first.ErrorCode=="worker_cleanup_pending","unconfirmed stop not reported");
                    DualCommandResult next=w.Execute("Write-Output 'must-not-run'",10000);
                    Assert(next.ExitCode!=0&&next.ErrorCode=="worker_cleanup_pending"&&w.StartedProcessCount==1&&stopAttempts==1,"poisoned transport started another command");
                    Assert(!w.CompleteInputAndWait(1),"EOF bypassed poisoned cleanup gate");
                }
                finally{allowStop=true;w.Dispose();}
                Assert(stopAttempts==2,"explicit cleanup did not retain the owned process handle");
            });
            Test("worker oversized output is bounded and next request survives", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){Assert(w.Execute("Write-Output ('x'*260000)",10000).ExitCode!=0,"output limit missing");DualCommandResult next=w.Execute("Write-Output 3",10000);Assert(next.ExitCode==0&&next.Output.Trim()=="3","output overflow poisoned worker");} });
            Test("worker closes naturally on parent stdin EOF", delegate
            { using(DualPowerShellWorker w=new DualPowerShellWorker()){Assert(w.Execute("Write-Output 1",10000).ExitCode==0,"warmup failed");Assert(w.CompleteInputAndWait(3000),"stdin EOF did not exit worker");Assert(w.StartedProcessCount==1,"EOF restarted worker");} });
            Test("worker serialized concurrent commands retain response identity", delegate
            {
                using(DualPowerShellWorker w=new DualPowerShellWorker())
                {
                    var jobs=new List<System.Threading.Tasks.Task<DualCommandResult>>();
                    for(int i=0;i<4;i++){int n=i;jobs.Add(System.Threading.Tasks.Task.Factory.StartNew(delegate{return w.Execute("Write-Output "+n,10000);}));}
                    System.Threading.Tasks.Task.WaitAll(jobs.ToArray());for(int i=0;i<4;i++)Assert(jobs[i].Result.ExitCode==0&&jobs[i].Result.Output.Trim()==i.ToString(),"crossed worker responses");
                    Assert(w.StartedProcessCount==1,"concurrent startup spawned multiple workers");
                }
            });
        }

        public static int Main(string[] args)
        {
            PlatformTests();JournalTests();
            if(args!=null&&args.Contains("--worker-tests"))WorkerTests();
            if(args!=null&&args.Contains("--emit-scripts"))foreach(string script in scripts.Distinct())Console.WriteLine("DUAL_SCRIPT_BASE64:"+Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(script)));
            Console.WriteLine((failed==0?"DUAL_NETWORK_WINDOWS_TESTS_OK ":"DUAL_NETWORK_WINDOWS_TESTS_FAILED ")+(failed==0?count:failed));
            return failed==0?0:1;
        }
    }
}
