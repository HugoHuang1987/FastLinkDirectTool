using System;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using FastLinkDirectTool.Modes;

namespace FastLinkDirectTool.Tests
{
    // Hidden, test-owned arithmetic/sleep child only. No network/application IO.
    internal static class DualPowerShellWorkerRecoveryTests
    {
        private static int count, failed;
        private static void Assert(bool value, string message) { if (!value) throw new Exception(message); }
        private static void Test(string name, Action test)
        {
            ++count;
            try { test(); Console.WriteLine("PASS " + name); }
            catch (Exception error) { ++failed; Console.WriteLine("FAIL " + name + ": " + error.Message); }
        }
        private static FieldInfo Field(Type type, string name)
        { return type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic); }
        private static void WaitUntil(Func<bool> ready)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (!ready()) { if (watch.ElapsedMilliseconds > 7000) throw new Exception("test-owned child did not drain"); Thread.Sleep(20); }
        }
        private static void WithExitedPoison(Action<DualPowerShellWorker, object, Func<int>> test)
        {
            Process owned = null;
            int stopCalls = 0;
            bool allowFinalStop = false;
            DualPowerShellWorker worker = new DualPowerShellWorker(delegate(Process process)
            {
                ++stopCalls; owned = process;
                if (!allowFinalStop) return false;
                if (!process.HasExited) process.Kill();
                return process.WaitForExit(1500);
            });
            try
            {
                Assert(worker.Execute("Write-Output 1", 10000).ExitCode == 0, "warmup");
                DualCommandResult timed = worker.Execute("Start-Sleep -Milliseconds 900;Write-Output 'late';[Environment]::Exit(0)", 150);
                Assert(timed.TimedOut && timed.ErrorCode == "worker_cleanup_pending", "missing poison");
                string code;
                Assert(!worker.TryRecoverExitedWorker(true, out code) && code == "worker_cleanup_pending", "live child accepted");
                Assert(stopCalls == 1 && worker.StartedProcessCount == 1, "recovery killed or spawned a child");
                object state = Field(typeof(DualPowerShellWorker), "current").GetValue(worker);
                WaitUntil(delegate
                {
                    return owned.HasExited && (bool)Field(state.GetType(), "Closed").GetValue(state) &&
                        (bool)Field(state.GetType(), "ErrorClosed").GetValue(state);
                });
                test(worker, state, delegate { return stopCalls; });
            }
            finally { allowFinalStop = true; worker.Dispose(); }
        }
        public static int Main()
        {
            Test("exact program guard reasons survive worker envelope without output", delegate
            {
                string[] guards = {
                    "request_limit", "request_identity", "script_limit", "output_limit",
                    "interface_identity_changed", "physical_identity_unverified",
                    "interface_disconnected", "interface_address_changed", "interface_gateway_changed", "interface_dns_changed",
                    "ambiguous_ip_interface", "metric_concurrent_change", "ambiguous_exact_route", "conflicting_destination_route",
                    "existing_route_not_owned", "route_concurrent_change", "ambiguous_nrpt_namespace", "existing_nrpt_not_claimed", "nrpt_ownership_conflict",
                    "ipv4_route_interface_unknown", "ipv6_route_interface_unknown", "ipv6_route_metric_unknown"
                };
                using (DualPowerShellWorker worker = new DualPowerShellWorker())
                {
                    foreach (string guard in guards)
                    {
                        DualCommandResult failure = worker.Execute("Write-Output 'discard-before-error';throw '" + guard + "'", 10000);
                        Assert(failure.ExitCode == 1 && !failure.TimedOut && failure.ErrorCode == "worker_command:" + guard, "guard was not exact: " + guard);
                        Assert(failure.Output == string.Empty, "failed script output leaked: " + guard);
                    }
                    Assert(worker.StartedProcessCount == 1, "guard failure restarted worker");
                    DualCommandResult after = worker.Execute("Write-Output 'after-guards'", 10000);
                    Assert(after.ExitCode == 0 && after.ErrorCode == null && after.Output.Trim() == "after-guards", "guard state leaked into next request");
                }
            });
            Test("unknown and decorated guard exceptions do not disclose sensitive text", delegate
            {
                string[] scripts = {
                    "throw 'private_account_marker@example.invalid'",
                    "throw 'interface_identity_changed private_account_marker@example.invalid'",
                    "throw 'interface_identity_changed`nprivate_account_marker'",
                    "throw ('interface_identity_changed' + [Environment]::NewLine + 'private_account_marker')",
                    "throw 'C:\\private_account_marker\\interface_identity_changed'",
                    "throw 'INTERFACE_IDENTITY_CHANGED'",
                    "throw 'interface_identity_changed_suffix'",
                    "throw [Management.Automation.ErrorRecord]::new([Management.Automation.RuntimeException]::new('private_account_marker'),'interface_identity_changed',[Management.Automation.ErrorCategory]::InvalidOperation,$null)",
                    "Write-Output 'private_account_marker';throw 'unknown_failure'"
                };
                using (DualPowerShellWorker worker = new DualPowerShellWorker())
                {
                    foreach (string script in scripts)
                    {
                        DualCommandResult failure = worker.Execute(script, 10000);
                        Assert(failure.ExitCode == 1 && !failure.TimedOut && failure.ErrorCode == "worker_command:RuntimeException", "unknown text was promoted to a reason code");
                        Assert(failure.Output == string.Empty && !failure.ErrorCode.Contains("private_account_marker"), "sensitive failure text escaped worker");
                    }
                    DualCommandResult typed = worker.Execute("throw [InvalidOperationException]::new('interface_identity_changed')", 10000);
                    Assert(typed.ExitCode == 1 && typed.ErrorCode == "worker_command:InvalidOperationException" && typed.Output == string.Empty, "typed exception was mistaken for an explicit string guard");
                    DualCommandResult after = worker.Execute("if(Get-Variable guard -ErrorAction SilentlyContinue){throw 'guard_variable_leaked'};Write-Output 'clean-next-request'", 10000);
                    Assert(after.ExitCode == 0 && after.Output.Trim() == "clean-next-request" && after.ErrorCode == null, "per-request fault contaminated next command");
                    Assert(worker.StartedProcessCount == 1, "error reporting retried or restarted worker");
                }
            });
            Test("recovery requires explicit action and never eagerly starts", delegate
            {
                using (DualPowerShellWorker worker = new DualPowerShellWorker())
                {
                    string code;
                    Assert(!worker.TryRecoverExitedWorker(false, out code) && code == "worker_recovery_not_explicit", "implicit action accepted");
                    Assert(worker.TryRecoverExitedWorker(true, out code) && code == "worker_ready", "healthy state rejected");
                    Assert(worker.StartedProcessCount == 0, "recovery spawned worker");
                }
            });
            Test("late exit remains poisoned until explicit recovery and never replays", delegate
            {
                WithExitedPoison(delegate(DualPowerShellWorker worker, object state, Func<int> stops)
                {
                    Assert(worker.Execute("throw 'must_not_run'", 10000).ErrorCode == "worker_cleanup_pending", "late exit auto-recovered");
                    string code;
                    Assert(!worker.TryRecoverExitedWorker(false, out code), "implicit recovery cleared poison");
                    Assert(worker.TryRecoverExitedWorker(true, out code) && code == "worker_recovered_exited", "explicit recovery failed: " + code);
                    Assert(stops() == 1 && worker.StartedProcessCount == 1, "recovery performed process action");
                    DualCommandResult fresh = worker.Execute("Write-Output 'fresh'", 10000);
                    Assert(fresh.ExitCode == 0 && fresh.Output.Trim() == "fresh" && worker.StartedProcessCount == 2, "stale response or missing new child");
                });
            });
            Test("unfinished send and missing reader EOF keep poison", delegate
            {
                WithExitedPoison(delegate(DualPowerShellWorker worker, object state, Func<int> stops)
                {
                    FieldInfo sendField = Field(state.GetType(), "SendTask");
                    object priorSend = sendField.GetValue(state);
                    var unfinished = new TaskCompletionSource<bool>();
                    sendField.SetValue(state, unfinished.Task);
                    string code;
                    Assert(!worker.TryRecoverExitedWorker(true, out code) && code == "worker_send_drain_pending", "unfinished send ignored");
                    unfinished.SetResult(true);
                    sendField.SetValue(state, priorSend);
                    FieldInfo errorClosed = Field(state.GetType(), "ErrorClosed");
                    errorClosed.SetValue(state, false);
                    Assert(!worker.TryRecoverExitedWorker(true, out code) && code == "worker_stream_drain_pending", "missing stderr EOF ignored");
                    errorClosed.SetValue(state, true);
                    Assert(worker.TryRecoverExitedWorker(true, out code), "drained worker not released: " + code);
                    Assert(stops() == 1 && worker.StartedProcessCount == 1, "drain check changed processes");
                });
            });
            Test("disposed worker cannot be recovered", delegate
            {
                DualPowerShellWorker worker = new DualPowerShellWorker(); worker.Dispose(); string code;
                Assert(!worker.TryRecoverExitedWorker(true, out code) && code == "worker_disposed", "disposed worker revived");
            });
            Console.WriteLine((failed == 0 ? "WORKER_RECOVERY_TESTS_OK " : "WORKER_RECOVERY_TESTS_FAILED ") + (failed == 0 ? count : failed));
            return failed == 0 ? 0 : 1;
        }
    }
}
