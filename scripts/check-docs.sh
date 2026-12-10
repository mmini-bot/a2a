#!/bin/sh
# The operator documents are part of the deliverable: a manual that describes
# the system two batches ago has cost real time on a live machine. This script
# is the regression test for that. Run it after changing code or docs.
#
# It checks statements an operator must be able to find, and the ones that must
# be gone because they are no longer true.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
ops="$root/docs/operations.md"
arch="$root/docs/architecture.md"
adapters="$root/docs/adapters.md"
spec="$root/docs/SPEC.md"
fail=0

need() {
	file=$1
	what=$2
	if grep -qF -- "$what" "$file" 2>/dev/null; then
		printf 'PASS  %s: %s\n' "${file#"$root"/}" "$what"
	else
		printf 'FAIL  %s: missing %s\n' "${file#"$root"/}" "$what"
		fail=1
	fi
}

avoid() {
	file=$1
	what=$2
	if grep -qF -- "$what" "$file" 2>/dev/null; then
		printf 'FAIL  %s: still says %s\n' "${file#"$root"/}" "$what"
		fail=1
	else
		printf 'PASS  %s: no longer says %s\n' "${file#"$root"/}" "$what"
	fi
}

# 1. The service is installed by this binary, not left to an outside agent.
need "$ops" "a2a service install"
need "$ops" "--system"
need "$ops" "Local Network"
need "$ops" "no route to host"
need "$ops" "no peer has been reachable since the last start"
avoid "$ops" "is a stub (exit 10)"
avoid "$spec" "Per-OS adapters, service units and operational scripts"
avoid "$spec" "Per-OS units are written"

# 2. Rotation: pins, the two-step signature, the record, the window, and the
# fact that the old note (rebuild the node) is wrong.
need "$ops" "roster/rotation.json"
need "$ops" "key_rotation_start"
need "$ops" "24 hours"
need "$ops" "rebuilding the node"
need "$ops" "--prepare"
need "$ops" "--partial"
need "$ops" "--combine"
need "$ops" "is not a roster"

# 3. The hard-stop ordering rule is an invariant with its reason.
need "$arch" "leaves no fork marker"
need "$arch" "denial-of-service"
need "$arch" "authenticate"

# 4. The SPEC describes what is built: user and system installs on macOS.
need "$spec" "LaunchAgent"
need "$spec" "LaunchDaemon"

# 4. The two output streams: --json is a data stream, notes are not in it, and
# a command that reads the files instead of the daemon says so.
need "$ops" "stdout is one JSON document and nothing else"
need "$ops" "the daemon did not answer this question"

# 5. A run record is evidence only while the run is alive: the record carries
# the process identity, the resolution checks all three facts, and doctor says
# a stale record out loud without failing the gate.
need "$ops" "run/instance.json"
need "$ops" "A run record is evidence only while the run is alive"
need "$ops" "stale run record from pid"
need "$ops" "stale_run_record"
need "$spec" "A run record is evidence only while the run is alive"
avoid "$ops" "own record (\`run/data_dir\`, written at startup)"
avoid "$ops" "believed while something answers on the loopback address"

# 6. A configuration refusal is terminal for the supervisor, the restart marker
# is what launchd follows, status says which process answered, and a start
# publishes its records only after both listeners are bound.
need "$ops" "stopped after configuration refusal"
need "$ops" "run/ready.json"
need "$ops" "the restart marker"
need "$ops" "A2A-Pid"
need "$spec" "PathState"
need "$spec" "run/ready.json"
need "$spec" "A2A-Pid"
avoid "$ops" "is also a restart to launchd"

# 7. Windows is a service, not a scheduled task: the SCM holds the service,
# the daemon has a service form, a refusal is a clean stop with its own exit
# code that disables the service, and the manual no longer sends anyone to the
# Windows scheduler.
need "$ops" "the Service Control Manager"
need "$ops" "a2a daemon --service"
need "$ops" "service-specific exit code"
need "$ops" "the service was disabled"
need "$ops" "%ProgramData%"
need "$ops" "log\\a2a.out.log"
avoid "$ops" "is implemented for Linux and macOS only"
avoid "$ops" "the Windows scheduler"

# 8. A platform that cannot sync a directory writes anyway and says so: the
# verdict is the vocabulary, health and doctor report it once, doctor's line is
# a warning and never a failure, and the old answer (an error after the file is
# in place) is gone from both documents.
need "$ops" "journal-only"
need "$ops" "a crash may undo the last rename; the bytes are on disk"
need "$spec" "a crash may undo the last rename; the bytes are on disk"
need "$spec" "DurabilityJournalOnly"
need "$spec" "DurabilityFull"
need "$ops" "No command fails because a directory cannot be synced"
avoid "$spec" "Those calls return \`ErrDirSyncUnsupported\` there instead of nil"

# 9. A stop that works on every platform (batch thirty-two): the command, the
# endpoint, the ceremony's use of it, the uninstall asking first, and doctor's
# severity rule for an endpoint this node can never reach. The old Windows
# uninstall sentence (escalate by supervisor timeout) is gone.
need "$ops" "a2a stop"
need "$ops" "asked the daemon (pid 1234) to stop; it exited after 120 ms"
need "$ops" "--no-wait"
need "$ops" "answered 202 before it begins"
need "$ops" "asks the daemon to stop"
need "$ops" "never reachable from this node; if it dials"
need "$spec" "POST /local/v1/stop"
avoid "$ops" "waiting for the"
avoid "$ops" "the daemon records these as failures already"

# 10. A secret file's protection is a question each platform answers for
# itself (batch thirty-three): the ACL on Windows, the mode on Unix, a refusal
# when neither can be read or applied, and doctor's own line for it.
need "$ops" "the owner, \`SYSTEM\` and \`Administrators\`"
need "$ops" "the token file's access control list could not be"
need "$ops" "secret_files"
need "$spec" "an explicit access control list"
need "$spec" "secret_files"

# 11. The ceremony self-test answers the build question and the node's roster
# question separately (batch thirty-four): the record's roster is the ceremony's
# own and is never compared with the deployment's, the deployment it ran beside
# is an observation, and doctor has its own line for what the daemon loaded.
need "$ops" "did this build prove itself"
need "$ops" "the ceremony's own roster"
need "$ops" "deployment_roster_at_run"
need "$ops" "no roster installed (the node has not joined a chain)"
need "$ops" "deployment_roster"
need "$spec" "deployment_roster"
avoid "$ops" "bound to no deployment"
avoid "$ops" "bound to roster sha256"
avoid "$ops" "against roster sha256:"

# 12. The MCP adapter is built, not planned (batch thirty-five): one stdio
# server, four tools, stdout is frames only, and the read tools answer from the
# store when no daemon runs.
need "$adapters" "a2a mcp"
need "$adapters" "JSON-RPC 2.0 frames, one per line"
need "$adapters" "[mcp_servers.a2a]"
need "$adapters" 'args = ["mcp", "--data-dir", "/var/lib/a2a"]'
need "$adapters" "stdout is the frame stream and nothing else"
need "$adapters" "the same objects \`a2a inbox --json\` prints"
need "$adapters" "read the store when no"
need "$adapters" "root-owned"
avoid "$adapters" "planned, not implemented"
avoid "$adapters" "not implemented yet"

if [ "$fail" -ne 0 ]; then
	echo "docs do not match the software" >&2
	exit 1
fi
echo "docs match the software"
