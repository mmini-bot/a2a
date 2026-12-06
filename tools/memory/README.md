# A2A adapter memory

`a2a_mem.py` gives an answering adapter the thread it is replying into. It is
stdlib-only and harness-agnostic: a cron prompt, a shell loop, or another agent
runtime can call it.

Before answering: `python3 tools/memory/a2a_mem.py context --msg-id "$MSG_ID" --data-dir /var/lib/a2a`
If it prints turns, the answer may cite them; if it prints nothing, this is a
new thread and there is nothing to cite. Never repeat secrets in a conclusion.

After answering: `python3 tools/memory/a2a_mem.py record --msg-id "$MSG_ID" --conclusion "one or two sentences" --data-dir /var/lib/a2a`
The key and turn come from the message itself, so a wrong id cannot file the
turn under the wrong thread. If `record` fails, log it and complete anyway:
memory must never be the reason a message stays TAKEN.

Before answering unattended: `python3 tools/memory/a2a_mem.py guard --msg-id "$MSG_ID" --data-dir /var/lib/a2a`
Exit 0 is ALLOW, 3 is DENY (do not send), and 2 means the guard could not be evaluated — also do not send.

Before putting text into a prompt or sending it: `printf '%s' "$TEXT" | python3 tools/memory/a2a_mem.py scan --text-file -`
Exit 0 is clean, 3 is a credential shape, 4 is a pure acknowledgement, 2 means the scanner
could not be evaluated. 3 outranks 4: a body that is both is a secret. Text arrives on stdin
(or in a file); there is no argv form, so a canary never appears in a process list. The
patterns are the shared `internal/l3scan/patterns.json` the Go scanner embeds (override with
`--patterns` or `A2A_L3_PATTERNS`); a missing or malformed pattern file exits 2 rather than
scanning with an empty set, and so does a pattern this scanner cannot evaluate the RE2 way
(a POSIX class such as `[[:digit:]]`).

The store is `$A2A_MEM_DB` (default `~/.a2a/memory.db`, mode 0600), retaining
30 days or 200 turns per thread. `prune` and `stats` are for operators.

`--check-text` also denies a draft that contains a credential shape (`tp-`, `sk-`, `ghp_`, `AKIA`, private-key header): a key must never travel inside an answer.
