# Captain-host preflight

Date: 2026-12-11
No production change has been made on the captain host.

The design host has completed about nine hours of its 24-hour soak. The captain
step remains gated on that soak finishing, on a one-node-at-a-time change, and
on a separate 3B decision.

## Observed state

- current binary: `a2a 0.1.0-slice1 commit unknown`
- data directory: about 237 MB
- disk free: about 357 GB
- daemon: loaded, reachable, `health ok`, roster seq 16
- no separate Python responder is running; the live path is the Hermes
  last-mile plugin
- the plugin is installed under the gateway home, not under the repository

## Candidate

- integration head: `5a38fd1`
- release build: `a2a 0.1.0-slice1 commit 5a38fd1`
- sha256: `da715e0efb8643f59eda4bdf5df59508bb05d080909f6588dba48e4857dc6bfd`
- the artifact is staged on the design host; it is not installed on the captain

## Planned steps, not executed

1. Keep the design host on the candidate and finish its 24-hour soak.
2. Back up the captain binary and `a2a-node`; keep the previous binary for
   rollback.
3. Stop the daemon, run the candidate ceremony against the stopped data
   directory, install the candidate, and start it.
4. Verify `version`, `doctor`, `peers`, `health`, then one canary through the
   live last-mile path.
5. Run the captain 24-hour soak.
6. Only then request the separate 3B decision.

The captain backup and the one-node rollback are prerequisites; a failed
verification stops the sequence before any other node changes.
