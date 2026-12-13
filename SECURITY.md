# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use GitHub's private
**Security advisories** feature on this repository, or contact a maintainer through the
repository's private contact channel. Include:

- the affected version or commit;
- a minimal reproduction, if possible;
- the impact you believe it has;
- whether the issue is already public.

Please do not include real credentials, private keys, production payloads or other
sensitive data in a report. Redact them and describe their shape instead.

## Threat model

The full model - trust boundary, adversary classes, a threat matrix naming the defence, its
residual risk and where it is tested, and what is explicitly out of scope - is in
[`docs/threat-model.md`](docs/threat-model.md). What follows is the short version.

A2A assumes that each host and its local operating-system account are trusted. It
protects messages between hosts; it does not protect a host whose kernel, root account or
agent runtime is already compromised.

The intended guarantees are:

- a message is authenticated to the node and agent that sent it;
- payloads are encrypted to the intended recipient;
- a receiver can detect duplicate and replayed messages;
- roster changes are signed and chained;
- the local API is loopback-only and requires a bearer scoped to one principal.

Out of scope:

- NAT traversal or a relay service;
- protecting secrets from an agent that is authorized to read them;
- storing raw sensitive values, credentials or private documents (A2A carries references,
  not the data itself);
- securing a runtime adapter's own prompt or model.

## Supported versions

Security fixes are applied to the latest release and to `main`. If you need a fix on an
older release, say so in the report.

## Safe defaults

- Bind listeners and the local API to the narrowest interface possible.
- Keep `run/` and private keys out of backups that are readable by other users.
- Install only signed rosters you can verify against the pinned coordinator key.
- Do not expose the HTTP relay to the internet without an explicit operator decision,
  a strong bearer and an allowlist.
