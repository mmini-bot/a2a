# Inter-agent soak

Date: 2026-12-11
Scope: post-gate, design host, no human chat.

The transport soak alone was not enough: it asked one peer to accept messages
but did not prove that an agent on another node could ask a question and receive
an answer. This is the agent-to-agent pair added after that gap was named.

## Pair

- requester: `mmega/keeper` using the keeper agent bearer
- responder: `mmini2/mate` using the candidate responder
- transport: provider-to-provider A2A, no relay
- one probe: keeper → mate, reply `AGENT_PAIR_OK`
- first soak message: keeper → mate, reply `AGENT_SOAK_OK`

The first soak record names the message id and the reply text; the reply is
looked up by `in_reply_to`, not by a human reading a chat.

## Cadence

- 20 questions over 24 hours, one every 72 minutes
- health sampled every five minutes on the requester
- each record keeps the question id, state, whether a reply arrived, and the
  reply text; a missing reply is a soak failure
- the sender token stays on the requester; no human bearer is used

The design-host transport soak continues as a separate baseline. This pair is
the agent-level check that the transport baseline was missing.
