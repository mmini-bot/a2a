#!/bin/sh
# Standalone CLI request/reply example for two configured A2A nodes.
#
# Required environment (no secrets in this file):
#   A2A_DATA_DIR      this node's data directory
#   A2A_TOKEN_FILE    agent-scoped bearer file, mode 0600
#
# Usage:
#   cli_request_reply.sh send <peer> <text> [idempotency-key]
#   cli_request_reply.sh receive [wait-seconds]
#
# The receive side acks, sends one idempotent reply, and completes each
# non-receipt message. It is a reference flow, not a daemon replacement.
set -eu

: "${A2A_DATA_DIR:?set A2A_DATA_DIR to the data directory}"
: "${A2A_TOKEN_FILE:?set A2A_TOKEN_FILE to an agent-scoped bearer file}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

usage() {
    echo "usage: $0 send <peer> <text> [idempotency-key] | receive [wait-seconds]" >&2
    exit 2
}

send_message() {
    peer=$1
    text=$2
    idem=$3
    if [ -z "$idem" ]; then
        idem="cli-demo-$(date +%s)"
    fi
    a2a send --to "$peer" --kind msg.task --text "$text" --idem "$idem" --token-file "$A2A_TOKEN_FILE"
}

receive_messages() {
    wait=$1
    if [ -z "$wait" ]; then
        wait=30
    fi
    a2a inbox --wait "${wait}s" --json --token-file "$A2A_TOKEN_FILE" |
        python3 "$SCRIPT_DIR/cli_inbox_rows.py" |
        while read -r msg_id to kind; do
            [ -n "$msg_id" ] || continue
            a2a ack "$msg_id" --token-file "$A2A_TOKEN_FILE" >/dev/null
            a2a send --to "$to" --kind msg.reply --text "ack $msg_id" --reply-to "$msg_id" --idem "reply:$msg_id" --token-file "$A2A_TOKEN_FILE" >/dev/null
            a2a complete "$msg_id" --outcome done --text "reply queued" --token-file "$A2A_TOKEN_FILE" >/dev/null
            echo "processed $msg_id from $to kind $kind"
        done
}

case "${1:-}" in
    send)
        [ "$#" -ge 3 ] && [ "$#" -le 4 ] || usage
        send_message "$2" "$3" "${4:-}"
        ;;
    receive)
        receive_messages "${2:-30}"
        ;;
    *)
        usage
        ;;
esac
