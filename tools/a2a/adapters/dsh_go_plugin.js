// a2a-bridge Go v0.2 transport plugin.
//
// Registers A2A tools that shell out to the signed Go A2A CLI
// (a2a.exe). The old Python/HTTP 8905 bridge is intentionally retired.
// No key material is read here: the agent bearer token stays on this node.

import { execFile } from 'node:child_process';
import path from 'node:path';

export const name = 'a2a-bridge';
export const inject = ['tools'];

const A2A = process.env.A2A_BIN || 'a2a';
const AGENT = process.env.A2A_AGENT || '';
if (!AGENT) throw new Error('A2A_AGENT is required (the local agent identity)');
const DATA_DIR = process.env.A2A_DATA_DIR || path.join(process.env.ProgramData || 'C:/ProgramData', 'a2a', 'node');
const TOKEN_FILE = process.env.A2A_TOKEN_FILE || path.join(DATA_DIR, 'run', 'agents', `${AGENT}.token`);

function run(args, timeoutMs = 60000) {
  return new Promise((resolve) => {
    execFile(A2A, args, {
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 4 * 1024 * 1024,
      encoding: 'utf8',
    }, (err, stdout, stderr) => {
      const out = (stdout || '').trim();
      const errText = (stderr || '').trim();
      // The CLI can print error details to stdout even when execution fails.
      if (err) {
        const code = err.code ?? 'unavailable';
        const detail = [errText, out].filter(Boolean).join(' | ') ||
          (err.signal ? `terminated by ${err.signal}` : err.message);
        resolve(`ERROR (exit code ${code}): ${detail}`);
        return;
      }
      resolve(out || `(a2a produced no output)${errText ? ` | ${errText.slice(0, 500)}` : ''}`);
    });
  });
}

function sendable(command, args = []) {
  const argv = [command, ...args, '--data-dir', DATA_DIR];
  if (TOKEN_FILE) argv.push('--token-file', TOKEN_FILE);
  return argv;
}

const send = {
  name: 'a2a_send',
  description: 'Send a signed A2A message through the Go A2A transport to a cluster peer. ' +
    'Use node/agent addressing (for example node-a or node-b/agent) and reuse the same idem or operation_id on retries. ' +
    'Do not send credentials or L3 content.',
  parameters: {
    type: 'object',
    properties: {
      to: { type: 'string', description: 'Peer node id, or node/agent' },
      text: { type: 'string', description: 'Message text' },
      kind: { type: 'string', description: 'msg.text (default) or msg.reply' },
      idem: { type: 'string', minLength: 1, description: 'Stable idempotency key supplied by the caller' },
      operation_id: { type: 'string', minLength: 1, description: 'Stable logical operation ID, required when idem is omitted' },
      reply_to: { type: 'string', description: 'msg_id this answers, when kind=msg.reply' },
    },
    required: ['to', 'text'],
    anyOf: [{ required: ['idem'] }, { required: ['operation_id'] }],
  },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: v }] },
  timeoutMs: 90000,
  async execute(args) {
    const idem = typeof args.idem === 'string' && args.idem.trim() ? args.idem : '';
    const operationId = typeof args.operation_id === 'string' && args.operation_id.trim() ? args.operation_id : '';
    // Every attempt at the same logical send must use the same deduplication key.
    if (!idem && !operationId) throw new Error('a2a_send requires a stable idem or operation_id');

    const argv = ['--to', String(args.to), '--text', String(args.text),
      '--kind', String(args.kind || 'msg.text'),
      '--idem', idem || `dsh-operation-${operationId}`, '--json'];
    if (args.reply_to) argv.push('--reply-to', String(args.reply_to));
    return run(sendable('send', argv), 85000);
  },
};

const inbox = {
  name: 'a2a_inbox',
  description: 'List this node agent A2A inbox messages from the Go transport. ' +
    'Returns AVAILABLE, TAKEN and COMPLETED rows; use a2a_ack then a2a_complete after handling one.',
  parameters: {
    type: 'object',
    properties: {
      all: { type: 'boolean', description: 'Include TAKEN/COMPLETED rows, not only AVAILABLE' },
      wait: { type: 'string', description: 'Optional wait duration, for example 25s' },
    },
    required: [],
  },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: v }] },
  timeoutMs: 90000,
  async execute(args) {
    const argv = ['--json', '--agent', AGENT];
    if (args.all !== false) argv.push('--all');
    if (args.wait) argv.push('--wait', String(args.wait));
    return run(sendable('inbox', argv), 85000);
  },
};

const ack = {
  name: 'a2a_ack',
  description: 'Acknowledge (take) one A2A inbox message by msg_id. Pair it with a2a_complete.',
  parameters: {
    type: 'object',
    properties: { msg_id: { type: 'string' } },
    required: ['msg_id'],
  },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: v }] },
  timeoutMs: 30000,
  async execute(args) {
    return run(sendable('ack', [String(args.msg_id), '--json']), 25000);
  },
};

const complete = {
  name: 'a2a_complete',
  description: 'Complete one A2A inbox message after handling it; outcome is done or failed.',
  parameters: {
    type: 'object',
    properties: {
      msg_id: { type: 'string' },
      outcome: { type: 'string', description: 'done (default) or failed' },
      text: { type: 'string', description: 'Short completion note' },
    },
    required: ['msg_id'],
  },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: v }] },
  timeoutMs: 30000,
  async execute(args) {
    const argv = [String(args.msg_id), '--outcome', String(args.outcome || 'done')];
    if (args.text) argv.push('--text', String(args.text));
    argv.push('--json');
    return run(sendable('complete', argv), 25000);
  },
};

const peers = {
  name: 'a2a_peers',
  description: 'Show A2A roster peers and their live transport verdict.',
  parameters: { type: 'object', properties: {}, required: [] },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: v }] },
  timeoutMs: 30000,
  async execute() {
    return run(['peers', '--data-dir', DATA_DIR], 25000);
  },
};

export function apply(ctx) {
  ctx.tools.register(send);
  ctx.tools.register(inbox);
  ctx.tools.register(ack);
  ctx.tools.register(complete);
  ctx.tools.register(peers);
}
