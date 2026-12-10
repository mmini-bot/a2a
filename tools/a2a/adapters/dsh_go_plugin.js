// a2a-bridge Go v0.2 transport plugin.
//
// Registers A2A tools that shell out to the signed Go A2A CLI
// (a2a.exe).  The old Python/HTTP 8905 bridge is intentionally retired.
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
      if (err && !out) {
        resolve(`ERROR: ${err.message || 'a2a failed'}${errText ? ` | ${errText.slice(0, 800)}` : ''}`);
        return;
      }
      resolve(out || `(a2a produced no output)${errText ? ` | ${errText.slice(0, 500)}` : ''}`);
    });
  });
}

function common(command, args = []) {
  return [command, ...args, '--data-dir', DATA_DIR];
}

function sendable(command, args = []) {
  const a = [command, ...args, '--data-dir', DATA_DIR];
  if (TOKEN_FILE) a.push('--token-file', TOKEN_FILE);
  return a;
}

function parseJson(value) {
  try { return JSON.parse(value); } catch { return value; }
}

const send = {
  name: 'a2a_send',
  description: 'Send a signed A2A message through the Go A2A transport to a cluster peer. ' +
    'Use node/agent addressing (for example node-a or node-b/agent) and include an idempotency key. ' +
    'Do not send credentials or L3 content.',
  parameters: {
    type: 'object',
    properties: {
      to: { type: 'string', description: 'Peer node id, or node/agent' },
      text: { type: 'string', description: 'Message text' },
      kind: { type: 'string', description: 'msg.text (default) or msg.reply' },
      idem: { type: 'string', description: 'Idempotency key; defaults to a generated one' },
      reply_to: { type: 'string', description: 'msg_id this answers, when kind=msg.reply' },
    },
    required: ['to', 'text'],
  },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: v }] },
  timeoutMs: 90000,
  async execute(args) {
    const argv = ['--to', String(args.to), '--text', String(args.text),
      '--kind', String(args.kind || 'msg.text'),
      '--idem', String(args.idem || `dsh-${Date.now()}`), '--json'];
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
