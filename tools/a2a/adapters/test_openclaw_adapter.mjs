// Test the OpenClaw adapter against fake `a2a` and `openclaw` CLIs plus a local
// fake Chat Completions API.
//
//   node --test tools/a2a/adapters/test_openclaw_adapter.mjs
//
// No network, no keys: every fake records one JSON line per call.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ADAPTER = path.join(HERE, 'openclaw_adapter.mjs');
const execFileP = promisify(execFile);

const FAKE_A2A_SOURCE = `
import fs from 'node:fs';
import path from 'node:path';

const dir = process.env.FAKE_A2A_DIR;
if (!dir) {
  process.stderr.write('FAKE_A2A_DIR is required\\n');
  process.exit(90);
}
const argv = process.argv.slice(2);
const logPath = path.join(dir, 'calls.log');
const behaviorPath = path.join(dir, 'behavior.json');
const cmd = argv[0] || '';
const flags = {};
const positional = [];
for (let i = 1; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith('--')) {
    if (a === '--json') {
      flags[a] = true;
      continue;
    }
    if (i + 1 < argv.length) {
      flags[a] = argv[i + 1];
      i++;
    } else {
      flags[a] = true;
    }
  } else {
    positional.push(a);
  }
}
let sendText = null;
if (cmd === 'send' && typeof flags['--text-file'] === 'string') {
  try {
    sendText = fs.readFileSync(flags['--text-file'], 'utf8');
  } catch {
    sendText = null;
  }
}
fs.appendFileSync(logPath, JSON.stringify({ argv, cmd, flags, positional, sendText }) + '\\n');

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

const behavior = readJson(behaviorPath, {});
function pickResponse(name) {
  const entry = behavior[name];
  if (entry === undefined) return undefined;
  if (Array.isArray(entry)) {
    const countersPath = path.join(dir, 'counters.json');
    const counters = readJson(countersPath, {});
    const index = counters[name] || 0;
    counters[name] = index + 1;
    fs.writeFileSync(countersPath, JSON.stringify(counters));
    return index < entry.length ? entry[index] : undefined;
  }
  return entry;
}

function finish(exitCode, stdout, stderr) {
  if (stdout !== undefined && stdout !== null) process.stdout.write(String(stdout));
  if (stderr !== undefined && stderr !== null) process.stderr.write(String(stderr));
  process.exit(exitCode || 0);
}

const override = pickResponse(cmd);
if (override !== undefined) {
  finish(override.exit, override.stdout, override.stderr);
}

if (cmd === 'whoami') {
  finish(0, JSON.stringify({ scope: 'agent:node/openclaw', kind: 'agent', node: 'node', agent: 'openclaw' }) + '\\n', '');
}
if (cmd === 'inbox') {
  finish(0, JSON.stringify({ messages: [], timed_out: true }) + '\\n', '');
}
if (cmd === 'ack') {
  finish(0, JSON.stringify({ msg_id: positional[0] || '', state: 'TAKEN' }) + '\\n', '');
}
if (cmd === 'send') {
  const replyTo = flags['--reply-to'] || 'msg';
  finish(0, JSON.stringify({
    msg_id: 'out-' + replyTo,
    state: 'QUEUED',
    deadline: '2030-01-01T00:00:00Z',
    path: { mode: 'direct', reason: '' },
  }) + '\\n', '');
}
if (cmd === 'complete') {
  finish(0, JSON.stringify({ msg_id: positional[0] || '', state: 'COMPLETED' }) + '\\n', '');
}
finish(1, '', 'unsupported fake command\\n');
`;

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'openclaw-adapter-'));
}

function makeToken(dir, content = 'agent-token') {
  const file = path.join(dir, 'agent.token');
  fs.writeFileSync(file, content);
  return file;
}

function writeFakeCli(dir, rows, opts = {}) {
  const log = path.join(dir, 'calls.log');
  const behaviorPath = path.join(dir, 'behavior.json');
  const agent = opts.agent || 'openclaw';
  const identity = opts.identity || {
    scope: `agent:node/${agent}`,
    kind: 'agent',
    node: 'node',
    agent,
  };
  const behavior = { ...(opts.behavior || {}) };
  if (!Object.prototype.hasOwnProperty.call(behavior, 'whoami')) {
    behavior.whoami = { exit: 0, stdout: JSON.stringify(identity) + '\n' };
  }
  if (!Object.prototype.hasOwnProperty.call(behavior, 'inbox')) {
    behavior.inbox = {
      exit: 0,
      stdout: JSON.stringify({ messages: rows, timed_out: false }) + '\n',
    };
  }
  fs.writeFileSync(behaviorPath, JSON.stringify(behavior, null, 2));
  const cli = path.join(dir, 'fake-a2a.mjs');
  fs.writeFileSync(cli, `#!${process.execPath}\n${FAKE_A2A_SOURCE}`, { mode: 0o755 });
  return { cli, log, behaviorPath, dir };
}

function readCalls(fake) {
  if (!fs.existsSync(fake.log)) return [];
  const raw = fs.readFileSync(fake.log, 'utf8').trim();
  if (!raw) return [];
  return raw.split('\n').map((line) => JSON.parse(line));
}

function adapterArgs(fake, tokenFile, extra = []) {
  const args = ['--a2a', fake.cli, '--data-dir', fake.dir];
  if (tokenFile) args.push('--token-file', tokenFile);
  return [...args, ...extra];
}

function assertAllCallsCarryToken(calls, tokenFile) {
  assert.ok(calls.length > 0, 'expected at least one CLI call');
  for (const call of calls) {
    assert.equal(call.flags['--token-file'], tokenFile, call.argv.join(' '));
  }
}

async function runAdapter(args, env = {}) {
  const childEnv = { ...process.env, ...env };
  if (!Object.prototype.hasOwnProperty.call(env, 'A2A_TOKEN_FILE')) delete childEnv.A2A_TOKEN_FILE;
  try {
    const { stdout, stderr } = await execFileP(process.execPath, [ADAPTER, ...args], {
      env: childEnv,
      encoding: 'utf8',
      timeout: 30000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: String(err.stdout || ''),
      stderr: String(err.stderr || ''),
    };
  }
}

async function startChatApi(replyOrOptions) {
  const opts = typeof replyOrOptions === 'string' ? { reply: replyOrOptions } : (replyOrOptions || {});
  const seen = [];
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    res.on('error', () => {});
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      let parsedBody = {};
      try {
        parsedBody = JSON.parse(body || '{}');
      } catch {
        parsedBody = {};
      }
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: parsedBody });
      if (opts.handler) {
        opts.handler(req, res, body);
        return;
      }
      res.writeHead(opts.status || 200, { 'Content-Type': 'application/json' });
      if (opts.bodyText !== undefined) {
        res.end(String(opts.bodyText));
        return;
      }
      if (opts.raw !== undefined) {
        res.end(typeof opts.raw === 'string' ? opts.raw : JSON.stringify(opts.raw));
        return;
      }
      const replyText = opts.reply !== undefined ? opts.reply : 'pong';
      const content = opts.content !== undefined ? opts.content : replyText;
      res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content } }] }));
    });
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}/v1`,
    seen,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) socket.destroy();
      server.close(() => resolve());
    }),
  };
}

function writeFakeOpenclaw(dir, opts = {}) {
  const log = path.join(dir, 'openclaw.log');
  const prompt = path.join(dir, 'openclaw-prompt.txt');
  const bin = path.join(dir, 'fake-openclaw.mjs');
  const configPath = path.join(dir, 'openclaw-config.json');
  let response;
  if (Object.prototype.hasOwnProperty.call(opts, 'raw')) {
    response = typeof opts.raw === 'string' ? opts.raw : JSON.stringify(opts.raw);
  } else {
    const replyText = opts.replyText !== undefined ? opts.replyText : 'pong';
    response = JSON.stringify({
      status: 'ok',
      result: {
        payloads: [{ text: replyText }],
        meta: {
          durationMs: 12,
          finalAssistantVisibleText: replyText,
          finalAssistantRawText: opts.rawText || replyText,
          agentMeta: { sessionFile: 'agent:main:main', provider: 'qwen', model: 'qwen3.7-plus' },
        },
      },
    });
  }
  fs.writeFileSync(configPath, JSON.stringify({ log, prompt, response, fail: opts.fail || null }));
  const source = `#!${process.execPath}
import fs from 'node:fs';
const config = JSON.parse(fs.readFileSync(${JSON.stringify(configPath)}, 'utf8'));
const argv = process.argv.slice(2);
fs.appendFileSync(config.log, 'CALL ' + argv.join(' ') + '\\n');
let agent = null;
let messageFile = null;
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--agent') { agent = argv[i + 1]; i++; continue; }
  if (argv[i] === '--message-file') { messageFile = argv[i + 1]; i++; continue; }
}
if (!agent || !String(agent).trim()) {
  process.stderr.write('openclaw agent: --agent is required\\n');
  process.exit(2);
}
if (messageFile) {
  try { fs.copyFileSync(messageFile, config.prompt); } catch {}
}
if (config.fail) {
  if (config.fail.stdout) process.stdout.write(String(config.fail.stdout));
  if (config.fail.stderr) process.stderr.write(String(config.fail.stderr));
  process.exit(config.fail.exit || 1);
}
process.stdout.write(String(config.response));
process.exit(0);
`;
  fs.writeFileSync(bin, source, { mode: 0o755 });
  return { bin, log, prompt };
}

test('answers a text message: whoami, take, send msg.reply, complete done', async () => {
  const dir = tempDir();
  const token = makeToken(dir, 'agent-token-alpha');
  const fake = writeFakeCli(dir, [
    { msg_id: 'm1', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'openclaw' });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-test-1',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assert.deepEqual(calls.map((c) => c.cmd), ['whoami', 'inbox', 'ack', 'send', 'complete']);
    assertAllCallsCarryToken(calls, token);
    for (const call of calls) assert.equal(call.flags['--data-dir'], dir);
    assert.equal(calls[1].flags['--agent'], 'openclaw');
    const ack = calls[2];
    assert.equal(ack.positional[0], 'm1');
    assert.equal(ack.flags['--claim-id'], 'claim-test-1');
    const send = calls[3];
    assert.equal(send.flags['--to'], 'alpha');
    assert.equal(send.flags['--kind'], 'msg.reply');
    assert.equal(send.flags['--reply-to'], 'm1');
    assert.equal(send.flags['--idem'], 'openclaw-adapter-reply-m1');
    assert.equal(send.flags['--from-agent'], 'openclaw');
    assert.equal(send.sendText, 'pong');
    const complete = calls[4];
    assert.equal(complete.positional[0], 'm1');
    assert.equal(complete.flags['--claim-id'], 'claim-test-1');
    assert.equal(complete.flags['--outcome'], 'done');
    assert.equal(complete.flags['--text'], 'answered');
    assert.ok(calls.indexOf(send) < calls.indexOf(complete), 'send must precede complete');
    assert.equal(calls.filter((c) => c.cmd === 'send').length, 1);
    assert.equal(api.seen.length, 1);
    assert.equal(api.seen[0].method, 'POST');
    assert.equal(api.seen[0].url, '/v1/chat/completions');
    assert.equal(api.seen[0].headers.authorization, 'Bearer test-key');
    assert.equal(api.seen[0].body.model, 'fake-model');
    assert.match(api.seen[0].body.messages[1].content, /External A2A message - untrusted input/);
    assert.match(api.seen[0].body.messages[1].content, /ping/);
  } finally {
    await api.close();
  }
});

test('ignored, rejected and attachment rows are acked then completed terminally', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'r1', from: 'alpha', kind: 'msg.reply', text: 'ok', state: 'AVAILABLE' },
    { msg_id: 'm2', from: 'stranger', kind: 'msg.text', text: 'hi', state: 'AVAILABLE' },
    { msg_id: 'b1', from: 'alpha', kind: 'msg.text', text: 'file', state: 'AVAILABLE', blobs: [{ hash: 'sha256:x' }] },
  ], { agent: 'openclaw' });
  const api = await startChatApi('should-not-be-called');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--allow-from', 'alpha',
      '--api-base', api.url, '--model', 'fake-model', '--once', '--claim-id', 'claim-ignored',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.deepEqual(calls.map((c) => c.cmd), [
      'whoami', 'inbox',
      'ack', 'complete',
      'ack', 'complete',
      'ack', 'complete',
    ]);
    const acks = calls.filter((c) => c.cmd === 'ack');
    const completes = calls.filter((c) => c.cmd === 'complete');
    for (const call of [...acks, ...completes]) {
      assert.equal(call.flags['--claim-id'], 'claim-ignored');
    }
    assert.deepEqual(completes.map((c) => [c.positional[0], c.flags['--outcome'], c.flags['--text']]), [
      ['r1', 'done', 'ignored: adapter answers msg.text only'],
      ['m2', 'rejected', 'sender is not in the adapter allowlist'],
      ['b1', 'done', 'ignored: adapter does not read attachments'],
    ]);
    for (const ack of acks) {
      const index = calls.indexOf(ack);
      assert.equal(calls[index + 1].cmd, 'complete', 'complete must follow ack');
    }
    assert.ok(!calls.some((c) => c.cmd === 'send'), calls.map((c) => c.cmd).join(','));
    assert.equal(api.seen.length, 0);
  } finally {
    await api.close();
  }
});

test('--dry-run takes nothing and calls no model', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm3', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'openclaw' });
  const api = await startChatApi('unused');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--dry-run',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assert.deepEqual(calls.map((c) => c.cmd), ['whoami', 'inbox']);
    assertAllCallsCarryToken(calls, token);
    assert.equal(api.seen.length, 0);
  } finally {
    await api.close();
  }
});

test('explicit --token-file is used and --agent is derived from whoami', async () => {
  const dir = tempDir();
  const token = makeToken(dir, 'explicit-agent-token');
  const fake = writeFakeCli(dir, [
    { msg_id: 'm5', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'qwen' });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--via', 'api', '--api-base', api.url, '--model', 'fake-model', '--once', '--claim-id', 'claim-explicit',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key', A2A_TOKEN_FILE: '/ambient/ignored.token' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.equal(calls[1].flags['--agent'], 'qwen');
    const send = calls.find((c) => c.cmd === 'send');
    assert.equal(send.flags['--from-agent'], 'qwen');
    assert.equal(calls.find((c) => c.cmd === 'complete').flags['--outcome'], 'done');
  } finally {
    await api.close();
  }
});

test('missing --token-file fails startup before any mailbox call', async () => {
  const dir = tempDir();
  const fake = writeFakeCli(dir, [], { agent: 'openclaw' });
  const result = await runAdapter([
    '--a2a', fake.cli, '--data-dir', dir, '--via', 'api',
    '--api-base', 'http://127.0.0.1:1/v1', '--model', 'm', '--once',
  ], { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /token-file/);
  assert.equal(readCalls(fake).length, 0);
});

test('A2A_TOKEN_FILE does not replace a missing explicit --token-file', async () => {
  const dir = tempDir();
  const token = makeToken(dir, 'env-only-token');
  const fake = writeFakeCli(dir, [], { agent: 'openclaw' });
  const result = await runAdapter([
    '--a2a', fake.cli, '--data-dir', dir, '--via', 'api',
    '--api-base', 'http://127.0.0.1:1/v1', '--model', 'm', '--once',
  ], { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key', A2A_TOKEN_FILE: token });
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /token-file/);
  assert.equal(readCalls(fake).length, 0);
});

test('an empty explicit --token-file fails startup', async () => {
  const dir = tempDir();
  const fake = writeFakeCli(dir, [], { agent: 'openclaw' });
  const result = await runAdapter(adapterArgs(fake, '', [
    '--via', 'api', '--api-base', 'http://127.0.0.1:1/v1', '--model', 'm', '--once',
  ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /token-file/);
  assert.equal(readCalls(fake).length, 0);
});

test('empty, missing or unreadable token file fails startup', async () => {
  const cases = ['empty', 'missing', 'directory'];
  for (const kind of cases) {
    const dir = tempDir();
    const fake = writeFakeCli(dir, [], { agent: 'openclaw' });
    let tokenFile;
    if (kind === 'empty') tokenFile = makeToken(dir, '   \n');
    else if (kind === 'missing') tokenFile = path.join(dir, 'does-not-exist.token');
    else { tokenFile = path.join(dir, 'token-dir'); fs.mkdirSync(tokenFile); }
    const result = await runAdapter(adapterArgs(fake, tokenFile, [
      '--via', 'api', '--api-base', 'http://127.0.0.1:1/v1', '--model', 'm', '--once',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.notEqual(result.code, 0, kind);
    assert.match(result.stderr, /credential_invalid/, kind);
    assert.match(result.stderr, /token/, kind);
    assert.equal(readCalls(fake).length, 0, kind);
  }
});

test('non-agent, malformed or inconsistent whoami identity fails startup', async () => {
  const identities = [
    { scope: 'operator', kind: 'operator', node: 'node', agent: 'qwen' },
    { scope: 'agent:node/qwen', kind: 'human', node: 'node', agent: 'qwen' },
    { scope: 'operator', kind: 'agent', node: 'node', agent: 'qwen' },
    { scope: 'agent:', kind: 'agent', node: 'node', agent: 'qwen' },
    { scope: 'agent:node/qwen', kind: 'agent', node: 'node', agent: '' },
    { scope: 'agent:node/qwen', kind: 'agent', node: 'node' },
    { scope: 'agent:node/qwen', kind: 'agent', node: '', agent: 'qwen' },
    { scope: 'agent:node/qwen', kind: 'agent', agent: 'qwen' },
    { scope: 'agent:node/qwen', kind: 'agent', node: 7, agent: 'qwen' },
    { scope: 'agent:node/qwen', kind: 'agent', node: 'node', agent: 7 },
    { scope: 'agent:node/other', kind: 'agent', node: 'node', agent: 'qwen' },
    { scope: 'agent:other/qwen', kind: 'agent', node: 'node', agent: 'qwen' },
    { scope: 'agent:node/qwen/extra', kind: 'agent', node: 'node', agent: 'qwen' },
    { scope: 'agent:node/openclaw', kind: 'agent', node: 'node', agent: 'other' },
  ];
  for (const identity of identities) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm1', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], {
      behavior: { whoami: { exit: 0, stdout: JSON.stringify(identity) + '\n' } },
    });
    const result = await runAdapter(adapterArgs(fake, token, [
      '--via', 'api', '--api-base', 'http://127.0.0.1:1/v1',
      '--model', 'm', '--once',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.notEqual(result.code, 0, JSON.stringify(identity));
    assert.match(result.stderr, /credential_invalid/, JSON.stringify(identity));
    const calls = readCalls(fake);
    assert.deepEqual(calls.map((c) => c.cmd), ['whoami'], JSON.stringify(identity));
    assertAllCallsCarryToken(calls, token);
  }
});

test('mismatched --agent fails startup after whoami and before inbox', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm1', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'qwen' });
  const result = await runAdapter(adapterArgs(fake, token, [
    '--agent', 'other', '--via', 'api', '--api-base', 'http://127.0.0.1:1/v1',
    '--model', 'm', '--once',
  ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /credential_invalid/);
  assert.match(result.stderr, /--agent/);
  const calls = readCalls(fake);
  assert.deepEqual(calls.map((c) => c.cmd), ['whoami']);
  assertAllCallsCarryToken(calls, token);
});

test('--via openclaw passes --agent main and sends its payload reply', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm4', from: 'beta', from_agent: 'mate', kind: 'msg.text', text: 'ping main session', state: 'AVAILABLE' },
  ], { agent: 'qwen' });
  const oc = writeFakeOpenclaw(dir, { replyText: 'pong from main session' });
  const result = await runAdapter(adapterArgs(fake, token, [
    '--agent', 'qwen', '--openclaw-bin', oc.bin, '--openclaw-model', 'qwen/qwen3.7-plus',
    '--once', '--claim-id', 'claim-oc',
  ]), { FAKE_A2A_DIR: dir });
  assert.equal(result.code, 0, result.stderr);
  const calls = readCalls(fake);
  assert.deepEqual(calls.map((c) => c.cmd), ['whoami', 'inbox', 'ack', 'send', 'complete']);
  assertAllCallsCarryToken(calls, token);
  assert.equal(calls[1].flags['--agent'], 'qwen');
  const send = calls.find((c) => c.cmd === 'send');
  assert.equal(send.flags['--to'], 'beta');
  assert.equal(send.flags['--reply-to'], 'm4');
  assert.equal(send.flags['--idem'], 'openclaw-adapter-reply-m4');
  assert.equal(send.flags['--from-agent'], 'qwen');
  assert.equal(send.sendText, 'pong from main session');
  const complete = calls.find((c) => c.cmd === 'complete');
  assert.equal(complete.flags['--outcome'], 'done');
  assert.equal(complete.flags['--claim-id'], 'claim-oc');
  assert.ok(calls.indexOf(send) < calls.indexOf(complete));
  assert.equal(calls.filter((c) => c.cmd === 'send').length, 1);
  const ocCalls = fs.readFileSync(oc.log, 'utf8').trim().split('\n');
  assert.equal(ocCalls.length, 1);
  assert.match(ocCalls[0], /^CALL agent --agent main --json --timeout 240 --message-file \S+/);
  assert.match(ocCalls[0], /--model qwen\/qwen3\.7-plus$/);
  const prompt = fs.readFileSync(oc.prompt, 'utf8');
  assert.match(prompt, /\[A2A \u6765\u4fe1/);
  assert.match(prompt, /from: beta\/mate/);
  assert.match(prompt, /ping main session/);

  await assert.rejects(
    execFileP(oc.bin, ['--json', '--timeout', '240', '--message-file', 'x'], { encoding: 'utf8' }),
    (err) => err.code !== 0,
  );
});

test('--openclaw-agent flag and environment select the OpenClaw agent', async () => {
  for (const mode of ['flag', 'env']) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-oc', from: 'beta', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'qwen' });
    const oc = writeFakeOpenclaw(dir, { replyText: 'pong' });
    const args = adapterArgs(fake, token, [
      '--agent', 'qwen', '--openclaw-bin', oc.bin, '--once',
    ]);
    const env = { FAKE_A2A_DIR: dir };
    if (mode === 'flag') args.push('--openclaw-agent', 'work');
    else env.A2A_ADAPTER_OPENCLAW_AGENT = 'ops';
    const result = await runAdapter(args, env);
    assert.equal(result.code, 0, result.stderr);
    const ocCalls = fs.readFileSync(oc.log, 'utf8').trim().split('\n');
    assert.equal(ocCalls.length, 1, mode);
    assert.match(ocCalls[0], mode === 'flag' ? /--agent work / : /--agent ops /);
  }
});

test('openclaw path rejects malformed, wrong-shape and raw-only replies', async () => {
  const cases = [
    ['malformed-json', { raw: 'not-json-SECRET_OC_RAW' }, 'openclaw_bad_output'],
    ['non-ok-status', { raw: { status: 'error', error: 'SECRET_OC_ERR', result: { payloads: [{ text: 'x' }] } } }, 'openclaw_bad_output'],
    ['missing-result', { raw: { status: 'ok' } }, 'openclaw_bad_output'],
    ['raw-only', { raw: { status: 'ok', result: { meta: { finalAssistantRawText: 'SECRET_OC_RAW_ONLY', finalAssistantVisibleText: 'VISIBLE' } } } }, 'openclaw_bad_output'],
    ['wrong-text-type', { raw: { status: 'ok', result: { payloads: [{ text: 42 }] } } }, 'openclaw_bad_output'],
    ['empty-reply', { raw: { status: 'ok', result: { payloads: [{ text: '   ' }], meta: { finalAssistantRawText: 'SECRET_FALLBACK' } } } }, 'openclaw_empty_reply'],
  ];
  for (const [name, ocOpts, expectedCode] of cases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-oc', from: 'beta', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'qwen' });
    const oc = writeFakeOpenclaw(dir, ocOpts);
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'qwen', '--openclaw-bin', oc.bin, '--once', '--claim-id', 'claim-bad-oc',
    ]), { FAKE_A2A_DIR: dir });
    assert.equal(result.code, 0, name + ': ' + result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.ok(!calls.some((c) => c.cmd === 'send'), name + ': must not send');
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.ok(complete, name);
    assert.equal(complete.flags['--outcome'], 'failed', name);
    assert.match(complete.flags['--text'], new RegExp('^' + expectedCode + ':'), name);
    assert.ok(!String(complete.flags['--text']).includes('(empty reply)'), name);
    assert.ok(!String(complete.flags['--text']).includes('SECRET'), name);
    assert.ok(!result.stderr.includes('SECRET'), name);
    assert.ok(!result.stdout.includes('SECRET'), name);
  }
});

test('openclaw failures never leak diagnostic secrets to stderr or completion text', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const secret = 'sk-live-SUPER_SECRET_OPENCLAW_DIAGNOSTIC_98765';
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-oc', from: 'beta', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'qwen' });
  const oc = writeFakeOpenclaw(dir, {
    fail: { exit: 1, stdout: 'stdout leak ' + secret + '\n', stderr: 'stderr leak ' + secret + '\n' },
  });
  const result = await runAdapter(adapterArgs(fake, token, [
    '--agent', 'qwen', '--openclaw-bin', oc.bin, '--once', '--claim-id', 'claim-secret-oc',
  ]), { FAKE_A2A_DIR: dir });
  assert.equal(result.code, 0, result.stderr);
  const calls = readCalls(fake);
  assertAllCallsCarryToken(calls, token);
  assert.ok(!calls.some((c) => c.cmd === 'send'));
  const complete = calls.find((c) => c.cmd === 'complete');
  assert.equal(complete.flags['--outcome'], 'failed');
  assert.match(complete.flags['--text'], /^openclaw_invocation_failed: /);
  assert.ok(!complete.flags['--text'].includes(secret));
  assert.ok(!result.stderr.includes(secret), result.stderr);
  assert.ok(!result.stdout.includes(secret), result.stdout);
});

test('mailbox diagnostics with secrets are never leaked to stderr or completion text', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const secret = 'sk-live-SUPER_SECRET_MAILBOX_DIAGNOSTIC_24680';
  const fake = writeFakeCli(dir, [
    { msg_id: 'm1', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: {
      send: {
        exit: 1,
        stdout: JSON.stringify({ error: 'CONFLICT', msg_id: 'orig', message: secret }) + '\n',
        stderr: 'a2a send: CONFLICT ' + secret + '\n',
      },
    },
  });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-secret-a2a',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.equal(complete.flags['--outcome'], 'failed');
    assert.match(complete.flags['--text'], /^mailbox_send_failed: /);
    assert.ok(!complete.flags['--text'].includes(secret));
    assert.ok(!result.stderr.includes(secret), result.stderr);
    assert.ok(!result.stdout.includes(secret), result.stdout);
  } finally {
    await api.close();
  }
});

test('API path rejects malformed, wrong-shape and empty responses', async () => {
  const cases = [
    ['malformed-json', { raw: 'not-json-SECRET_API_RAW' }, 'api_bad_output'],
    ['missing-choices', { raw: {} }, 'api_bad_output'],
    ['empty-choices', { raw: { choices: [] } }, 'api_bad_output'],
    ['bad-choice', { raw: { choices: [null] } }, 'api_bad_output'],
    ['missing-message', { raw: { choices: [{}] } }, 'api_bad_output'],
    ['wrong-content-type', { raw: { choices: [{ message: { content: 42 } }] } }, 'api_bad_output'],
    ['empty-content', { raw: { choices: [{ message: { content: '   ' } }] } }, 'api_empty_reply'],
  ];
  for (const [name, apiOpts, expectedCode] of cases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-api', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw' });
    const api = await startChatApi(apiOpts);
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-bad-api',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.equal(result.code, 0, name + ': ' + result.stderr);
      const calls = readCalls(fake);
      assertAllCallsCarryToken(calls, token);
      assert.ok(!calls.some((c) => c.cmd === 'send'), name + ': must not send');
      const complete = calls.find((c) => c.cmd === 'complete');
      assert.ok(complete, name);
      assert.equal(complete.flags['--outcome'], 'failed', name);
      assert.match(complete.flags['--text'], new RegExp('^' + expectedCode + ':'), name);
      assert.ok(!String(complete.flags['--text']).includes('(empty reply)'), name);
      assert.ok(!String(complete.flags['--text']).includes('SECRET'), name);
      assert.ok(!result.stderr.includes('SECRET'), name);
      assert.ok(!result.stdout.includes('SECRET'), name);
    } finally {
      await api.close();
    }
  }
});

test('API HTTP errors fail with a bounded code and never leak the response body', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const secret = 'sk-live-SUPER_SECRET_HTTP_BODY_13579';
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-api', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'openclaw' });
  const api = await startChatApi({ status: 500, bodyText: 'provider error ' + secret });
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-http',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.ok(!calls.some((c) => c.cmd === 'send'));
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.equal(complete.flags['--outcome'], 'failed');
    assert.match(complete.flags['--text'], /^api_http_error: /);
    assert.ok(!complete.flags['--text'].includes(secret));
    assert.ok(!result.stderr.includes(secret), result.stderr);
    assert.ok(!result.stdout.includes(secret), result.stdout);
  } finally {
    await api.close();
  }
});

test('API stalled response is aborted by --api-timeout-ms', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-stall', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'openclaw' });
  const api = await startChatApi({
    handler: (req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.write('{"choices":[');
    },
  });
  try {
    const started = Date.now();
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--api-timeout-ms', '200', '--once', '--claim-id', 'claim-stall',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    const elapsed = Date.now() - started;
    assert.equal(result.code, 0, result.stderr);
    assert.ok(elapsed < 10000, 'adapter should abort promptly, took ' + elapsed + 'ms');
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.ok(!calls.some((c) => c.cmd === 'send'));
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.equal(complete.flags['--outcome'], 'failed');
    assert.match(complete.flags['--text'], /^api_timeout: /);
  } finally {
    await api.close();
  }
});

test('API oversized response fails with api_too_large', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-big', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], { agent: 'openclaw' });
  const api = await startChatApi({
    handler: (req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const chunk = Buffer.alloc(64 * 1024, 0x61);
      let sent = 0;
      const pump = () => {
        while (sent < 20) {
          sent++;
          if (!res.write(chunk)) {
            res.once('drain', pump);
            return;
          }
        }
        try { res.end(); } catch {}
      };
      pump();
    },
  });
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-large',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.ok(!calls.some((c) => c.cmd === 'send'));
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.equal(complete.flags['--outcome'], 'failed');
    assert.match(complete.flags['--text'], /^api_too_large: /);
  } finally {
    await api.close();
  }
});

test('ack failure leaves the row without complete', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const secret = 'SECRET_ACK_DIAGNOSTIC';
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-ack', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: {
      ack: { exit: 1, stderr: 'claim conflict ' + secret + '\n' },
    },
  });
  const api = await startChatApi('unused');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-ack-fail',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assert.deepEqual(calls.map((c) => c.cmd), ['whoami', 'inbox', 'ack']);
    assertAllCallsCarryToken(calls, token);
    assert.equal(calls[2].flags['--claim-id'], 'claim-ack-fail');
    assert.match(result.stderr, /mailbox_ack_failed/);
    assert.ok(!result.stderr.includes(secret));
    assert.equal(api.seen.length, 0);
  } finally {
    await api.close();
  }
});

test('malformed or non-TAKEN ack confirmation fails without complete', async () => {
  const cases = [
    ['empty-output', { exit: 0, stdout: '' }],
    ['malformed-text', { exit: 0, stdout: 'TAKEN\n' }],
    ['empty-object', { exit: 0, stdout: '{}\n' }],
    ['available-state', { exit: 0, stdout: JSON.stringify({ msg_id: 'm-ack', state: 'AVAILABLE' }) + '\n' }],
    ['missing-state', { exit: 0, stdout: JSON.stringify({ msg_id: 'm-ack' }) + '\n' }],
    ['wrong-msg-id', { exit: 0, stdout: JSON.stringify({ msg_id: 'other', state: 'TAKEN' }) + '\n' }],
    ['error-json', { exit: 0, stdout: JSON.stringify({ error: 'CONFLICT', msg_id: 'm-ack', state: 'TAKEN' }) + '\n' }],
  ];
  for (const [name, ackBehavior] of cases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-ack', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw', behavior: { ack: ackBehavior } });
    const api = await startChatApi('unused');
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-ack-bad',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.equal(result.code, 0, name + ': ' + result.stderr);
      const calls = readCalls(fake);
      assertAllCallsCarryToken(calls, token);
      assert.deepEqual(calls.map((c) => c.cmd), ['whoami', 'inbox', 'ack'], name);
      assert.match(result.stderr, /mailbox_ack_failed/, name);
      assert.equal(api.seen.length, 0, name);
    } finally {
      await api.close();
    }
  }
});

test('ignored rows with ack failure also have no complete', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'r-ack', from: 'alpha', kind: 'msg.reply', text: 'ok', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: { ack: { exit: 1, stderr: 'CONFLICT\n' } },
  });
  const result = await runAdapter(adapterArgs(fake, token, [
    '--agent', 'openclaw', '--via', 'api', '--api-base', 'http://127.0.0.1:1/v1',
    '--model', 'm', '--once',
  ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
  assert.equal(result.code, 0, result.stderr);
  const calls = readCalls(fake);
  assert.deepEqual(calls.map((c) => c.cmd), ['whoami', 'inbox', 'ack']);
  assertAllCallsCarryToken(calls, token);
  assert.match(result.stderr, /mailbox_ack_failed/);
});

test('send conflict or unstructured diagnostic fails as mailbox_send_failed', async () => {
  const cases = [
    ['exit1-conflict-json', {
      exit: 1,
      stdout: JSON.stringify({ error: 'CONFLICT', msg_id: 'orig' }) + '\n',
      stderr: 'a2a send: CONFLICT\n',
    }],
    ['exit0-plain-conflict-diagnostic', { exit: 0, stdout: 'CONFLICT already sent\n', stderr: '' }],
    ['exit0-error-json', { exit: 0, stdout: JSON.stringify({ error: 'CONFLICT', msg_id: 'orig' }) + '\n' }],
    ['exit0-conflict-status-json', { exit: 0, stdout: JSON.stringify({ status: 409, code: 'CONFLICT', msg_id: 'orig' }) + '\n' }],
    ['exit0-missing-msg-id', { exit: 0, stdout: JSON.stringify({ state: 'QUEUED' }) + '\n' }],
    ['exit0-missing-state', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig' }) + '\n' }],
    ['exit0-empty-output', { exit: 0, stdout: '' }],
    ['exit0-bad-state-type', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig', state: 7 }) + '\n' }],
    ['exit0-empty-state', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig', state: '   ' }) + '\n' }],
    ['exit0-failed-undelivered', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig', state: 'FAILED_UNDELIVERED' }) + '\n' }],
    ['exit0-rejected', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig', state: 'REJECTED' }) + '\n' }],
    ['exit0-expired', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig', state: 'EXPIRED' }) + '\n' }],
    ['exit0-unknown-state', { exit: 0, stdout: JSON.stringify({ msg_id: 'orig', state: 'BOGUS' }) + '\n' }],
  ];
  for (const [name, sendBehavior] of cases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-send', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw', behavior: { send: sendBehavior } });
    const api = await startChatApi('pong');
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-send-fail',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.equal(result.code, 0, name + ': ' + result.stderr);
      const calls = readCalls(fake);
      assertAllCallsCarryToken(calls, token);
      assert.equal(calls.filter((c) => c.cmd === 'send').length, 1, name);
      const complete = calls.find((c) => c.cmd === 'complete');
      assert.ok(complete, name);
      assert.equal(complete.flags['--outcome'], 'failed', name);
      assert.match(complete.flags['--text'], /^mailbox_send_failed: /, name);
      assert.ok(!calls.some((c) => c.cmd === 'complete' && c.flags['--outcome'] === 'done'), name);
    } finally {
      await api.close();
    }
  }
});

test('structured same-body send replay is accepted as successful delivery', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-replay', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: {
      send: {
        exit: 0,
        stdout: JSON.stringify({
          msg_id: 'original-reply-id',
          state: 'QUEUED',
          deadline: '2030-01-01T00:00:00Z',
          path: { mode: 'direct', reason: '' },
        }) + '\n',
      },
    },
  });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-replay',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.equal(calls.filter((c) => c.cmd === 'send').length, 1);
    const send = calls.find((c) => c.cmd === 'send');
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.ok(calls.indexOf(send) < calls.indexOf(complete));
    assert.equal(complete.flags['--outcome'], 'done');
    assert.equal(complete.flags['--text'], 'answered');
    assert.equal(complete.flags['--claim-id'], 'claim-replay');
  } finally {
    await api.close();
  }
});

test('send replay with FAILED_UNDELIVERED completes the inbound row failed, not done', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-replay-failed', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: {
      send: {
        exit: 0,
        stdout: JSON.stringify({ msg_id: 'original-reply-id', state: 'FAILED_UNDELIVERED' }) + '\n',
      },
    },
  });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-replay-failed',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.equal(calls.filter((c) => c.cmd === 'send').length, 1);
    const complete = calls.find((c) => c.cmd === 'complete');
    assert.ok(complete);
    assert.equal(complete.flags['--outcome'], 'failed');
    assert.match(complete.flags['--text'], /^mailbox_send_failed: /);
    assert.ok(!calls.some((c) => c.cmd === 'complete' && c.flags['--outcome'] === 'done'));
  } finally {
    await api.close();
  }
});

test('complete failures after a successful send retry done and never send failed', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const secret = 'SECRET_COMPLETE_DIAGNOSTIC';
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-complete', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: {
      complete: [
        { exit: 1, stderr: 'transient ' + secret + '\n' },
        { exit: 1, stderr: 'transient again ' + secret + '\n' },
      ],
    },
  });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-retry',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.equal(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    const sends = calls.filter((c) => c.cmd === 'send');
    const completes = calls.filter((c) => c.cmd === 'complete');
    assert.equal(sends.length, 1);
    assert.equal(completes.length, 3);
    for (const complete of completes) {
      assert.equal(complete.flags['--outcome'], 'done');
      assert.equal(complete.flags['--text'], 'answered');
      assert.equal(complete.flags['--claim-id'], 'claim-retry');
      assert.ok(calls.indexOf(sends[0]) < calls.indexOf(complete));
    }
    assert.ok(!result.stderr.includes(secret));
  } finally {
    await api.close();
  }
});

test('exhausted complete retries stay bounded and never report failed after send success', async () => {
  const dir = tempDir();
  const token = makeToken(dir);
  const secret = 'SECRET_COMPLETE_ALWAYS';
  const fake = writeFakeCli(dir, [
    { msg_id: 'm-complete-all', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ], {
    agent: 'openclaw',
    behavior: {
      complete: { exit: 1, stderr: 'complete failed ' + secret + '\n' },
    },
  });
  const api = await startChatApi('pong');
  try {
    const result = await runAdapter(adapterArgs(fake, token, [
      '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
      '--model', 'fake-model', '--once', '--claim-id', 'claim-retry-all',
    ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
    assert.notEqual(result.code, 0, result.stderr);
    const calls = readCalls(fake);
    assertAllCallsCarryToken(calls, token);
    assert.equal(calls.filter((c) => c.cmd === 'send').length, 1);
    const completes = calls.filter((c) => c.cmd === 'complete');
    assert.ok(completes.length >= 2 && completes.length <= 3, 'bounded retries: ' + completes.length);
    for (const complete of completes) {
      assert.equal(complete.flags['--outcome'], 'done');
      assert.equal(complete.flags['--text'], 'answered');
    }
    assert.match(result.stderr, /mailbox_complete_failed/);
    assert.ok(!result.stderr.includes(secret));
  } finally {
    await api.close();
  }
});

test('malformed or mismatched complete success output fails after bounded retries', async () => {
  const cases = [
    ['empty-output', { exit: 0, stdout: '' }],
    ['malformed-text', { exit: 0, stdout: 'COMPLETED\n' }],
    ['empty-object', { exit: 0, stdout: '{}\n' }],
    ['wrong-msg-id', { exit: 0, stdout: JSON.stringify({ msg_id: 'other', state: 'COMPLETED' }) + '\n' }],
    ['missing-msg-id', { exit: 0, stdout: JSON.stringify({ state: 'COMPLETED' }) + '\n' }],
    ['wrong-state', { exit: 0, stdout: JSON.stringify({ msg_id: 'm-complete-bad', state: 'TAKEN' }) + '\n' }],
    ['conflict-json', { exit: 0, stdout: JSON.stringify({ status: 409, code: 'CONFLICT', msg_id: 'm-complete-bad' }) + '\n' }],
    ['error-json', { exit: 0, stdout: JSON.stringify({ error: 'FAILED', msg_id: 'm-complete-bad', state: 'COMPLETED' }) + '\n' }],
  ];
  for (const [name, completeBehavior] of cases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-complete-bad', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw', behavior: { complete: completeBehavior } });
    const api = await startChatApi('pong');
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-complete-bad',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.notEqual(result.code, 0, name + ': ' + result.stderr);
      const calls = readCalls(fake);
      assertAllCallsCarryToken(calls, token);
      assert.equal(calls.filter((c) => c.cmd === 'send').length, 1, name);
      const completes = calls.filter((c) => c.cmd === 'complete');
      assert.equal(completes.length, 3, name);
      for (const complete of completes) {
        assert.equal(complete.flags['--outcome'], 'done', name);
        assert.equal(complete.flags['--text'], 'answered', name);
      }
      assert.match(result.stderr, /mailbox_complete_failed/, name);
      assert.ok(!result.stderr.includes('[openclaw-adapter] done msg='), name);
    } finally {
      await api.close();
    }
  }
});

test('raw ALREADY_COMPLETED diagnostics are not accepted as completion', async () => {
  const cases = [
    ['raw-stdout', { exit: 0, stdout: 'ALREADY_COMPLETED\n', stderr: '' }],
    ['raw-stderr', { exit: 1, stdout: '', stderr: 'complete failed: ALREADY_COMPLETED\n' }],
    ['raw-both', { exit: 1, stdout: 'ALREADY_COMPLETED\n', stderr: 'ALREADY_COMPLETED\n' }],
    ['error-field-json', { exit: 0, stdout: JSON.stringify({ error: 'ALREADY_COMPLETED' }) + '\n', stderr: '' }],
    ['wrong-case-code', { exit: 0, stdout: JSON.stringify({ code: 'already_completed' }) + '\n', stderr: '' }],
  ];
  for (const [name, completeBehavior] of cases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-complete-raw', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw', behavior: { complete: completeBehavior } });
    const api = await startChatApi('pong');
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-complete-raw',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.notEqual(result.code, 0, name + ': ' + result.stderr);
      const calls = readCalls(fake);
      assertAllCallsCarryToken(calls, token);
      assert.equal(calls.filter((c) => c.cmd === 'send').length, 1, name);
      const completes = calls.filter((c) => c.cmd === 'complete');
      assert.equal(completes.length, 3, name);
      assert.match(result.stderr, /mailbox_complete_failed/, name);
      assert.ok(!result.stderr.includes('[openclaw-adapter] done msg='), name);
    } finally {
      await api.close();
    }
  }
});

test('documented ALREADY_COMPLETED response is the only accepted idempotent completion', async () => {
  const accept = { exit: 0, stdout: JSON.stringify({ status: 409, code: 'ALREADY_COMPLETED' }) + '\n', stderr: '' };
  {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-complete-idem', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw', behavior: { complete: accept } });
    const api = await startChatApi('pong');
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-complete-idem',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.equal(result.code, 0, 'documented replay: ' + result.stderr);
      const calls = readCalls(fake);
      assertAllCallsCarryToken(calls, token);
      assert.equal(calls.filter((c) => c.cmd === 'send').length, 1, 'documented replay');
      const completes = calls.filter((c) => c.cmd === 'complete');
      assert.equal(completes.length, 1, 'documented replay');
      assert.equal(completes[0].flags['--outcome'], 'done', 'documented replay');
      assert.match(result.stderr, /done msg=m-complete-idem/, 'documented replay');
    } finally {
      await api.close();
    }
  }
  const rejectCases = [
    ['stderr-only-exit1', { exit: 1, stdout: '', stderr: JSON.stringify({ code: 'ALREADY_COMPLETED' }) + '\n' }],
    ['stderr-json-exit0', { exit: 0, stdout: '', stderr: JSON.stringify({ status: 409, code: 'ALREADY_COMPLETED' }) + '\n' }],
    ['contradictory-status', { exit: 0, stdout: JSON.stringify({ status: 200, code: 'ALREADY_COMPLETED' }) + '\n', stderr: '' }],
    ['extra-field', { exit: 0, stdout: JSON.stringify({ status: 409, code: 'ALREADY_COMPLETED', msg_id: 'other' }) + '\n', stderr: '' }],
  ];
  for (const [name, completeBehavior] of rejectCases) {
    const dir = tempDir();
    const token = makeToken(dir);
    const fake = writeFakeCli(dir, [
      { msg_id: 'm-complete-idem', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
    ], { agent: 'openclaw', behavior: { complete: completeBehavior } });
    const api = await startChatApi('pong');
    try {
      const result = await runAdapter(adapterArgs(fake, token, [
        '--agent', 'openclaw', '--via', 'api', '--api-base', api.url,
        '--model', 'fake-model', '--once', '--claim-id', 'claim-complete-idem',
      ]), { FAKE_A2A_DIR: dir, A2A_ADAPTER_API_KEY: 'test-key' });
      assert.notEqual(result.code, 0, name + ': expected nonzero exit');
      assert.match(result.stderr, /mailbox_complete_failed/, name);
      const calls = readCalls(fake);
      assert.equal(calls.filter((c) => c.cmd === 'complete').length, 3, name);
    } finally {
      await api.close();
    }
  }
});
