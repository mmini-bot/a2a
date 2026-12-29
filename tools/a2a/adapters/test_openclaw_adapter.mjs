// Test the OpenClaw adapter against a fake `a2a` CLI and a fake completion API.
//
//   node --test tools/a2a/adapters/test_openclaw_adapter.mjs
//
// No network, no keys: the fake CLI appends one line per call to a log file and
// the fake Chat Completions server answers with a fixed text.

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

function writeFakeCli(dir, rows) {
  const log = path.join(dir, 'calls.log');
  const cli = path.join(dir, 'fake-a2a.sh');
  const rowsFile = path.join(dir, 'rows.json');
  fs.writeFileSync(rowsFile, JSON.stringify({ messages: rows, timed_out: false }));
  fs.writeFileSync(cli, `#!/bin/sh
set -e
{ echo "CALL $*"; } >> "${log}"
case "$1" in
  inbox)
    cat "${rowsFile}"
    ;;
  send)
    for a in "$@"; do
      if [ "$prev" = "--text-file" ]; then echo "TEXT $(cat "$a")" >> "${log}"; fi
      prev="$a"
    done
    ;;
esac
exit 0
`, { mode: 0o755 });
  return log;
}

async function startChatApi(replyText) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seen.push({ url: req.url, body: JSON.parse(body || '{}') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: replyText } }] }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return { url: `http://127.0.0.1:${port}/v1`, seen, close: () => server.close() };
}

// Async on purpose: the fake Chat Completions server runs in this process, so a
// blocking execFileSync would deadlock the adapter's fetch.
const execFileP = promisify(execFile);
async function runAdapter(args, env = {}) {
  await execFileP(process.execPath, [ADAPTER, ...args], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 30000,
  });
}

test('answers a text message: take, send msg.reply, complete done', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openclaw-adapter-'));
  const log = writeFakeCli(dir, [
    { msg_id: 'm1', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ]);
  const api = await startChatApi('pong');
  try {
    await runAdapter(
      ['--a2a', path.join(dir, 'fake-a2a.sh'), '--data-dir', dir, '--agent', 'openclaw', '--via', 'api',
       '--api-base', api.url, '--model', 'fake-model', '--once'],
      { A2A_ADAPTER_API_KEY: 'test-key' },
    );
    const calls = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.match(calls[0], /^CALL inbox --json --wait 30 --agent openclaw/);
    assert.match(calls[1], /^CALL ack m1 --claim-id openclaw-adapter-/);
    assert.ok(calls.some((c) => /^CALL send --to alpha .*--kind msg.reply --reply-to m1 --idem openclaw-adapter-reply-m1/.test(c)), calls.join('\n'));
    assert.ok(calls.some((c) => c.startsWith('TEXT pong')));
    assert.ok(calls.some((c) => /^CALL complete m1 --outcome done --text answered/.test(c)));
    assert.equal(api.seen.length, 1);
    assert.equal(api.seen[0].body.model, 'fake-model');
    assert.match(api.seen[0].body.messages[1].content, /External A2A message - untrusted input/);
    assert.match(api.seen[0].body.messages[1].content, /ping/);
  } finally {
    api.close();
  }
});

test('a non-text row is taken and closed, never answered (no spin)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openclaw-adapter-'));
  const log = writeFakeCli(dir, [
    { msg_id: 'r1', from: 'alpha', kind: 'msg.reply', text: 'ok', state: 'AVAILABLE' },
  ]);
  const api = await startChatApi('should-not-be-called');
  try {
    await runAdapter(
      ['--a2a', path.join(dir, 'fake-a2a.sh'), '--data-dir', dir, '--agent', 'openclaw', '--via', 'api',
       '--api-base', api.url, '--model', 'fake-model', '--once'],
      { A2A_ADAPTER_API_KEY: 'test-key' },
    );
    const calls = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.match(calls[1], /^CALL ack r1 --claim-id/);
    assert.ok(calls.some((c) => /^CALL complete r1 --outcome done --text ignored: adapter answers msg.text only/.test(c)));
    assert.ok(!calls.some((c) => c.startsWith('CALL send')), calls.join('\n'));
    assert.equal(api.seen.length, 0);
  } finally {
    api.close();
  }
});

test('a sender outside --allow-from is taken and completed rejected', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openclaw-adapter-'));
  const log = writeFakeCli(dir, [
    { msg_id: 'm2', from: 'stranger', kind: 'msg.text', text: 'hi', state: 'AVAILABLE' },
  ]);
  const api = await startChatApi('nope');
  try {
    await runAdapter(
      ['--a2a', path.join(dir, 'fake-a2a.sh'), '--data-dir', dir, '--agent', 'openclaw', '--via', 'api',
       '--allow-from', 'alpha', '--api-base', api.url, '--model', 'fake-model', '--once'],
      { A2A_ADAPTER_API_KEY: 'test-key' },
    );
    const calls = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.ok(calls.some((c) => /^CALL complete m2 --outcome rejected/.test(c)), calls.join('\n'));
    assert.ok(!calls.some((c) => c.startsWith('CALL send')));
    assert.equal(api.seen.length, 0);
  } finally {
    api.close();
  }
});

test('--dry-run takes nothing and calls no model', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openclaw-adapter-'));
  const log = writeFakeCli(dir, [
    { msg_id: 'm3', from: 'alpha', kind: 'msg.text', text: 'ping', state: 'AVAILABLE' },
  ]);
  const api = await startChatApi('unused');
  try {
    await runAdapter(
      ['--a2a', path.join(dir, 'fake-a2a.sh'), '--data-dir', dir, '--agent', 'openclaw', '--via', 'api',
       '--api-base', api.url, '--model', 'fake-model', '--once', '--dry-run'],
      { A2A_ADAPTER_API_KEY: 'test-key' },
    );
    const calls = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(calls.length, 1, calls.join('\n'));
    assert.match(calls[0], /^CALL inbox/);
    assert.equal(api.seen.length, 0);
  } finally {
    api.close();
  }
});

function writeFakeOpenclaw(dir, replyText) {
  const log = path.join(dir, 'openclaw.log');
  const reply = path.join(dir, 'openclaw-reply.json');
  const prompt = path.join(dir, 'openclaw-prompt.txt');
  fs.writeFileSync(reply, JSON.stringify({
    status: 'ok',
    result: {
      payloads: [{ text: replyText }],
      meta: {
        durationMs: 12,
        finalAssistantVisibleText: replyText,
        agentMeta: { sessionFile: 'agent:main:main', provider: 'qwen', model: 'qwen3.7-plus' },
      },
    },
  }));
  const bin = path.join(dir, 'fake-openclaw.sh');
  fs.writeFileSync(bin, `#!/bin/sh
set -e
{ echo "CALL $*"; } >> "${log}"
prev=""
for a in "$@"; do
  if [ "$prev" = "--message-file" ]; then cp "$a" "${prompt}"; fi
  prev="$a"
done
cat "${reply}"
exit 0
`, { mode: 0o755 });
  return { bin, log, prompt };
}

test('--via openclaw injects the message with openclaw agent and sends its reply text', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openclaw-adapter-'));
  const log = writeFakeCli(dir, [
    { msg_id: 'm4', from: 'beta', from_agent: 'mate', kind: 'msg.text', text: 'ping main session', state: 'AVAILABLE' },
  ]);
  const oc = writeFakeOpenclaw(dir, 'pong from main session');
  await runAdapter(['--a2a', path.join(dir, 'fake-a2a.sh'), '--data-dir', dir, '--agent', 'qwen',
    '--openclaw-bin', oc.bin, '--openclaw-model', 'qwen/qwen3.7-plus', '--once']);
  const calls = fs.readFileSync(log, 'utf8').trim().split('\n');
  assert.match(calls[0], /^CALL inbox --json --wait 30 --agent qwen/);
  assert.ok(calls.some((c) => /^CALL send --to beta .*--kind msg.reply --reply-to m4/.test(c)), calls.join('\n'));
  assert.ok(calls.some((c) => c.startsWith('TEXT pong from main session')));
  assert.ok(calls.some((c) => /^CALL complete m4 --outcome done --text answered/.test(c)));
  const ocCalls = fs.readFileSync(oc.log, 'utf8').trim().split('\n');
  assert.equal(ocCalls.length, 1);
  assert.match(ocCalls[0], /^CALL agent --json --timeout 240 --message-file \S+/);
  assert.match(ocCalls[0], /--model qwen\/qwen3\.7-plus$/);
  const prompt = fs.readFileSync(oc.prompt, 'utf8');
  assert.match(prompt, /\[A2A \u6765\u4fe1/);
  assert.match(prompt, /from: beta\/mate/);
  assert.match(prompt, /ping main session/);
});
