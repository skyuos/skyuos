'use strict';
// LX31c 5-domain smoke test for unmodified Alpine Linux musl nodejs (v22).

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { Worker, isMainThread, workerData, parentPort } = require('node:worker_threads');

if (!isMainThread) {
  const sum = workerData.reduce((a, b) => a + b, 0);
  parentPort.postMessage(sum);
  process.exit(0);
}

function testFiles() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lx31c-node-'));
  try {
    const f = path.join(dir, 'blob.bin');
    const payload = crypto.randomBytes(4096);
    fs.writeFileSync(f, payload);
    const got = fs.readFileSync(f);
    assert.deepEqual(got, payload);
    fs.renameSync(f, f + '.2');
    assert.equal(fs.existsSync(f + '.2'), true);
    fs.unlinkSync(f + '.2');
  } finally {
    fs.rmdirSync(dir);
  }
  console.log('lx31c-node: files OK');
}

function testProcesses() {
  const out = execFileSync(process.execPath, ['-e', 'console.log(process.pid)'], {
    encoding: 'utf8',
  }).trim();
  assert.ok(Number(out) > 0 && Number(out) !== process.pid);
  console.log('lx31c-node: processes OK');
}

async function testThreads() {
  const res = await new Promise((resolve, reject) => {
    const w = new Worker(__filename, { workerData: [1, 2, 3, 4, 5] });
    w.once('message', resolve);
    w.once('error', reject);
  });
  assert.equal(res, 15);
  console.log('lx31c-node: threads OK');
}

async function testTimers() {
  const t0 = process.hrtime.bigint();
  await new Promise((r) => setTimeout(r, 25));
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(elapsedMs >= 15, `timer fired too early: ${elapsedMs}ms`);
  console.log('lx31c-node: timers OK');
}

async function httpGet(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.setTimeout(10000, () => req.destroy(new Error('timeout')));
  });
}

async function testSockets() {
  const server = http.createServer((req, res) => {
    const body = Buffer.from('skyuos-lx31c-node-loopback-ok');
    res.writeHead(200, { 'Content-Length': body.length });
    res.end(body);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const r = await httpGet(`http://127.0.0.1:${port}/`);
    assert.equal(r.status, 200);
    assert.equal(r.body.toString('utf8'), 'skyuos-lx31c-node-loopback-ok');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  const extUrl = process.env.LX31C_HTTP_URL;
  if (extUrl) {
    const r = await httpGet(extUrl);
    assert.equal(r.status, 200);
    assert.ok(r.body.toString('utf8').includes('LX31C_NET_OK'));
    console.log(`lx31c-node: live virtio-net HTTP OK (${extUrl})`);
  }
  console.log('lx31c-node: sockets OK');
}

async function main() {
  testFiles();
  testProcesses();
  await testThreads();
  await testTimers();
  await testSockets();
  console.log('LX31C_NODE_MUSL_SMOKE_OK');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
