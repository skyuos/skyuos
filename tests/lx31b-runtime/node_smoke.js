'use strict';

const assert = require('assert');
const fs = require('fs');
const net = require('net');
const childProcess = require('child_process');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');

if (!isMainThread) {
  parentPort.postMessage({ doubled: workerData.value * 2 });
  return;
}

function report(name) {
  console.log(`LX31B_NODE_CASE ${name}: TPASS`);
}

async function main() {
  // 1. Files
  const p = '/tmp_node_smoke.txt';
  const payload = 'skyuos-node22-ok';
  fs.writeFileSync(p, payload);
  assert.strictEqual(fs.readFileSync(p, 'utf8'), payload);
  assert.strictEqual(fs.statSync(p).size, payload.length);
  fs.unlinkSync(p);
  report('files_fs');

  // 2. Child process (fork + execve + pipe + waitpid)
  const res = childProcess.spawnSync(
    process.execPath,
    ['-e', 'process.stdout.write("child-ok")'],
    { encoding: 'utf8', env: { UV_USE_IO_URING: '0', PATH: '/usr/bin:/bin' } },
  );
  assert.strictEqual(res.status, 0, `child exit=${res.status} err=${res.error}`);
  assert.strictEqual(res.stdout, 'child-ok');
  report('child_process');

  // 3. Worker threads
  const workerVal = await new Promise((resolve, reject) => {
    const w = new Worker(__filename, { workerData: { value: 21 } });
    w.once('message', resolve);
    w.once('error', reject);
    w.once('exit', (code) => {
      if (code !== 0) reject(new Error(`worker exit ${code}`));
    });
  });
  assert.strictEqual(workerVal.doubled, 42);
  report('worker_threads');

  // 4. Timers (setTimeout)
  const t0 = process.hrtime.bigint();
  const fired = await new Promise((resolve) => {
    setTimeout(() => resolve(true), 50);
  });
  const dtMs = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.strictEqual(fired, true);
  assert.ok(dtMs >= 30, `setTimeout returned too early: ${dtMs.toFixed(2)}ms`);
  report('timers_settimeout');

  // 5. Loopback TCP (net 127.0.0.1)
  await new Promise((resolve, reject) => {
    const server = net.createServer((sock) => {
      sock.once('data', (chunk) => {
        sock.end(Buffer.concat([Buffer.from('echo:'), chunk]));
      });
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const client = net.connect({ host: '127.0.0.1', port }, () => {
        client.write('node-loopback');
      });
      const chunks = [];
      client.on('data', (c) => chunks.push(c));
      client.on('end', () => {
        server.close(() => {
          try {
            assert.strictEqual(Buffer.concat(chunks).toString('utf8'), 'echo:node-loopback');
            resolve();
          } catch (e) {
            reject(e);
          }
        });
      });
      client.on('error', reject);
    });
  });
  report('net_loopback_tcp');

  console.log('LX31B_NODE_SUMMARY: 5/5 TPASS');
}

main().catch((err) => {
  console.error('LX31B_NODE_FAIL:', err);
  process.exit(1);
});
