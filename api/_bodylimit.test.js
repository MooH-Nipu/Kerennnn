'use strict';
/**
 * Regression: multipart uploads must survive the async identity revalidation.
 *
 * The pre-auth multipart byte counter attaches a 'data' listener, which puts the
 * request into flowing mode. Every route awaits revalidateRequestIdentity() before
 * the busboy handler pipes the request, so unpaused bytes drained and were
 * discarded — busboy saw a truncated form and answered
 * 400 "Unexpected end of form" on every EOD upload.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const busboy = require('busboy');

const { multipartGuard, MULTIPART_MAX_BYTES } = require('./_bodylimit');

// Mirrors the real wiring: guard middleware, then a route that awaits an async
// identity check before piping the request into busboy.
function buildApp({ pauseAfterAuthCheck = false } = {}) {
  const app = express();
  app.use((req, res, next) => {
    if (req.is('multipart/form-data')) return multipartGuard(req, res, next);
    express.json({ limit: '512kb' })(req, res, next);
  });
  app.post('/upload', async (req, res) => {
    if (pauseAfterAuthCheck) req.pause();
    await new Promise((r) => setTimeout(r, 25)); // stands in for the DB roundtrip
    const files = {};
    try {
      await new Promise((resolve, reject) => {
        const bb = busboy({
          headers: req.headers,
          limits: { parts: 12, fields: 6, fieldSize: 8 * 1024, files: 4, fileSize: 12 * 1024 * 1024 },
        });
        bb.on('file', (name, file) => {
          const chunks = [];
          file.on('data', (d) => chunks.push(d));
          file.on('limit', () => file.resume());
          file.on('end', () => { files[name] = Buffer.concat(chunks); });
        });
        bb.on('field', () => {});
        bb.on('finish', resolve);
        bb.on('error', reject);
        req.pipe(bb);
      });
      res.json({ ok: true, bytes: files.dci ? files.dci.length : 0 });
    } catch (e) {
      res.status(400).json({ error: e.message || 'Failed to parse multipart body.' });
    }
  });
  return app;
}

function body(bytes) {
  return Buffer.concat([
    Buffer.from('--B\r\nContent-Disposition: form-data; name="report_date"\r\n\r\n2026-11-29\r\n'),
    Buffer.from('--B\r\nContent-Disposition: form-data; name="dci"; filename="a.csv"\r\nContent-Type: text/csv\r\n\r\n'),
    Buffer.alloc(bytes, 'a'),
    Buffer.from('\r\n--B--\r\n'),
  ]);
}

async function post(app, payload, { chunked = false } = {}) {
  const srv = app.listen(0);
  await new Promise((r) => srv.once('listening', r));
  const { port } = srv.address();
  try {
    const headers = { 'content-type': 'multipart/form-data; boundary=B' };
    if (chunked) headers['transfer-encoding'] = 'chunked';
    else headers['content-length'] = String(payload.length);
    return await new Promise((resolve) => {
      const req = http.request({ port, path: '/upload', method: 'POST', headers }, (res) => {
        let data = '';
        res.on('data', (c) => { data += c; });
        res.on('end', () => resolve({ status: res.statusCode, text: data }));
      });
      req.on('error', (e) => resolve({ status: 0, text: e.message }));
      req.end(payload);
    });
  } finally {
    srv.closeAllConnections();
    srv.close();
  }
}

for (const chunked of [false, true]) {
  const label = chunked ? 'chunked' : 'content-length';
  test(`EOD upload survives the async auth await (${label}, 512KB)`, async () => {
    const { status, text } = await post(buildApp(), body(512 * 1024), { chunked });
    assert.equal(status, 200, `expected 200, got ${status}: ${text}`);
    assert.equal(JSON.parse(text).bytes, 512 * 1024);
  });
}

test('small upload also survives', async () => {
  const { status, text } = await post(buildApp(), body(1024));
  assert.equal(status, 200, `expected 200, got ${status}: ${text}`);
  assert.equal(JSON.parse(text).bytes, 1024);
});

test('a handler that re-pauses after auth still works (pause is idempotent)', async () => {
  const { status, text } = await post(buildApp({ pauseAfterAuthCheck: true }), body(64 * 1024));
  assert.equal(status, 200, `expected 200, got ${status}: ${text}`);
});

test('the 4MB ceiling still rejects oversize Content-Length before buffering', async () => {
  const app = express();
  app.use(multipartGuard);
  app.post('/upload', (_req, res) => res.json({ ok: true }));
  const { status, text } = await post(app, body(MULTIPART_MAX_BYTES + 1024));
  assert.equal(status, 413, `expected 413, got ${status}: ${text}`);
});

test('guard is a no-op for non-multipart requests', async () => {
  let reached = false;
  const app = express();
  app.use(multipartGuard);
  app.post('/upload', (_req, res) => { reached = true; res.json({ ok: true }); });
  const payload = Buffer.from('{"a":1}');
  const srv = app.listen(0);
  await new Promise((r) => srv.once('listening', r));
  const { port } = srv.address();
  await new Promise((resolve) => {
    const req = http.request(
      { port, path: '/upload', method: 'POST', headers: { 'content-type': 'application/json', 'content-length': payload.length } },
      (res) => { res.resume(); res.on('end', resolve); },
    );
    req.end(payload);
  });
  srv.closeAllConnections();
  srv.close();
  assert.equal(reached, true);
});
