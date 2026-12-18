/**
 * CIPHORA Localhost Blockchain Adapter HTTP Server (Ethers.js)
 *
 * Security controls:
 * - Binds strictly to 127.0.0.1 (never 0.0.0.0)
 * - Allowlisted operations only (never exposes raw eth_sendTransaction or JSON-RPC proxy)
 * - Timing-safe token authentication on adapter endpoints when CIPHORA_BC_ADAPTER_TOKEN is configured
 * - Bounded request size (64 KB) and rate-limited write endpoints
 */

'use strict';

const http = require('http');
const crypto = require('crypto');
const engine = require('./engine');

const HOST = '127.0.0.1';
const PORT = Number(process.env.CIPHORA_BC_ADAPTER_PORT || 5055);
const MAX_BODY_BYTES = 64 * 1024;
const ADAPTER_TOKEN = (process.env.CIPHORA_BC_ADAPTER_TOKEN || '').trim();

const WRITE_BUCKET = new Map();
const WRITE_LIMIT_MAX = Number(process.env.CIPHORA_BC_ADAPTER_WRITE_LIMIT || 60);
const WRITE_LIMIT_WINDOW_MS = 60 * 1000;

function checkAdapterAuth(req) {
  if (!ADAPTER_TOKEN) return true;
  const supplied = String(req.headers['x-ciphora-adapter-token'] || '').trim();
  if (!supplied) return false;
  const a = Buffer.from(ADAPTER_TOKEN, 'utf8');
  const b = Buffer.from(supplied, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function checkWriteRateLimit(ipKey) {
  const now = Date.now();
  const cutoff = now - WRITE_LIMIT_WINDOW_MS;
  const arr = (WRITE_BUCKET.get(ipKey) || []).filter((ts) => ts > cutoff);
  if (arr.length >= WRITE_LIMIT_MAX) {
    WRITE_BUCKET.set(ipKey, arr);
    return false;
  }
  arr.push(now);
  WRITE_BUCKET.set(ipKey, arr);
  return true;
}

function sendJson(res, statusCode, data) {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function createAdapterServer() {
  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${HOST}:${PORT}`);
    const pathname = reqUrl.pathname;

    if (!checkAdapterAuth(req)) {
      return sendJson(res, 401, { error: 'Unauthorized blockchain adapter token', code: 'UNAUTHORIZED' });
    }

    try {
      if (req.method === 'GET' && pathname === '/health') {
        const result = await engine.dispatchOperation('health', {
          rpcUrl: reqUrl.searchParams.get('rpcUrl') || undefined,
          contractAddress: reqUrl.searchParams.get('contractAddress') || undefined,
        });
        return sendJson(res, 200, result);
      }

      if (req.method === 'POST' && pathname === '/execute') {
        const body = await readJsonBody(req);
        const op = body && typeof body.op === 'string' ? body.op.trim() : '';
        if (!op) {
          return sendJson(res, 400, { error: 'Missing required operation field: op', code: 'BAD_REQUEST' });
        }

        const isWriteOp = ['anchor_evidence', 'add_report', 'set_registrar'].includes(op);
        if (isWriteOp && !checkWriteRateLimit(req.socket.remoteAddress || HOST)) {
          return sendJson(res, 429, { error: 'Blockchain write rate limit exceeded', code: 'RATE_LIMIT_EXCEEDED' });
        }

        const result = await engine.dispatchOperation(op, body.payload || {});
        return sendJson(res, 200, { ok: true, result });
      }

      return sendJson(res, 404, { error: 'Endpoint not found', code: 'NOT_FOUND' });
    } catch (err) {
      const code = err.statusCode || (err.code === 'UNSUPPORTED_OPERATION' || err.code === 'INVALID_TX_HASH' ? 400 : 500);
      return sendJson(res, code, {
        error: err.message || 'Blockchain adapter error',
        code: err.code || 'ADAPTER_ERROR',
      });
    }
  });
}

if (require.main === module) {
  const server = createAdapterServer();
  server.listen(PORT, HOST, () => {
    console.log(JSON.stringify({
      service: 'ciphora-blockchain-adapter',
      engine: 'ethers.js',
      listening: `http://${HOST}:${PORT}`,
      auth_required: Boolean(ADAPTER_TOKEN),
    }));
  });
}

module.exports = { createAdapterServer };
