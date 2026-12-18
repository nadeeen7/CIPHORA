/**
 * CIPHORA Ethers.js Subprocess Bridge CLI (No shell, JSON stdin/stdout)
 * Used seamlessly when localhost HTTP adapter daemon is not running separately.
 */

'use strict';

const engine = require('./engine');

async function main() {
  let raw = '';
  for await (const chunk of process.stdin) {
    raw += chunk;
  }

  try {
    const req = raw.trim() ? JSON.parse(raw) : {};
    const op = typeof req.op === 'string' ? req.op.trim() : '';
    if (!op) {
      process.stdout.write(JSON.stringify({ ok: false, error: 'Missing operation', code: 'BAD_REQUEST' }));
      process.exit(1);
    }
    const result = await engine.dispatchOperation(op, req.payload || {});
    process.stdout.write(JSON.stringify({ ok: true, result }));
    process.exit(0);
  } catch (err) {
    process.stdout.write(JSON.stringify({
      ok: false,
      error: err.message || 'Ethers adapter failure',
      code: err.code || 'ADAPTER_ERROR',
    }));
    process.exit(1);
  }
}

main();
