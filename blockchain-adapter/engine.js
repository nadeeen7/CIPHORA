/**
 * CIPHORA Ethers.js Blockchain Engine
 * Every Trace Matters.
 *
 * Strictly scoped interface between Flask backend and Ganache JSON-RPC
 * using Ethers.js v5 (replaces Python Web3.py without native C DLL dependencies).
 *
 * Security invariants:
 * - No arbitrary JSON-RPC forwarding
 * - No hardcoded or exposed private keys
 * - Parameterized contract interactions strictly matching Forensic.json ABI
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { ethers } = require('ethers');

const SHA256_RE = /^[a-fA-F0-9]{64}$/;
const TX_HASH_RE = /^0x[a-fA-F0-9]{64}$/;

const REQUIRED_ABI_FUNCTIONS = [
  'owner',
  'authorizedRegistrars',
  'anchorEvidence',
  'verifyEvidenceHash',
  'getEvidenceRecord',
  'getReportCount',
  'getReport',
  'addReport',
  'setRegistrar',
];

function getDefaultArtifactPath() {
  return process.env.CIPHORA_CONTRACT_ARTIFACT_PATH ||
    path.join(process.cwd(), 'build', 'contracts', 'Forensic.json');
}

function validateRpcUrl(rawUrl) {
  const defaultRpc = (process.env.GANACHE_URL || 'http://127.0.0.1:7545').trim();
  const rpcUrl = (rawUrl || defaultRpc).trim();
  let parsed;
  try {
    parsed = new URL(rpcUrl);
  } catch {
    throw Object.assign(new Error(`Invalid RPC URL: ${rpcUrl}`), { code: 'INVALID_RPC_URL' });
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw Object.assign(new Error('Only HTTP/HTTPS RPC endpoints are permitted'), { code: 'INVALID_RPC_URL' });
  }
  const allowRemote = String(process.env.CIPHORA_ALLOW_REMOTE_RPC || '').trim() === '1';
  if (!allowRemote) {
    const loopbackHosts = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
    let configuredHost = '';
    try {
      configuredHost = new URL(defaultRpc).hostname.toLowerCase();
    } catch {
      configuredHost = '';
    }
    const reqHost = (parsed.hostname || '').toLowerCase();
    if (!loopbackHosts.has(reqHost) && reqHost !== configuredHost) {
      throw Object.assign(
        new Error('Remote RPC endpoints are disallowed; configure loopback Ganache RPC or set CIPHORA_ALLOW_REMOTE_RPC=1'),
        { code: 'UNSAFE_RPC_URL', statusCode: 400 }
      );
    }
  }
  return rpcUrl;
}

function loadContractArtifact(artifactPath) {
  const targetPath = artifactPath || getDefaultArtifactPath();
  if (!fs.existsSync(targetPath)) {
    return {
      present: false,
      valid: false,
      errorCode: 'CONTRACT_ABI_MISSING',
      error: `Smart contract ABI artifact not found at ${path.basename(targetPath)}`,
      abi: null,
      networks: {},
      artifactPath: targetPath,
    };
  }

  try {
    const raw = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
    if (!Array.isArray(raw.abi) || raw.abi.length === 0) {
      return {
        present: true,
        valid: false,
        errorCode: 'CONTRACT_ABI_MISMATCH',
        error: 'Contract artifact contains empty or invalid ABI',
        abi: null,
        networks: raw.networks || {},
        artifactPath: targetPath,
      };
    }

    const fnNames = new Set(
      raw.abi.filter((entry) => entry && entry.type === 'function').map((entry) => entry.name)
    );
    const missing = REQUIRED_ABI_FUNCTIONS.filter((fn) => !fnNames.has(fn));
    if (missing.length > 0) {
      return {
        present: true,
        valid: false,
        errorCode: 'CONTRACT_ABI_MISMATCH',
        error: `Contract ABI is missing required methods: ${missing.join(', ')}`,
        abi: null,
        networks: raw.networks || {},
        artifactPath: targetPath,
      };
    }

    return {
      present: true,
      valid: true,
      errorCode: null,
      error: null,
      abi: raw.abi,
      networks: raw.networks || {},
      artifactPath: targetPath,
    };
  } catch (err) {
    return {
      present: true,
      valid: false,
      errorCode: 'CONTRACT_ABI_MISMATCH',
      error: `Failed to parse contract artifact: ${err.message}`,
      abi: null,
      networks: {},
      artifactPath: targetPath,
    };
  }
}

function resolveContractAddress(explicitAddress, networks, networkId) {
  let candidate = (
    explicitAddress !== undefined && explicitAddress !== null
      ? String(explicitAddress)
      : (process.env.CONTRACT_ADDRESS || '')
  ).trim();
  if (!candidate || /^0x0+$/.test(candidate)) {
    const netMap = networks || {};
    const searchOrder = [];
    if (networkId !== null && networkId !== undefined) {
      searchOrder.push(String(networkId));
    }
    searchOrder.push('5777', '1337');
    for (const key of searchOrder) {
      if (netMap[key] && netMap[key].address) {
        candidate = String(netMap[key].address).trim();
        break;
      }
    }
  }
  if (!candidate || /^0x0+$/.test(candidate)) {
    return { ok: false, errorCode: 'CONTRACT_ADDRESS_MISSING', error: 'Forensic smart contract address is not configured.' };
  }
  if (!ethers.utils.isAddress(candidate)) {
    return { ok: false, errorCode: 'CONTRACT_ADDRESS_INVALID', error: `Invalid Ethereum contract address: ${candidate}` };
  }
  return { ok: true, address: ethers.utils.getAddress(candidate) };
}

function createProvider(rpcUrl, timeoutMs = 2000) {
  const url = validateRpcUrl(rpcUrl);
  return new ethers.providers.StaticJsonRpcProvider({ url, timeout: timeoutMs });
}

function decodeRevertHex(hexData) {
  if (typeof hexData !== 'string' || !hexData.startsWith('0x08c379a0') || hexData.length < 138) {
    return null;
  }
  try {
    const [reason] = ethers.utils.defaultAbiCoder.decode(['string'], '0x' + hexData.slice(10));
    return reason ? String(reason) : null;
  } catch {
    return null;
  }
}

function extractRevertReason(err) {
  if (!err) return 'Unknown blockchain error';
  const candidates = [
    err.error && err.error.data && err.error.data.reason,
    err.error && err.error.data && err.error.data.message,
    err.error && err.error.error && err.error.error.message,
    err.error && err.error.body,
    err.data && err.data.reason,
    err.data && err.data.message,
    decodeRevertHex(err.error && err.error.data && (typeof err.error.data === 'string' ? err.error.data : err.error.data.result)),
    decodeRevertHex(typeof err.data === 'string' ? err.data : null),
    err.reason && !String(err.reason).startsWith('cannot estimate gas') ? err.reason : null,
    err.error && err.error.message,
    err.body,
    err.reason,
    err.message,
  ];
  for (const cand of candidates) {
    if (typeof cand === 'string' && cand.trim()) {
      const trimmed = cand.trim();
      if (trimmed.startsWith('{')) {
        try {
          const parsed = JSON.parse(trimmed);
          const rpcMsg =
            (parsed && parsed.error && parsed.error.data && (parsed.error.data.reason || parsed.error.data.message)) ||
            (parsed && parsed.error && parsed.error.message);
          if (rpcMsg) {
            return String(rpcMsg);
          }
          const hexErr = parsed && parsed.error && parsed.error.data && parsed.error.data.result;
          const decoded = decodeRevertHex(hexErr);
          if (decoded) return decoded;
        } catch {
          // ignore
        }
      }
      return trimmed;
    }
  }
  return 'Blockchain transaction failed';
}

async function resolveSigner(provider, fromAccount) {
  const envPrivKey = (process.env.CIPHORA_SIGNER_PRIVATE_KEY || '').trim();
  if (!fromAccount && envPrivKey) {
    return new ethers.Wallet(envPrivKey, provider);
  }
  const accounts = await provider.listAccounts();
  if (!accounts || accounts.length === 0) {
    throw Object.assign(new Error('No unlocked signing accounts available on Ganache node'), { code: 'NO_SIGNER' });
  }
  if (fromAccount) {
    if (!ethers.utils.isAddress(fromAccount)) {
      throw Object.assign(new Error('Invalid sender account address'), { code: 'INVALID_ADDRESS' });
    }
    const targetChecksum = ethers.utils.getAddress(fromAccount);
    const matched = accounts.find((a) => ethers.utils.getAddress(a) === targetChecksum);
    if (!matched) {
      throw Object.assign(new Error('Requested sender account is not an unlocked Ganache account'), { code: 'UNAUTHORIZED_SIGNER' });
    }
    return provider.getSigner(targetChecksum);
  }
  return provider.getSigner(accounts[0]);
}

async function getHealthDetails(opts = {}) {
  const rpcUrl = validateRpcUrl(opts.rpcUrl);
  const timeoutMs = Number(opts.timeoutMs || process.env.CIPHORA_BC_RPC_TIMEOUT_MS || 3500);
  const expectedRaw = (opts.expectedNetworkId ?? process.env.CIPHORA_EXPECTED_NETWORK_ID ?? process.env.CIPHORA_EXPECTED_CHAIN_ID ?? '').toString().trim();
  const expectedNetId = /^\d+$/.test(expectedRaw) ? Number(expectedRaw) : 5777;

  const artifact = loadContractArtifact(opts.artifactPath);
  const explicitAddrOpt = opts.contractAddress !== undefined && opts.contractAddress !== null
    ? (opts.contractAddress || null)
    : (process.env.CONTRACT_ADDRESS || null);
  const details = {
    connected: false,
    status: 'offline',
    state_code: 'GANACHE_RPC_UNREACHABLE',
    reason: '',
    adapter_available: true,
    adapter_engine: 'ethers.js',
    adapter_version: ethers.version || '5.8.0',
    rpc_url: rpcUrl,
    rpc_reachable: false,
    network_id: null,
    chain_id: null,
    expected_network_id: expectedNetId,
    block_number: null,
    contract_artifact_present: artifact.present,
    contract_abi_valid: artifact.valid,
    contract_address: explicitAddrOpt,
    contract_deployed: false,
    contract_reachable: false,
    can_transact: false,
    owner: null,
  };

  let provider;
  try {
    provider = createProvider(rpcUrl, timeoutMs);
    const net = await provider.getNetwork();
    const netVerRaw = await provider.send('net_version', []).catch(() => null);
    const blockNum = await provider.getBlockNumber();

    details.rpc_reachable = true;
    details.chain_id = Number(net.chainId);
    details.network_id = netVerRaw !== null && /^\d+$/.test(String(netVerRaw)) ? Number(netVerRaw) : Number(net.chainId);
    details.block_number = Number(blockNum);
  } catch (err) {
    details.state_code = 'GANACHE_RPC_UNREACHABLE';
    details.reason = `Ganache RPC node is unreachable at ${rpcUrl}. Ensure Ganache is running.`;
    details.rpc_error = extractRevertReason(err);
    return details;
  }

  // Validate network_id / chain_id compatibility (Ganache 5777 commonly exposes net_version=5777 & chainId=1337)
  const allowAnyNet = (opts.strictNetworkCheck === false) || expectedRaw === '*';
  const netMatched =
    allowAnyNet ||
    details.network_id === expectedNetId ||
    details.chain_id === expectedNetId ||
    (expectedNetId === 5777 && details.chain_id === 1337 && details.network_id === 5777);

  if (!netMatched) {
    details.state_code = 'NETWORK_ID_MISMATCH';
    details.reason = `Network mismatch: RPC reports network_id=${details.network_id}, chain_id=${details.chain_id}; expected ${expectedNetId}.`;
    return details;
  }

  if (!artifact.present) {
    details.state_code = 'CONTRACT_ABI_MISSING';
    details.reason = artifact.error;
    return details;
  }
  if (!artifact.valid) {
    details.state_code = 'CONTRACT_ABI_MISMATCH';
    details.reason = artifact.error;
    return details;
  }

  const addrRes = resolveContractAddress(opts.contractAddress, artifact.networks, details.network_id);
  if (!addrRes.ok) {
    details.state_code = addrRes.errorCode;
    details.reason = addrRes.error;
    details.contract_address = null;
    return details;
  }
  details.contract_address = addrRes.address;

  try {
    const code = await provider.getCode(addrRes.address);
    if (!code || code === '0x' || code === '0x0') {
      details.state_code = 'CONTRACT_NOT_DEPLOYED';
      details.reason = `No contract bytecode found at ${addrRes.address} on network ${details.network_id}.`;
      return details;
    }
    details.contract_deployed = true;
  } catch (err) {
    details.state_code = 'CONTRACT_NOT_DEPLOYED';
    details.reason = `Failed to inspect contract bytecode at ${addrRes.address}: ${extractRevertReason(err)}`;
    return details;
  }

  // Execute live ABI probe (read owner & report count) to detect ABI mismatches
  try {
    const contract = new ethers.Contract(addrRes.address, artifact.abi, provider);
    const ownerAddr = await contract.owner();
    await contract.getReportCount();
    details.owner = ethers.utils.getAddress(ownerAddr);
    details.contract_reachable = true;
  } catch (err) {
    details.state_code = 'CONTRACT_ABI_MISMATCH';
    details.reason = `Deployed bytecode at ${addrRes.address} failed Forensic ABI probe: ${extractRevertReason(err)}`;
    return details;
  }

  // Verify signing capability without exposing private keys or account arrays
  try {
    if ((process.env.CIPHORA_SIGNER_PRIVATE_KEY || '').trim()) {
      details.can_transact = true;
    } else {
      const accts = await provider.listAccounts();
      details.can_transact = Array.isArray(accts) && accts.length > 0;
    }
  } catch {
    details.can_transact = false;
  }

  details.connected = true;
  details.status = 'online';
  details.state_code = 'HEALTHY';
  details.reason = `Connected via Ethers.js v${details.adapter_version} to network ${details.network_id} (block #${details.block_number}).`;
  return details;
}

async function getContractContext(opts = {}) {
  const health = await getHealthDetails(opts);
  if (!health.connected) {
    const err = new Error(health.reason || 'Blockchain is offline');
    err.code = health.state_code || 'BLOCKCHAIN_OFFLINE';
    err.health = health;
    throw err;
  }
  const artifact = loadContractArtifact(opts.artifactPath);
  const provider = createProvider(health.rpc_url, Number(opts.timeoutMs || 15000));
  const contract = new ethers.Contract(health.contract_address, artifact.abi, provider);
  return { health, provider, contract, abi: artifact.abi };
}

async function verifyEvidenceHash(opts) {
  const { fileid, sha256Hash = '' } = opts;
  const { contract, health } = await getContractContext(opts);
  const res = await contract.verifyEvidenceHash(String(fileid), String(sha256Hash || ''));
  const exists = Boolean(res[0]);
  const matched = Boolean(res[1]);
  const registeredHash = res[2] ? String(res[2]) : '';
  const blockNumber = exists ? Number(res[3]) : null;
  const timestamp = exists ? Number(res[4]) : null;

  return {
    connected: true,
    anchored: exists,
    matched,
    registered_hash: exists ? registeredHash : null,
    block_number: blockNumber,
    timestamp,
    contract_address: health.contract_address,
    status: exists ? 'confirmed' : 'not_anchored',
  };
}

async function getEvidenceRecord(opts) {
  const { fileid } = opts;
  const { contract } = await getContractContext(opts);
  const r = await contract.getEvidenceRecord(String(fileid));
  const exists = Boolean(r[7]);
  if (!exists) return null;
  return {
    fileid: String(r[0]),
    sha256_hash: String(r[1]),
    case_ref: String(r[2]),
    filename: String(r[3]),
    registrar: ethers.utils.getAddress(r[4]),
    block_number: Number(r[5]),
    timestamp: Number(r[6]),
    exists: true,
  };
}

async function isRegistrar(opts) {
  const { address } = opts;
  if (!address || !ethers.utils.isAddress(address)) return false;
  const { contract } = await getContractContext(opts);
  const checksum = ethers.utils.getAddress(address);
  const [isReg, ownerAddr] = await Promise.all([
    contract.authorizedRegistrars(checksum),
    contract.owner(),
  ]);
  return Boolean(isReg) || ethers.utils.getAddress(ownerAddr) === checksum;
}

async function setRegistrar(opts) {
  const { address, authorized = true, fromAccount = null } = opts;
  if (!address || !ethers.utils.isAddress(address)) {
    return { ok: false, error: 'Invalid registrar Ethereum address' };
  }
  const { contract, provider } = await getContractContext(opts);
  try {
    const signer = await resolveSigner(provider, fromAccount);
    const contractWithSigner = contract.connect(signer);
    const checksum = ethers.utils.getAddress(address);
    const tx = await contractWithSigner.setRegistrar(checksum, Boolean(authorized));
    const receipt = await tx.wait(1);
    if (receipt.status !== 1) {
      return { ok: false, error: 'Transaction reverted' };
    }
    return { ok: true, tx_hash: receipt.transactionHash };
  } catch (err) {
    return { ok: false, error: extractRevertReason(err) };
  }
}

async function anchorEvidence(opts) {
  const { fileid, sha256Hash, caseRef = '', filename = '', fromAccount = null } = opts;
  const strFileId = String(fileid ?? '');
  const strHash = String(sha256Hash ?? '');

  if (!strFileId) {
    return { ok: false, data: { error: 'Evidence ID cannot be empty', status: 'failed' } };
  }
  if (!SHA256_RE.test(strHash)) {
    return { ok: false, data: { error: 'Invalid SHA-256 hash format (must be 64 hexadecimal characters)', status: 'failed' } };
  }

  let ctx;
  try {
    ctx = await getContractContext(opts);
  } catch (err) {
    return { ok: false, data: { error: err.message, status: 'offline' } };
  }

  const { contract, provider, health } = ctx;

  // 1. Pre-check existing state (idempotency & tamper conflict protection)
  try {
    const existing = await contract.verifyEvidenceHash(strFileId, strHash);
    if (existing[0]) {
      const matched = Boolean(existing[1]);
      const registeredHash = String(existing[2]);
      const blockNum = Number(existing[3]);
      const ts = Number(existing[4]);
      if (matched) {
        return {
          ok: true,
          data: {
            status: 'confirmed',
            idempotent: true,
            tx_hash: null,
            block_number: blockNum,
            timestamp: ts,
            contract_address: health.contract_address,
            message: 'Evidence is already anchored on-chain with identical hash.',
          },
        };
      }
      return {
        ok: false,
        data: {
          error: `Conflicting on-chain record for Report #${strFileId}. Expected ${registeredHash}, provided ${strHash}`,
          status: 'failed',
          conflict: true,
          registered_hash: registeredHash,
        },
      };
    }
  } catch (err) {
    return { ok: false, data: { error: extractRevertReason(err), status: 'failed' } };
  }

  // 2. Submit transaction via Ethers.js signer
  try {
    const signer = await resolveSigner(provider, fromAccount);
    const contractWithSigner = contract.connect(signer);
    const tx = await contractWithSigner.anchorEvidence(
      strFileId,
      strHash,
      String(caseRef || ''),
      String(filename || '')
    );

    const receipt = await tx.wait(1);
    if (!receipt || receipt.status !== 1) {
      return {
        ok: false,
        data: {
          error: 'Transaction reverted on-chain',
          status: 'failed',
          tx_hash: receipt ? receipt.transactionHash : null,
        },
      };
    }

    // 3. Parse EvidenceAnchored event from receipt logs
    const decodedEvents = [];
    for (const log of receipt.logs || []) {
      try {
        const parsed = contract.interface.parseLog(log);
        if (parsed) {
          decodedEvents.push({
            event: parsed.name,
            args: Object.fromEntries(
              Object.entries(parsed.args)
                .filter(([k]) => isNaN(Number(k)))
                .map(([k, v]) => [k, ethers.BigNumber.isBigNumber(v) ? Number(v) : v])
            ),
          });
        }
      } catch {
        // log from unrelated emitter
      }
    }

    // 4. Post-receipt state verification
    const postVerify = await contract.verifyEvidenceHash(strFileId, strHash);
    if (!postVerify[0] || !postVerify[1]) {
      return {
        ok: false,
        data: {
          error: 'Evidence state verification failed on-chain after transaction inclusion',
          status: 'failed',
        },
      };
    }

    return {
      ok: true,
      data: {
        status: 'confirmed',
        tx_hash: receipt.transactionHash,
        block_number: Number(receipt.blockNumber),
        timestamp: Number(postVerify[4]),
        contract_address: health.contract_address,
        events: decodedEvents,
        idempotent: false,
      },
    };
  } catch (err) {
    return {
      ok: false,
      data: {
        error: extractRevertReason(err),
        status: 'failed',
      },
    };
  }
}

async function addReport(opts) {
  const { fileid, lid, date, description, refid, status, filename, fromAccount = null } = opts;
  let ctx;
  try {
    ctx = await getContractContext(opts);
  } catch (err) {
    return { ok: false, error: err.message };
  }

  try {
    const signer = await resolveSigner(ctx.provider, fromAccount);
    const contractWithSigner = ctx.contract.connect(signer);
    const tx = await contractWithSigner.addReport(
      String(fileid),
      String(lid),
      String(date),
      String(description),
      String(refid),
      String(status),
      String(filename)
    );
    const receipt = await tx.wait(1);
    if (receipt && receipt.status === 1) {
      return { ok: true, tx_hash: receipt.transactionHash };
    }
    return { ok: false, error: 'Transaction reverted on-chain' };
  } catch (err) {
    return { ok: false, error: extractRevertReason(err) };
  }
}

async function getAllReports(opts = {}) {
  const { contract } = await getContractContext(opts);
  const count = Number(await contract.getReportCount());
  const reports = [];
  for (let i = 0; i < count; i++) {
    const r = await contract.getReport(i);
    reports.push({
      fileid: String(r[0]),
      lid: String(r[1]),
      date: String(r[2]),
      description: String(r[3]),
      refid: String(r[4]),
      status: String(r[5]),
      filename: String(r[6]),
      timestamp: Number(r[7]),
    });
  }
  return reports.reverse();
}

async function getTransactionReceipt(opts) {
  const { txHash } = opts;
  if (!txHash || !TX_HASH_RE.test(String(txHash))) {
    throw Object.assign(new Error('Invalid transaction hash'), { code: 'INVALID_TX_HASH' });
  }
  const { provider, contract } = await getContractContext(opts);
  const receipt = await provider.getTransactionReceipt(txHash);
  if (!receipt) return null;

  const events = [];
  for (const log of receipt.logs || []) {
    try {
      const parsed = contract.interface.parseLog(log);
      if (parsed) {
        events.push({
          event: parsed.name,
          args: Object.fromEntries(
            Object.entries(parsed.args)
              .filter(([k]) => isNaN(Number(k)))
              .map(([k, v]) => [k, ethers.BigNumber.isBigNumber(v) ? Number(v) : v])
          ),
        });
      }
    } catch {
      // ignore non-matching logs
    }
  }

  return {
    transaction_hash: receipt.transactionHash,
    block_number: Number(receipt.blockNumber),
    confirmations: Number(receipt.confirmations || 0),
    status: receipt.status === 1 ? 'confirmed' : 'reverted',
    to: receipt.to,
    events,
  };
}

async function dispatchOperation(op, payload = {}) {
  switch (op) {
    case 'health':
      return getHealthDetails(payload);
    case 'contract_info': {
      const health = await getHealthDetails(payload);
      return {
        connected: health.connected,
        state_code: health.state_code,
        contract_address: health.contract_address,
        owner: health.owner,
        network_id: health.network_id,
        chain_id: health.chain_id,
        block_number: health.block_number,
        adapter_engine: 'ethers.js',
        adapter_version: health.adapter_version,
      };
    }
    case 'verify_evidence':
      return verifyEvidenceHash(payload);
    case 'get_record':
      return { record: await getEvidenceRecord(payload) };
    case 'is_registrar':
      return { is_registrar: await isRegistrar(payload) };
    case 'set_registrar':
      return setRegistrar(payload);
    case 'anchor_evidence':
      return anchorEvidence(payload);
    case 'add_report':
      return addReport(payload);
    case 'get_all_reports':
      return { reports: await getAllReports(payload) };
    case 'get_tx_receipt':
      return { receipt: await getTransactionReceipt(payload) };
    default:
      throw Object.assign(new Error(`Unsupported blockchain operation: ${op}`), { code: 'UNSUPPORTED_OPERATION' });
  }
}

module.exports = {
  REQUIRED_ABI_FUNCTIONS,
  loadContractArtifact,
  resolveContractAddress,
  getHealthDetails,
  verifyEvidenceHash,
  getEvidenceRecord,
  isRegistrar,
  setRegistrar,
  anchorEvidence,
  addReport,
  getAllReports,
  getTransactionReceipt,
  dispatchOperation,
};
