/**
 * Ephemeral In-Memory Ganache Test Harness (Automated Pytest Use Only)
 *
 * Spawns an isolated in-memory Ganache EVM on 127.0.0.1:<OS-assigned-port>,
 * deploys the compiled Forensic.json artifact via Ethers.js, and outputs a
 * single READY_JSON:{...} line for isolated integration tests.
 * Never touches live Ganache port 7545 or persisted workspaces.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const ganache = require('ganache');
const { ethers } = require('ethers');

async function main() {
  const networkId = Number(process.env.TEST_EVM_NETWORK_ID || 5777);
  const chainId = Number(process.env.TEST_EVM_CHAIN_ID || 1337);
  const deployContract = process.env.TEST_EVM_DEPLOY !== '0';
  const artifactPath = process.env.TEST_EVM_ARTIFACT_PATH ||
    path.join(process.cwd(), 'build', 'contracts', 'Forensic.json');

  const server = ganache.server({
    wallet: { totalAccounts: 6 },
    chain: { networkId, chainId },
    logging: { quiet: true },
  });

  await server.listen(0, '127.0.0.1');
  const addr = server.address();
  const rpcUrl = `http://127.0.0.1:${addr.port}`;

  const provider = new ethers.providers.StaticJsonRpcProvider({ url: rpcUrl, timeout: 5000 });
  const accounts = await provider.listAccounts();

  let contractAddress = null;
  if (deployContract) {
    const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
    const signer = provider.getSigner(accounts[0]);
    const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, signer);
    const contract = await factory.deploy();
    await contract.deployed();
    contractAddress = contract.address;
  }

  process.stdout.write(`READY_JSON:${JSON.stringify({
    ready: true,
    rpcUrl,
    port: addr.port,
    networkId,
    chainId,
    contractAddress,
    accounts,
  })}\n`);

  const shutdown = async () => {
    try {
      await server.close();
    } catch {
      // ignore close errors
    }
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  process.stdin.resume();
  process.stdin.on('end', shutdown);
}

main().catch((err) => {
  console.error('HARNESS_ERROR:', err);
  process.exit(1);
});
