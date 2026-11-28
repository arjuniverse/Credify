const fs = require('node:fs');
const path = require('node:path');
const hre = require('hardhat');

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  if (!deployer) throw new Error('No deployer account. Set RPC_URL and DEPLOYER_PRIVATE_KEY in .env.');
  const net = await hre.ethers.provider.getNetwork();
  const balance = await hre.ethers.provider.getBalance(deployer.address);
  console.log(`Deploying from ${deployer.address} on chain ${net.chainId} (balance ${hre.ethers.formatEther(balance)} ETH)`);
  if (balance === 0n) throw new Error('The deployer has no funds. Get testnet ETH from a faucet first.');

  const factory = await hre.ethers.getContractFactory('CredifyRegistry');
  const registry = await factory.deploy();
  await registry.waitForDeployment();
  const address = await registry.getAddress();

  const dir = path.join(__dirname, '..', 'deployments');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${hre.network.name}.json`);
  fs.writeFileSync(file, JSON.stringify({ address, chainId: Number(net.chainId), deployer: deployer.address, deployedAt: new Date().toISOString() }, null, 2));

  console.log(`\nCredifyRegistry deployed to ${address}`);
  console.log(`Saved ${file}`);
  console.log('\nNext: put these in the root .env, then restart the server:');
  console.log(`  CONTRACT_ADDRESS=${address}`);
  console.log(`  CHAIN_ID=${net.chainId}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
