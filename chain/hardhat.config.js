require('@nomicfoundation/hardhat-toolbox');
require('dotenv').config({ path: require('path').join(__dirname, '..', '.env') });

const { RPC_URL, DEPLOYER_PRIVATE_KEY, CHAIN_ID } = process.env;

// The default deploy target is Sepolia. For another EVM network, change CHAIN_ID and RPC_URL
// in .env and deploy with:  npx hardhat run scripts/deploy.js --network custom
const networks = {};
if (RPC_URL && DEPLOYER_PRIVATE_KEY) {
  const accounts = [DEPLOYER_PRIVATE_KEY.startsWith('0x') ? DEPLOYER_PRIVATE_KEY : `0x${DEPLOYER_PRIVATE_KEY}`];
  networks.sepolia = { url: RPC_URL, chainId: 11155111, accounts };
  networks.custom = { url: RPC_URL, chainId: Number(CHAIN_ID || 11155111), accounts };
}

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: { version: '0.8.24', settings: { optimizer: { enabled: true, runs: 200 } } },
  networks
};
