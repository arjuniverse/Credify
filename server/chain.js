import { ethers } from 'ethers';

export const REGISTRY_ABI = [
  'function anchor(bytes32 docHash, string cid)',
  'function revoke(bytes32 docHash)',
  'function verify(bytes32 docHash) view returns (address owner, uint64 anchoredAt, bool revoked)',
  'event Anchored(bytes32 indexed docHash, address indexed owner, string cid, uint64 anchoredAt)',
  'event Revoked(bytes32 indexed docHash, address indexed owner)'
];

const toBytes32 = (hex) => `0x${String(hex).toLowerCase()}`;

/**
 * Chain access. The server never trusts the browser about what happened on chain:
 * verifyAnchorTx re-reads the receipt and the event over RPC.
 */
export function createChain(config) {
  const { rpcUrl, contractAddress, chainId, minConfirmations } = config.chain;
  const network = ethers.Network.from(chainId);
  const provider = new ethers.JsonRpcProvider(rpcUrl, network, { staticNetwork: network });
  const iface = new ethers.Interface(REGISTRY_ABI);
  const contract = new ethers.Contract(contractAddress, iface, provider);
  const contractLower = contractAddress.toLowerCase();
  let networkChecked = false;

  async function ensureNetwork() {
    if (networkChecked) return;
    const hex = await provider.send('eth_chainId', []);
    if (Number(BigInt(hex)) !== chainId) {
      throw new Error(`RPC_URL is on chain ${BigInt(hex)}, but CHAIN_ID is ${chainId}`);
    }
    networkChecked = true;
  }

  return {
    contractAddress,
    chainId,

    /** Calldata for anchor(); the browser sends the transaction from the user's wallet. */
    encodeAnchor(docHashHex, cid) {
      return {
        to: contractAddress,
        chainId,
        data: iface.encodeFunctionData('anchor', [toBytes32(docHashHex), cid])
      };
    },

    /** Reads the on-chain record. found=false when nothing was ever anchored for this hash. */
    async verify(docHashHex) {
      await ensureNetwork();
      const [owner, anchoredAt, revoked] = await contract.verify(toBytes32(docHashHex));
      if (owner === ethers.ZeroAddress) return { found: false };
      return { found: true, owner, anchoredAt: Number(anchoredAt), revoked };
    },

    /**
     * Verifies an anchor transaction itself: succeeded, sent to our contract, enough
     * confirmations, and a matching Anchored event (docHash, owner, cid).
     * Returns { state: 'pending' | 'failed' | 'confirmed', ... }.
     */
    async verifyAnchorTx({ txHash, docHash, owner, cid }) {
      await ensureNetwork();
      const receipt = await provider.getTransactionReceipt(txHash);
      if (!receipt) {
        const tx = await provider.getTransaction(txHash);
        return { state: 'pending', notFound: !tx };
      }
      if (receipt.status !== 1) return { state: 'failed', reason: 'The transaction reverted on chain.' };
      if (!receipt.to || receipt.to.toLowerCase() !== contractLower) {
        return { state: 'failed', reason: 'The transaction was not sent to the Credify contract.' };
      }
      const wantHash = toBytes32(docHash);
      let matched = false;
      for (const log of receipt.logs) {
        if (log.address.toLowerCase() !== contractLower) continue;
        let parsed;
        try {
          parsed = iface.parseLog(log);
        } catch {
          continue;
        }
        if (
          parsed?.name === 'Anchored' &&
          String(parsed.args.docHash).toLowerCase() === wantHash &&
          String(parsed.args.owner).toLowerCase() === String(owner).toLowerCase() &&
          parsed.args.cid === cid
        ) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        return { state: 'failed', reason: 'No matching Anchored event (hash, wallet and CID) was found in the transaction.' };
      }
      const confirmations = await receipt.confirmations();
      if (confirmations < minConfirmations) return { state: 'pending', confirmations };
      return { state: 'confirmed', block: receipt.blockNumber };
    }
  };
}
