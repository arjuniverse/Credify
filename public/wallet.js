// MetaMask (EIP-1193) helpers. No ethers in the browser: the server encodes calldata and
// verifies signatures, so this file only talks to window.ethereum.

export class WalletError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export const hasWallet = () => typeof window.ethereum !== 'undefined';

function provider() {
  if (!hasWallet()) {
    throw new WalletError('no_wallet', 'No wallet found. Install the MetaMask browser extension, then reload this page.');
  }
  return window.ethereum;
}

/** Maps EIP-1193 / MetaMask errors to plain language. */
export function explain(err) {
  if (err instanceof WalletError) return err.message;
  const code = err?.code;
  if (code === 4001 || code === 'ACTION_REJECTED') return 'You rejected the request in your wallet. Nothing was sent.';
  if (code === -32002) return 'Your wallet already has a pending request. Open MetaMask and finish or dismiss it.';
  if (code === 4902) return 'That network is not in your wallet yet. Add it in MetaMask, then try again.';
  if (code === 4100) return 'Your wallet has not authorised this site. Connect it and try again.';
  return err?.message || 'The wallet returned an unexpected error.';
}

/** Asks the wallet for access. Returns the selected account (first in the list). */
export async function connect() {
  const eth = provider();
  const accounts = await eth.request({ method: 'eth_requestAccounts' });
  if (!accounts?.length) throw new WalletError('no_account', 'Your wallet has no account selected.');
  return accounts[0];
}

export async function currentChainId() {
  return Number(BigInt(await provider().request({ method: 'eth_chainId' })));
}

/** Prompts the wallet to switch to the configured network when it is on a different one. */
export async function ensureChain(chainId, chainName) {
  const eth = provider();
  if ((await currentChainId()) === chainId) return;
  try {
    await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: `0x${chainId.toString(16)}` }] });
  } catch (err) {
    if (err?.code === 4902) {
      throw new WalletError('wrong_network', `Your wallet does not have ${chainName} (chain ${chainId}). Add it in MetaMask, then try again.`);
    }
    if (err?.code === 4001) throw new WalletError('wrong_network', `Switch your wallet to ${chainName} to continue.`);
    throw err;
  }
  if ((await currentChainId()) !== chainId) {
    throw new WalletError('wrong_network', `Your wallet is still on the wrong network. Switch to ${chainName} to continue.`);
  }
}

const toHex = (text) => `0x${[...new TextEncoder().encode(text)].map((b) => b.toString(16).padStart(2, '0')).join('')}`;

/** personal_sign. No gas, no transaction. */
export async function signMessage(message, address) {
  return provider().request({ method: 'personal_sign', params: [toHex(message), address] });
}

/** Sends the prepared anchor transaction. Returns the tx hash. */
export async function sendTransaction({ from, to, data }) {
  return provider().request({ method: 'eth_sendTransaction', params: [{ from, to, data }] });
}

export const sameAddress = (a, b) => Boolean(a && b && a.toLowerCase() === b.toLowerCase());
