// Configuration. No external imports on purpose: this module can be tested and
// reasoned about without any dependency installed. dotenv is loaded by index.js.
import path from 'node:path';

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

function int(env, key, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new ConfigError(`${key} must be an integer between ${min} and ${max}.`);
  }
  return n;
}

export function loadConfig(env = process.env) {
  const masterKey = String(env.MASTER_KEY || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(masterKey)) {
    throw new ConfigError(
      'MASTER_KEY is missing or invalid. It must be 64 hex characters (32 bytes). ' +
        `Generate one with: node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
    );
  }
  if (/^(.)\1+$/.test(masterKey)) {
    throw new ConfigError('MASTER_KEY is a repeated character and is not random. Generate a real key.');
  }

  const nodeEnv = env.NODE_ENV || 'development';
  const isProd = nodeEnv === 'production';

  const rpcUrl = String(env.RPC_URL || '').trim();
  const contractAddress = String(env.CONTRACT_ADDRESS || '').trim();
  if (contractAddress && !ADDRESS_RE.test(contractAddress)) {
    throw new ConfigError('CONTRACT_ADDRESS is not a valid 0x address.');
  }
  const chainId = int(env, 'CHAIN_ID', 11155111, { min: 1 });
  const explorerDefault = chainId === 11155111 ? 'https://sepolia.etherscan.io' : '';

  const pinataJwt = String(env.PINATA_JWT || '').trim();
  const pinataGateway = String(env.PINATA_GATEWAY || '')
    .trim()
    .replace(/^https?:\/\//, '')
    .replace(/\/+$/, '');

  const trust = String(env.TRUST_PROXY || '').trim();

  return Object.freeze({
    nodeEnv,
    isProd,
    port: int(env, 'PORT', 3000, { min: 0, max: 65535 }),
    host: env.HOST || '127.0.0.1',
    dbPath: env.DB_PATH || path.join(process.cwd(), 'data', 'credify.db'),
    masterKey,
    appOrigin: String(env.APP_ORIGIN || '').trim().replace(/\/+$/, ''),
    trustProxy: trust === '' ? false : /^\d+$/.test(trust) ? Number(trust) : trust === '1' || trust === 'true' ? 1 : trust,
    sessionTtlDays: int(env, 'SESSION_TTL_DAYS', 14, { min: 1, max: 90 }),
    maxDocsPerUser: int(env, 'MAX_DOCS_PER_USER', 50, { min: 1, max: 10000 }),
    maxFileBytes: 10 * 1024 * 1024,
    contactEmail: String(env.CONTACT_EMAIL || '').trim(),
    rateLimit: {
      authMax: int(env, 'RATE_LIMIT_AUTH_MAX', 10, { min: 1 }),
      publicMax: int(env, 'RATE_LIMIT_PUBLIC_MAX', 60, { min: 1 }),
      apiMax: int(env, 'RATE_LIMIT_API_MAX', 300, { min: 1 })
    },
    pinata: {
      enabled: Boolean(pinataJwt && pinataGateway),
      jwt: pinataJwt,
      gateway: pinataGateway
    },
    chain: {
      enabled: Boolean(rpcUrl && contractAddress),
      rpcUrl,
      contractAddress,
      chainId,
      chainName: String(env.CHAIN_NAME || 'Sepolia').trim(),
      explorerUrl: String(env.EXPLORER_URL || explorerDefault).trim().replace(/\/+$/, ''),
      minConfirmations: int(env, 'MIN_CONFIRMATIONS', 2, { min: 1, max: 100 })
    }
  });
}
