import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import { loadConfig, ConfigError } from './config.js';
import { openDb } from './db.js';
import { createPinata } from './pinata.js';
import { createChain } from './chain.js';
import { HttpError } from './util.js';
import { sessionMiddleware, originCheck, createLimiters, errorHandler } from './middleware.js';
import { authRoutes } from './routes/auth.js';
import { walletRoutes } from './routes/wallet.js';
import { documentRoutes } from './routes/documents.js';
import { shareRoutes } from './routes/shares.js';
import { publicRoutes } from './routes/public.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(here, '..', 'public');

/**
 * Builds the Express app. pinata and chain are injected (null = not configured), so the
 * features that need them are visibly disabled rather than faked.
 */
export function createApp({ config, db, pinata = null, chain = null }) {
  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', config.trustProxy);

  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", 'https://fonts.googleapis.com'],
          fontSrc: ['https://fonts.gstatic.com'],
          imgSrc: ["'self'", 'data:', 'blob:'],
          connectSrc: ["'self'"],
          frameSrc: ["'self'", 'blob:'],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          ...(config.isProd ? { upgradeInsecureRequests: [] } : {})
        }
      },
      crossOriginEmbedderPolicy: false
    })
  );

  const limiters = createLimiters(config);
  const ctx = { config, db, pinata, chain, limiters };

  app.use('/api', express.json({ limit: '100kb' }));
  app.use('/api', cookieParser());
  app.use('/api', originCheck(config));
  app.use('/api', sessionMiddleware(db));
  app.use('/api', limiters.api);

  app.use('/api/auth', authRoutes(ctx));
  app.use('/api/wallet', walletRoutes(ctx));
  app.use('/api/documents', documentRoutes(ctx));
  app.use('/api/public', publicRoutes(ctx));
  app.use('/api', shareRoutes(ctx));
  app.use('/api', (req, res, next) => next(new HttpError(404, 'not_found', 'Unknown API route.')));

  app.use(
    express.static(publicDir, {
      dotfiles: 'ignore',
      index: 'index.html',
      setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache')
    })
  );

  app.use(errorHandler());
  return app;
}

async function main() {
  const { default: dotenv } = await import('dotenv');
  dotenv.config({ path: path.resolve(here, '..', '.env') });

  let config;
  try {
    config = loadConfig(process.env);
  } catch (err) {
    if (err instanceof ConfigError) {
      console.error(`\nCredify cannot start: ${err.message}\n`);
      process.exit(1);
    }
    throw err;
  }

  const db = openDb(config.dbPath);
  const pinata = config.pinata.enabled ? createPinata(config) : null;
  const chain = config.chain.enabled ? createChain(config) : null;
  const app = createApp({ config, db, pinata, chain });

  app.listen(config.port, config.host, () => {
    console.log(`Credify listening on http://${config.host}:${config.port}`);
    console.log(`  storage (Pinata): ${pinata ? 'enabled' : 'DISABLED (set PINATA_JWT and PINATA_GATEWAY)'}`);
    console.log(`  anchoring (chain): ${chain ? `enabled on chain ${config.chain.chainId}` : 'DISABLED (set RPC_URL and CONTRACT_ADDRESS)'}`);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
