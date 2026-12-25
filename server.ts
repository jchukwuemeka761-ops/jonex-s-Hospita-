import express from 'express';
import {existsSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  handleHospitalAssistantRequest,
  resolveMapsApiKeyFromEnv,
} from './src/core/hospital-assistant.service.ts';
import {createAuthRouter} from './src/auth/middleware.ts';
import {checkDatabaseHealth} from './src/db/index.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const distDir = join(__dirname, 'dist');

async function startServer(): Promise<void> {
  const app = express();
  const port = Number(process.env['PORT'] || 3000);
  const isProd = process.env['NODE_ENV'] === 'production' && existsSync(distDir);

  // Respect single reverse-proxy hop (Cloud Run / preview proxy) for accurate req.ip rate limiting.
  app.set('trust proxy', 1);
  app.use(express.json({limit: '64kb'}));

  app.get('/api/health/db', async (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const report = await checkDatabaseHealth();
    const httpStatus = report.connected ? 200 : report.configured ? 503 : 200;
    res.status(httpStatus).json(report);
  });

  app.use('/api/auth', createAuthRouter());

  app.get('/api/maps-config', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({apiKey: resolveMapsApiKeyFromEnv()});
  });

  app.post('/api/hospital-assistant', async (req, res) => {
    const result = await handleHospitalAssistantRequest(req.body);
    res.status(result.status).json(result.body);
  });

  app.use(
    (
      err: unknown,
      _req: express.Request,
      res: express.Response,
      next: express.NextFunction,
    ) => {
      if (err && typeof err === 'object') {
        const httpErr = err as {type?: string; status?: number};
        if (httpErr.type === 'entity.parse.failed' || (err instanceof SyntaxError && httpErr.status === 400)) {
          res.status(400).json({error: 'Request payload must be valid JSON.'});
          return;
        }
        if (httpErr.type === 'entity.too.large' || httpErr.status === 413) {
          res.status(413).json({error: 'Request payload is too large.'});
          return;
        }
      }
      next(err);
    },
  );

  if (isProd) {
    app.use(express.static(distDir, {maxAge: '1y', index: false}));
    app.use((_req, res) => {
      res.sendFile(join(distDir, 'index.html'));
    });
  } else {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env['DISABLE_HMR'] === 'true' ? false : undefined,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`Jonex Hospital server listening on http://0.0.0.0:${port}`);
  });
}

void startServer();
