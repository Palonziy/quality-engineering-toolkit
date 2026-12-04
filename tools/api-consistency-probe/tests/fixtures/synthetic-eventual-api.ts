import crypto from 'node:crypto';
import http from 'node:http';

export interface SyntheticBehaviorFlags {
  detailDelayMs?: number;
  detailTransient404Ms?: number;
  listDelayMs?: number;
  searchDelayMs?: number;
  deleteDelayMs?: number;
  asyncJob202DelayMs?: number;
  asyncJobFail?: boolean;
  flipFlopVersionBug?: boolean;
  zombieDeleteBug?: boolean;
  neverConvergeSearch?: boolean;
  echoSecretInStale?: boolean;
}

export interface SyntheticEventualServer {
  baseUrl: string;
  flags: SyntheticBehaviorFlags;
  orders: Map<
    string,
    {
      id: string;
      status: string;
      version: number;
      createdAtMs: number;
      deletedAtMs?: number;
      detailReads: number;
      deleteReads: number;
    }
  >;
  close: () => Promise<void>;
}

export async function startSyntheticEventualServer(
  initialFlags: SyntheticBehaviorFlags = {},
): Promise<SyntheticEventualServer> {
  const flags: SyntheticBehaviorFlags = { ...initialFlags };
  const orders = new Map<
    string,
    {
      id: string;
      status: string;
      version: number;
      createdAtMs: number;
      deletedAtMs?: number;
      detailReads: number;
      deleteReads: number;
    }
  >();

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    const auth = req.headers['authorization'] ?? '';
    if (
      reqUrl.pathname !== '/api/redirect-metadata' &&
      reqUrl.pathname !== '/api/huge-body' &&
      !auth
    ) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const now = Date.now();

      if (reqUrl.pathname === '/api/redirect-metadata') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data' });
        res.end();
        return;
      }

      if (reqUrl.pathname === '/api/huge-body') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(`{"blob":"${'x'.repeat(300_000)}"}`);
        return;
      }

      if (reqUrl.pathname === '/api/soft-200-html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body>Login Required</body></html>');
        return;
      }

      if (req.method === 'POST' && reqUrl.pathname === '/api/orders') {
        let clientOrderId = '';
        try {
          const parsed = JSON.parse(bodyStr || '{}') as { clientOrderId?: string };
          clientOrderId = parsed.clientOrderId ?? '';
        } catch {
          clientOrderId = '';
        }
        const id = clientOrderId || `ord-${crypto.randomUUID().slice(0, 8)}`;
        orders.set(id, {
          id,
          status: 'CREATED',
          version: 1,
          createdAtMs: now,
          detailReads: 0,
          deleteReads: 0,
        });

        if (flags.asyncJob202DelayMs !== undefined) {
          res.writeHead(202, {
            'Content-Type': 'application/json',
            Location: `/api/jobs/${id}`,
          });
          res.end(JSON.stringify({ id, jobId: id, state: 'QUEUED' }));
          return;
        }

        res.writeHead(201, {
          'Content-Type': 'application/json',
          Location: `/api/orders/${id}`,
          ETag: `"v1-${id}"`,
        });
        res.end(JSON.stringify({ id, status: 'CREATED', version: 1 }));
        return;
      }

      const jobMatch = /^\/api\/jobs\/([^/]+)$/.exec(reqUrl.pathname);
      if (jobMatch && jobMatch[1]) {
        const rec = orders.get(jobMatch[1]);
        if (!rec) {
          res.writeHead(404).end();
          return;
        }
        const elapsed = now - rec.createdAtMs;
        if (flags.asyncJobFail) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jobId: rec.id, state: 'FAILED', error: 'Worker crash' }));
          return;
        }
        if (elapsed >= (flags.asyncJob202DelayMs ?? 0)) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jobId: rec.id, state: 'COMPLETED', orderId: rec.id }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jobId: rec.id, state: 'RUNNING' }));
        return;
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/orders/search') {
        const q = reqUrl.searchParams.get('q') ?? '';
        const visible: Array<{ id: string; status: string; version: number }> = [];
        if (!flags.neverConvergeSearch) {
          for (const rec of orders.values()) {
            if (q && rec.id !== q) continue;
            if (now - rec.createdAtMs >= (flags.searchDelayMs ?? 0) && !rec.deletedAtMs) {
              visible.push({ id: rec.id, status: rec.status, version: rec.version });
            }
          }
        }
        const staleTokenHint = flags.echoSecretInStale ? auth : 'none';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ items: visible, query: q, debugAuth: staleTokenHint }));
        return;
      }

      if (req.method === 'GET' && reqUrl.pathname === '/api/orders') {
        const visible = Array.from(orders.values())
          .filter((r) => now - r.createdAtMs >= (flags.listDelayMs ?? 0) && !r.deletedAtMs)
          .map((r) => ({ id: r.id, status: r.status, version: r.version }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ items: visible }));
        return;
      }

      const detailMatch = /^\/api\/orders\/([^/]+)$/.exec(reqUrl.pathname);
      if (detailMatch && detailMatch[1]) {
        const rec = orders.get(detailMatch[1]);
        if (!rec) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Not found' }));
          return;
        }

        if (req.method === 'DELETE') {
          rec.deletedAtMs = now;
          res.writeHead(204).end();
          return;
        }

        if (req.method === 'GET') {
          if (rec.deletedAtMs !== undefined) {
            rec.deleteReads += 1;
            const delElapsed = now - rec.deletedAtMs;
            if (flags.zombieDeleteBug && rec.deleteReads === 2) {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ id: rec.id, status: rec.status, version: rec.version }));
              return;
            }
            if (delElapsed < (flags.deleteDelayMs ?? 0)) {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ id: rec.id, status: rec.status, version: rec.version }));
              return;
            }
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Deleted' }));
            return;
          }

          rec.detailReads += 1;
          const elapsed = now - rec.createdAtMs;
          if (flags.detailTransient404Ms !== undefined && elapsed < flags.detailTransient404Ms) {
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Replicating...' }));
            return;
          }

          if (flags.flipFlopVersionBug) {
            // Serve version 2 then regress to version 1 on subsequent read!
            const v = rec.detailReads === 1 ? 2 : 1;
            res.writeHead(200, { 'Content-Type': 'application/json', ETag: `"v${String(v)}"` });
            res.end(JSON.stringify({ id: rec.id, status: 'CREATED', version: v }));
            return;
          }

          const freshStatus = elapsed >= (flags.detailDelayMs ?? 0) ? 'CREATED' : 'PENDING';
          const ver = elapsed >= (flags.detailDelayMs ?? 0) ? 2 : 1;
          res.writeHead(200, {
            'Content-Type': 'application/json',
            ETag: `"v${String(ver)}-${rec.id}"`,
          });
          res.end(JSON.stringify({ id: rec.id, status: freshStatus, version: ver }));
          return;
        }
      }

      res.writeHead(404).end();
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind synthetic server');

  return {
    baseUrl: `http://127.0.0.1:${String(addr.port)}`,
    flags,
    orders,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
