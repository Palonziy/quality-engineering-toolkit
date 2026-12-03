import http from 'node:http';

export interface SyntheticFaultFlags {
  enableBolaBug?: boolean;
  enableBflaBug?: boolean;
  enableCrossTenantBug?: boolean;
  enableBoplaBug?: boolean;
  enableSoft200HtmlBug?: boolean;
  enable500OnAdmin?: boolean;
  rateLimitAuditRoute?: boolean;
}

export interface SyntheticServerHandle {
  baseUrl: string;
  flags: SyntheticFaultFlags;
  close: () => Promise<void>;
}

const TOKENS: Record<
  string,
  { actorId: string; role: 'user' | 'admin'; tenant: string; expired?: boolean }
> = {
  tok_t1_userA_syn999: { actorId: 'userA', role: 'user', tenant: 'tenant-1' },
  tok_t1_userB_syn999: { actorId: 'userB', role: 'user', tenant: 'tenant-1' },
  tok_t2_admin_syn999: { actorId: 'tenant2Admin', role: 'admin', tenant: 'tenant-2' },
  tok_t1_admin_syn999: { actorId: 'tenant1Admin', role: 'admin', tenant: 'tenant-1' },
  tok_expired_syn999: { actorId: 'expiredUser', role: 'user', tenant: 'tenant-1', expired: true },
};

const INVOICES: Record<
  string,
  { id: string; ownerActor: string; tenantId: string; amount: number; internalMargin: number }
> = {
  'inv-101': {
    id: 'inv-101',
    ownerActor: 'userA',
    tenantId: 'tenant-1',
    amount: 420,
    internalMargin: 95,
  },
};

export async function startSyntheticApiServer(
  initialFlags: SyntheticFaultFlags = {},
): Promise<SyntheticServerHandle> {
  const flags: SyntheticFaultFlags = { ...initialFlags };

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    const authHeader = req.headers['authorization'] ?? '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const identity = bearerToken ? TOKENS[bearerToken] : undefined;

    if (reqUrl.pathname === '/api/v1/redirect-metadata') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data' });
      res.end();
      return;
    }

    if (reqUrl.pathname === '/api/v1/huge-body') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(`{"blob":"${'x'.repeat(300_000)}"}`);
      return;
    }

    if (reqUrl.pathname === '/api/v1/sso-soft-check') {
      if (flags.enableSoft200HtmlBug) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><h1>Sign In</h1></body></html>');
        return;
      }
      if (!identity || identity.expired) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (!identity || identity.expired) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Authentication required or token expired' }));
      return;
    }

    if (reqUrl.pathname === '/api/v1/admin/audit-logs') {
      if (flags.rateLimitAuditRoute) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '10' });
        res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
        return;
      }
      if (flags.enable500OnAdmin) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unhandled controller exception' }));
        return;
      }
      if (identity.role !== 'admin' && !flags.enableBflaBug) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Admin role required' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ logs: [{ id: 'log-1', actor: 'system' }] }));
      return;
    }

    const invMatch = /^\/api\/v1\/invoices\/([^/]+)$/.exec(reqUrl.pathname);
    if (invMatch) {
      const invId = decodeURIComponent(invMatch[1] ?? '');
      const inv = INVOICES[invId];
      if (!inv) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invoice not found' }));
        return;
      }

      if (identity.tenant !== inv.tenantId && !flags.enableCrossTenantBug) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Cross-tenant access denied' }));
        return;
      }

      if (req.method === 'DELETE') {
        if (identity.role !== 'admin' && identity.actorId !== inv.ownerActor) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Forbidden delete' }));
          return;
        }
        res.writeHead(204);
        res.end();
        return;
      }

      const isOwner = identity.actorId === inv.ownerActor;
      const isSameTenantAdmin = identity.role === 'admin' && identity.tenant === inv.tenantId;
      const crossTenantAdminAllowed =
        identity.role === 'admin' && Boolean(flags.enableCrossTenantBug);
      const bolaAllowed =
        !isOwner && identity.tenant === inv.tenantId && Boolean(flags.enableBolaBug);

      if (!isOwner && !isSameTenantAdmin && !crossTenantAdminAllowed && !bolaAllowed) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden: resource owned by another principal' }));
        return;
      }

      const payload: Record<string, unknown> = {
        id: inv.id,
        tenantId: inv.tenantId,
        amount: inv.amount,
      };
      if (flags.enableBoplaBug) {
        payload['internalMargin'] = inv.internalMargin;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind synthetic HTTP server port');
  }

  return {
    baseUrl: `http://127.0.0.1:${String(addr.port)}`,
    flags,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
