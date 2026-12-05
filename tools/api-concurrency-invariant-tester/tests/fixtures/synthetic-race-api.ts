import http from 'node:http';
import http2 from 'node:http2';
import type { AddressInfo } from 'node:net';

export interface SyntheticRaceMode {
  inventoryBuggy?: boolean;
  couponBuggy?: boolean;
  walletBuggy?: boolean;
  idempotencyBuggy?: boolean;
  lostUpdateBuggy?: boolean;
  slowCommitDelayMs?: number;
  deterministicRaceBarrierCount?: number;
}

export interface SyntheticRaceServerHandle {
  http1BaseUrl: string;
  http2BaseUrl: string;
  setMode: (mode: Partial<SyntheticRaceMode>) => void;
  resetState: () => void;
  close: () => Promise<void>;
}

interface ServerState {
  inventoryAvailable: number;
  orders: Array<{ orderId: string; productId: string; quantity: number }>;
  couponRedeemedCount: number;
  walletBalance: number;
  idempotencyCache: Map<string, { orderId: string; payloadHash: string }>;
  resourceVersion: number;
  resourceValue: string;
  resourceUpdatesCount: number;
  slowAppliedCount: number;
}

function createInitialState(): ServerState {
  return {
    inventoryAvailable: 1,
    orders: [],
    couponRedeemedCount: 0,
    walletBalance: 100,
    idempotencyCache: new Map(),
    resourceVersion: 1,
    resourceValue: 'init',
    resourceUpdatesCount: 0,
    slowAppliedCount: 0,
  };
}

export async function startSyntheticRaceServer(
  initialMode: SyntheticRaceMode = {},
): Promise<SyntheticRaceServerHandle> {
  let mode: SyntheticRaceMode = { ...initialMode };
  let state = createInitialState();
  let orderCounter = 0;

  // Deterministic barrier to make TOCTOU races reproducible in CI without flakiness
  let raceWaiters: Array<() => void> = [];
  const waitAtRaceWindow = async (): Promise<void> => {
    const threshold = mode.deterministicRaceBarrierCount ?? 0;
    if (threshold <= 1) {
      await new Promise<void>((resolve) => setTimeout(resolve, 15));
      return;
    }
    await new Promise<void>((resolve) => {
      raceWaiters.push(resolve);
      if (raceWaiters.length >= threshold) {
        const batch = raceWaiters.splice(0, raceWaiters.length);
        for (const wake of batch) {
          wake();
        }
      } else {
        setTimeout(() => {
          const idx = raceWaiters.indexOf(resolve);
          if (idx !== -1) {
            raceWaiters.splice(idx, 1);
            resolve();
          }
        }, 60);
      }
    });
  };

  const handleRequest = async (
    method: string,
    urlPath: string,
    headers: Record<string, string | string[] | undefined>,
    rawBody: string,
  ): Promise<{ status: number; body: unknown }> => {
    const parsedUrl = new URL(urlPath, 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;

    let bodyJson: Record<string, unknown> = {};
    if (rawBody.trim().length > 0) {
      try {
        bodyJson = JSON.parse(rawBody) as Record<string, unknown>;
      } catch {
        bodyJson = {};
      }
    }

    if (method === 'POST' && pathname === '/api/reset') {
      state = createInitialState();
      orderCounter = 0;
      raceWaiters = [];
      return { status: 200, body: { reset: true } };
    }

    if (method === 'GET' && pathname.startsWith('/api/inventory/')) {
      return {
        status: 200,
        body: {
          productId: pathname.split('/').pop(),
          available: state.inventoryAvailable,
          orderCount: state.orders.length,
          orders: state.orders,
        },
      };
    }

    if (method === 'POST' && pathname === '/api/orders') {
      const idemHeader = headers['idempotency-key'];
      const idemKey = Array.isArray(idemHeader) ? idemHeader[0] : idemHeader;
      const qty = typeof bodyJson['quantity'] === 'number' ? bodyJson['quantity'] : 1;
      const productId = typeof bodyJson['productId'] === 'string' ? bodyJson['productId'] : 'sku-1';

      if (idemKey) {
        if (mode.idempotencyBuggy) {
          await waitAtRaceWindow();
          orderCounter += 1;
          const orderId = `ord-${String(orderCounter)}`;
          state.orders.push({ orderId, productId, quantity: qty });
          return { status: 201, body: { orderId, idempotencyKey: idemKey } };
        }
        const existing = state.idempotencyCache.get(idemKey);
        if (existing) {
          if (existing.payloadHash !== rawBody) {
            return { status: 422, body: { error: 'Idempotency key payload mismatch' } };
          }
          return {
            status: 200,
            body: { orderId: existing.orderId, idempotencyKey: idemKey, replayed: true },
          };
        }
        orderCounter += 1;
        const orderId = `ord-${String(orderCounter)}`;
        state.idempotencyCache.set(idemKey, { orderId, payloadHash: rawBody });
        state.orders.push({ orderId, productId, quantity: qty });
        return { status: 201, body: { orderId, idempotencyKey: idemKey } };
      }

      if (mode.inventoryBuggy) {
        const snapshot = state.inventoryAvailable;
        if (snapshot < qty) {
          return { status: 409, body: { error: 'Out of stock' } };
        }
        await waitAtRaceWindow();
        state.inventoryAvailable = state.inventoryAvailable - qty;
        orderCounter += 1;
        const order = { orderId: `ord-${String(orderCounter)}`, productId, quantity: qty };
        state.orders.push(order);
        return { status: 201, body: order };
      }

      if (state.inventoryAvailable < qty) {
        return { status: 409, body: { error: 'Out of stock' } };
      }
      state.inventoryAvailable -= qty;
      orderCounter += 1;
      const order = { orderId: `ord-${String(orderCounter)}`, productId, quantity: qty };
      state.orders.push(order);
      return { status: 201, body: order };
    }

    if (method === 'GET' && pathname === '/api/coupon/status') {
      return {
        status: 200,
        body: { redeemedCount: state.couponRedeemedCount },
      };
    }

    if (method === 'POST' && pathname === '/api/coupon/redeem') {
      if (mode.couponBuggy) {
        if (state.couponRedeemedCount >= 1) {
          return { status: 409, body: { error: 'Coupon already redeemed' } };
        }
        await waitAtRaceWindow();
        state.couponRedeemedCount += 1;
        return { status: 200, body: { redeemed: true, count: state.couponRedeemedCount } };
      }

      if (state.couponRedeemedCount >= 1) {
        return { status: 409, body: { error: 'Coupon already redeemed' } };
      }
      state.couponRedeemedCount += 1;
      return { status: 200, body: { redeemed: true, count: state.couponRedeemedCount } };
    }

    if (method === 'GET' && pathname === '/api/wallet') {
      return { status: 200, body: { balance: state.walletBalance } };
    }

    if (method === 'POST' && pathname === '/api/wallet/withdraw') {
      const amount = typeof bodyJson['amount'] === 'number' ? bodyJson['amount'] : 60;
      if (mode.walletBuggy) {
        if (state.walletBalance < amount) {
          return { status: 409, body: { error: 'Insufficient funds' } };
        }
        await waitAtRaceWindow();
        state.walletBalance -= amount;
        return { status: 200, body: { balance: state.walletBalance } };
      }

      if (state.walletBalance < amount) {
        return { status: 409, body: { error: 'Insufficient funds' } };
      }
      state.walletBalance -= amount;
      return { status: 200, body: { balance: state.walletBalance } };
    }

    if (method === 'GET' && pathname === '/api/resource') {
      return {
        status: 200,
        body: {
          version: state.resourceVersion,
          value: state.resourceValue,
          updatesCount: state.resourceUpdatesCount,
        },
      };
    }

    if (method === 'PUT' && pathname === '/api/resource') {
      const ifMatchHeader = headers['if-match'];
      const ifMatch = Array.isArray(ifMatchHeader) ? ifMatchHeader[0] : ifMatchHeader;
      if (!mode.lostUpdateBuggy && ifMatch && Number(ifMatch) !== state.resourceVersion) {
        return { status: 409, body: { error: 'Version conflict' } };
      }
      if (mode.lostUpdateBuggy) {
        const readVersion = state.resourceVersion;
        await waitAtRaceWindow();
        state.resourceVersion = readVersion + 1;
        state.resourceUpdatesCount += 1;
        return {
          status: 200,
          body: { version: state.resourceVersion, updatesCount: state.resourceUpdatesCount },
        };
      }
      state.resourceVersion += 1;
      state.resourceUpdatesCount += 1;
      return {
        status: 200,
        body: { version: state.resourceVersion, updatesCount: state.resourceUpdatesCount },
      };
    }

    if (method === 'POST' && pathname === '/api/slow-commit') {
      const delay = mode.slowCommitDelayMs ?? 120;
      await new Promise<void>((resolve) => setTimeout(resolve, delay));
      state.slowAppliedCount += 1;
      return { status: 201, body: { appliedCount: state.slowAppliedCount } };
    }

    if (method === 'GET' && pathname === '/api/slow-commit/status') {
      return { status: 200, body: { appliedCount: state.slowAppliedCount } };
    }

    return { status: 404, body: { error: 'Not found' } };
  };

  const http1Server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      void handleRequest(req.method ?? 'GET', req.url ?? '/', req.headers, rawBody).then(
        (result) => {
          const payload = JSON.stringify(result.body);
          res.writeHead(result.status, {
            'Content-Type': 'application/json',
            'Content-Length': String(Buffer.byteLength(payload)),
          });
          res.end(payload);
        },
      );
    });
  });

  const http2Server = http2.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      void handleRequest(req.method ?? 'GET', req.url ?? '/', req.headers, rawBody).then(
        (result) => {
          const payload = JSON.stringify(result.body);
          res.writeHead(result.status, {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(payload)),
          });
          res.end(payload);
        },
      );
    });
  });

  await Promise.all([
    new Promise<void>((resolve) => http1Server.listen(0, '127.0.0.1', resolve)),
    new Promise<void>((resolve) => http2Server.listen(0, '127.0.0.1', resolve)),
  ]);

  const addr1 = http1Server.address() as AddressInfo;
  const addr2 = http2Server.address() as AddressInfo;

  return {
    http1BaseUrl: `http://127.0.0.1:${String(addr1.port)}`,
    http2BaseUrl: `http://127.0.0.1:${String(addr2.port)}`,
    setMode: (next) => {
      mode = { ...mode, ...next };
    },
    resetState: () => {
      state = createInitialState();
      orderCounter = 0;
      raceWaiters = [];
    },
    close: async () => {
      await Promise.all([
        new Promise<void>((resolve) => http1Server.close(() => resolve())),
        new Promise<void>((resolve) => http2Server.close(() => resolve())),
      ]);
    },
  };
}
