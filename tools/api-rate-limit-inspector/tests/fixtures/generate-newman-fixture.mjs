import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import newman from 'newman';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

function startMockRateLimitServer(thresholdBefore429) {
  let exportCalls = 0;
  const server = http.createServer((req, res) => {
    const reqUrl = req.url ?? '/';
    if (reqUrl.startsWith('/v1/orders/') && reqUrl.includes('/export')) {
      exportCalls += 1;
      if (exportCalls > thresholdBefore429) {
        res.writeHead(429, {
          'Content-Type': 'application/json',
          'Retry-After': '15',
          'RateLimit-Policy': '"exports";q=2;w=60',
          RateLimit: '"exports";r=0;t=15',
        });
        res.end(JSON.stringify({ error: 'rate limit exceeded' }));
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'RateLimit-Policy': '"exports";q=2;w=60',
        RateLimit: `"exports";r=${String(Math.max(0, thresholdBefore429 - exportCalls))};t=45`,
      });
      res.end(JSON.stringify({ exported: true }));
      return;
    }

    if (reqUrl.startsWith('/v1/admin/audit')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'forbidden: missing admin scope' }));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

function buildCollection(baseUrl) {
  return {
    info: {
      _postman_id: 'col-audit-fixture-001',
      name: 'Mock Commerce API',
      schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
    },
    item: [
      {
        name: 'Auth',
        item: [
          {
            id: 'req-login',
            name: 'Login User',
            request: {
              method: 'POST',
              header: [{ key: 'Authorization', value: 'Bearer secret_fixture_jwt_abc' }],
              url: `${baseUrl}/v1/users/42/session?api_key=fixture_secret_key`,
            },
          },
        ],
      },
      {
        name: 'Orders',
        item: [
          {
            name: 'Exports',
            item: [
              {
                id: 'req-export',
                name: 'Export Orders',
                request: {
                  method: 'POST',
                  header: [{ key: 'Content-Type', value: 'application/json' }],
                  url: `${baseUrl}/v1/orders/550e8400-e29b-41d4-a716-446655440000/export?api_key=export_secret_99`,
                },
              },
              {
                id: 'req-admin',
                name: 'Admin Audit',
                request: {
                  method: 'GET',
                  url: `${baseUrl}/v1/admin/audit`,
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

function runNewman(collection, delayRequestMs) {
  return new Promise((resolve, reject) => {
    newman.run(
      {
        collection,
        iterationCount: 3,
        delayRequest: delayRequestMs,
        reporters: [],
        insecure: true,
      },
      (err, summary) => {
        if (err) {
          reject(err);
          return;
        }
        const clone = { ...summary };
        delete clone.exports;
        resolve(JSON.stringify(clone, null, 2));
      },
    );
  });
}

const s1 = await startMockRateLimitServer(1);
const json1 = await runNewman(buildCollection(`http://127.0.0.1:${String(s1.port)}`), 0);
s1.server.close();
const normalized1 = json1.split(`127.0.0.1:${String(s1.port)}`).join('mock-api.local');
fs.writeFileSync(path.join(currentDir, 'genuine-newman-report.json'), normalized1, 'utf8');

const s2 = await startMockRateLimitServer(3);
const json2 = await runNewman(buildCollection(`http://127.0.0.1:${String(s2.port)}`), 60);
s2.server.close();
const normalized2 = json2.split(`127.0.0.1:${String(s2.port)}`).join('mock-api.local');
fs.writeFileSync(path.join(currentDir, 'genuine-newman-delayed-report.json'), normalized2, 'utf8');

console.log('Generated genuine Newman fixtures.');
