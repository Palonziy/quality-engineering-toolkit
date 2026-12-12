import { describe, expect, it } from 'vitest';
import {
  MAX_RAW_TEXT_LENGTH,
  formatDescriptiveText,
  formatErrorSummary,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeText,
  truncateCodeUnits,
} from '../../src/domain/redaction.js';

describe('sanitizeText & redactSensitiveText', () => {
  it('strips ANSI CSI, OSC, DCS, and C1 8-bit escape sequences and control characters', () => {
    const raw =
      '\x1b[31mTest failed\x1b[39m\x07 with \x1b]0;evil-title\x07alert\x1bPdcs-payload\x1b\\ and \x9b31mC1\x9b0m';
    expect(sanitizeText(raw)).toBe('Test failed with alert and C1');
    expect(sanitizeDisplayText('  suite\x1b[31m\n\tname  ')).toBe('suite name');
  });

  it('redacts Bearer/Basic/Token headers, URL userinfo across protocols, and query tokens without eating quotes', () => {
    const input =
      'fetch("https://alice:s3cr3t@example.com/cb?access_token=tok_123&page=2") db=postgres://admin:p4ss@db.local:5432/app ws=wss://tok@stream.test auth="Bearer eyJhbGciOiJIUzI1NiJ9.abc.def"';
    const redacted = redactSensitiveText(input);

    expect(redacted).not.toContain('s3cr3t');
    expect(redacted).not.toContain('tok_123');
    expect(redacted).not.toContain('p4ss');
    expect(redacted).not.toContain('tok@stream');
    expect(redacted).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(redacted).toContain('page=2")');
    expect(redacted).toContain('access_token=[REDACTED]&page=2');
    expect(redacted).not.toContain('[REDACTED]]');
    expect(redacted).toContain('postgres://[REDACTED]@db.local:5432/app');
    expect(redacted).toContain('wss://[REDACTED]@stream.test');
  });

  it('redacts JSON-serialized secrets, quoted secrets with spaces, raw JWTs, and token prefixes', () => {
    const input =
      '{"api_key":"my_secret_value"} password="my secret pass" jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345678 ghp_1234567890abcdefghijklmnop';
    const redacted = redactSensitiveText(input);

    expect(redacted).not.toContain('my_secret_value');
    expect(redacted).not.toContain('my secret pass');
    expect(redacted).not.toContain('eyJzdWIiOiIxIn0');
    expect(redacted).not.toContain('ghp_1234567890');
    expect(redacted).toContain('{"api_key":"[REDACTED]"}');
    expect(redacted).toContain('password="[REDACTED]"');
    expect(redacted).toContain('[REDACTED_JWT]');
    expect(redacted).toContain('[REDACTED_TOKEN]');
  });

  it('truncates long summaries safely and respects redact=false', () => {
    const longInput = 'Bearer secret123 ' + 'x'.repeat(400);
    const redactedSummary = formatErrorSummary(longInput, true);
    expect(redactedSummary.length).toBeLessThanOrEqual(300);
    expect(redactedSummary.endsWith('...')).toBe(true);
    expect(redactedSummary).not.toContain('secret123');

    const unredactedSummary = formatErrorSummary('Bearer secret123', false);
    expect(unredactedSummary).toBe('Bearer secret123');
  });

  it('redacts secrets behind prefixed keys, headers, cookies and common provider token formats', () => {
    const cases: Array<[input: string, leaked: string]> = [
      ['DB_PASSWORD=hunter2hunter2 next', 'hunter2hunter2'],
      ['AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', 'wJalrXUtnFEMI'],
      ['MY_API_KEY=abcd1234efgh', 'abcd1234efgh'],
      ['GITHUB_TOKEN=ghs_abcdefghijklmnopqrstuvwxyz0123456789', 'ghs_abcdefghij'],
      ['{"token":"abc123def456"}', 'abc123def456'],
      ['Authorization: abcdef0123456789rawtoken', 'abcdef0123456789rawtoken'],
      ['Cookie: session=abc123; theme=dark trailing', 'abc123'],
      ['set-cookie: sid=s%3Aabc.def; Path=/; HttpOnly', 's%3Aabc.def'],
      ['x-api-key: 12345abcdef', '12345abcdef'],
      ['pwd=hunter2', 'hunter2'],
      ['leaked glpat-ABCDEFGHIJKLMNOPQRST in log', 'glpat-ABCDEFGHIJKLMNOPQRST'],
      ['leaked sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD', 'sk-proj-abcdefghij'],
      ['leaked AIzaSyA1234567890abcdefghijklmnopqrstuvw', 'AIzaSyA1234567890'],
      [
        `leaked ${['sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc'].join('_')}`,
        ['sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc'].join('_'),
      ],
      ['leaked ghs_abcdefghijklmnopqrstuvwxyz0123456789', 'ghs_abcdefghij'],
      [
        '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
        'MIIEowIBAAKCAQEA',
      ],
    ];
    for (const [input, leaked] of cases) {
      const redacted = redactSensitiveText(input);
      expect(redacted, input).not.toContain(leaked);
      expect(redacted, input).toContain('[REDACTED');
    }
    expect(redactSensitiveText('Cookie: session=abc123; theme=dark trailing')).toBe(
      'Cookie: [REDACTED] trailing',
    );
    expect(redactSensitiveText('password: "abc\\"def" tail')).toBe('password: "[REDACTED]" tail');
  });

  it('leaves ordinary prose that merely mentions auth words untouched', () => {
    for (const prose of [
      'expected token to be visible',
      'Basic authentication failed',
      'Token expired yesterday',
      'Bearer token is missing',
      'passwordless login failed',
      'tokens=5 and secretary=bob',
      'locator("input[name=password]") expected value: "hunter2"',
      'Expected: "secret" Received: "public"',
    ]) {
      expect(redactSensitiveText(prose)).toBe(prose);
    }
  });

  it('completes on inputs that caused catastrophic regex backtracking', () => {
    // On 0.1.1 the first input alone (a 60-byte error message) did not finish within minutes
    // and the second took over a minute. Every pattern is linear now, so the whole batch takes
    // milliseconds; the ceiling is three orders of magnitude above that.
    const pathological = [
      `password="${'\\'.repeat(50)}`,
      `password="${'\\'.repeat(5_000)}`,
      'a.'.repeat(300_000),
      'x://'.repeat(100_000),
      `http://${'a:'.repeat(100_000)}`,
      'eyJ'.repeat(100_000),
      `Bearer ${' '.repeat(100_000)}`,
      'password='.repeat(50_000),
      `${'secret-'.repeat(50_000)}=`,
      `token:"${'\\"'.repeat(50_000)}`,
      `Cookie: ${'a;'.repeat(100_000)}`,
      '-----BEGIN PRIVATE KEY-----'.repeat(20_000),
      'sk-'.repeat(100_000),
      'a@'.repeat(100_000),
    ];
    const startedAt = performance.now();
    for (const input of pathological) {
      expect(formatErrorSummary(input, true).length).toBeLessThanOrEqual(300);
      expect(formatDescriptiveText(input, true).length).toBeLessThanOrEqual(MAX_RAW_TEXT_LENGTH);
      // The exported primitive has no length cap of its own and must stay linear as well.
      expect(typeof redactSensitiveText(input)).toBe('string');
    }
    expect(performance.now() - startedAt).toBeLessThan(20_000);
  }, 60_000);

  it('bounds the text it scans and never keeps a secret cut off by that bound', () => {
    // A secret that starts inside the scanned window and continues past it.
    const secret = `ghp_${'A1b2'.repeat(60)}`;
    const raw = `${'word '.repeat(405)}token=${secret}`;
    const described = formatDescriptiveText(raw, true);
    expect(described).not.toContain('ghp_');
    expect(described.length).toBeLessThanOrEqual(2_048);

    // Text beyond the raw cap is never looked at, so it cannot appear in the output.
    const beyondCap = `${'y'.repeat(MAX_RAW_TEXT_LENGTH)}TAIL_MARKER`;
    expect(formatDescriptiveText(beyondCap, false)).not.toContain('TAIL_MARKER');
  });

  it('never splits a surrogate pair when truncating', () => {
    const summary = formatErrorSummary(`${'x'.repeat(296)}\u{1F600}\u{1F600}\u{1F600}`, true);
    expect(summary).toBe(`${'x'.repeat(296)}...`);
    expect(() => encodeURIComponent(summary)).not.toThrow();
    expect(truncateCodeUnits('ab\u{1F600}', 3)).toBe('ab');
    expect(truncateCodeUnits('ab\u{1F600}', 4)).toBe('ab\u{1F600}');
  });
});
