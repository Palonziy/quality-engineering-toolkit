import { describe, expect, it } from 'vitest';
import {
  formatSafeErrorSummary,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeHeaderValue,
  sanitizeText,
} from '../../src/domain/redaction.js';

describe('redaction & ANSI sanitization', () => {
  it('strips ANSI CSI, OSC, DCS, and C1 escape sequences', () => {
    const raw = '\x1b[31mRate Limited\x1b[0m \x1b]0;spoof\x07ok \x1bPdcs\x1b\\ \x9b31mC1\x9b0m';
    expect(sanitizeText(raw)).toBe('Rate Limited ok  C1');
    expect(sanitizeDisplayText('  Folder\x1b[31m\n\tExports  ')).toBe('Folder Exports');
  });

  it('redacts sensitive headers, Bearer/JWT tokens, userinfo, and query secrets conservatively', () => {
    expect(sanitizeHeaderValue('authorization', 'Bearer tok_abc123', true)).toBe('[REDACTED]');
    expect(sanitizeHeaderValue('x-api-key', 'secret_key_val', true)).toBe('[REDACTED]');
    expect(sanitizeHeaderValue('x-api-key', 'secret_key_val', false)).toBe('secret_key_val');

    const rawUrl =
      'https://alice:pw99@api.example.com/v1/export?api_key=k_live_999&token=eyJhbGciOiJIUzI1NiJ9.payload123.sig456789&page=2';
    const redacted = redactSensitiveText(rawUrl);
    expect(redacted).not.toContain('pw99');
    expect(redacted).not.toContain('k_live_999');
    expect(redacted).not.toContain('payload123');
    expect(redacted).toContain('https://[REDACTED]@api.example.com');
    expect(redacted).toContain('api_key=[REDACTED]&token=[REDACTED]&page=2');

    const errSummary = formatSafeErrorSummary(
      'Failed ghp_1234567890abcdefghijklmnop ' + 'a'.repeat(350),
      true,
    );
    expect(errSummary.length).toBeLessThanOrEqual(300);
    expect(errSummary).not.toContain('ghp_1234567890');
    expect(errSummary).toContain('[REDACTED_TOKEN]');

    const quoted = redactSensitiveText(
      '{"api_key":"secret_abc","client_secret":\'single_val_99\'}',
    );
    expect(quoted).toBe('{"api_key":"[REDACTED]","client_secret":\'[REDACTED]\'}');

    // Linear time on huge unclosed quoted secret (ReDoS guard)
    const start = Date.now();
    const unclosed = `api_key="${'a'.repeat(50_000)}`;
    const safeOut = redactSensitiveText(unclosed);
    expect(Date.now() - start).toBeLessThan(250);
    expect(safeOut).toContain('api_key="');
    expect(safeOut.length).toBeLessThanOrEqual(unclosed.length);
  });
});
