import { describe, expect, it } from 'vitest';
import {
  formatErrorSummary,
  redactSensitiveText,
  sanitizeDisplayText,
  sanitizeText,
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
});
