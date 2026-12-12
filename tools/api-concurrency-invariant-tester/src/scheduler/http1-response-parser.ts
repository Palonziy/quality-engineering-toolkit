/**
 * Incremental HTTP/1.1 response parser for the raw-socket (last-byte) release path.
 *
 * Every byte is examined once: header bytes are scanned with a small terminator state
 * machine, body bytes are appended to a chunk list. The previous implementation concatenated
 * and re-parsed the whole buffer on every `data` event (quadratic for slow or large
 * responses) and treated a connection that closed mid-body as a complete response.
 */

const MAX_HEADER_BYTES = 64 * 1024;
const MAX_CHUNK_LINE_BYTES = 1024;

type Phase =
  'headers' | 'length' | 'chunk-size' | 'chunk-data' | 'chunk-crlf' | 'trailers' | 'close' | 'done';

export interface ParsedHttp1Response {
  status: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  body: Buffer;
  /** Body was cut because it exceeded the configured size bound. */
  truncated: boolean;
  /** Protocol-level problem; when set the response must not be trusted as complete. */
  error: string | null;
}

export class Http1ResponseParser {
  private phase: Phase = 'headers';
  private readonly isHeadRequest: boolean;
  private readonly maxBodyBytes: number;

  private headerChunks: Buffer[] = [];
  private headerBytes = 0;
  private terminatorProgress = 0;

  private status: number | null = null;
  private headers: Record<string, string> = {};
  private setCookies: string[] = [];

  private readonly bodyChunks: Buffer[] = [];
  private bodyBytes = 0;
  private remaining = 0;
  private declaredLength: number | null = null;
  private lineBuffer = '';
  private truncated = false;
  private error: string | null = null;
  private sawAnyByte = false;

  constructor(options: { method: string; maxBodyBytes: number }) {
    this.isHeadRequest = options.method.toUpperCase() === 'HEAD';
    this.maxBodyBytes = options.maxBodyBytes;
  }

  get done(): boolean {
    return this.phase === 'done';
  }

  push(chunk: Buffer): void {
    let offset = 0;
    if (chunk.byteLength > 0) {
      this.sawAnyByte = true;
    }
    while (offset < chunk.byteLength && this.phase !== 'done') {
      switch (this.phase) {
        case 'headers':
          offset = this.consumeHeaders(chunk, offset);
          break;
        case 'length': {
          const take = Math.min(this.remaining, chunk.byteLength - offset);
          this.appendBody(chunk.subarray(offset, offset + take));
          this.remaining -= take;
          offset += take;
          if (this.remaining === 0) {
            this.phase = 'done';
          }
          break;
        }
        case 'close':
          this.appendBody(chunk.subarray(offset));
          offset = chunk.byteLength;
          break;
        case 'chunk-size':
        case 'chunk-crlf':
        case 'trailers':
          offset = this.consumeLine(chunk, offset);
          break;
        case 'chunk-data': {
          const take = Math.min(this.remaining, chunk.byteLength - offset);
          this.appendBody(chunk.subarray(offset, offset + take));
          this.remaining -= take;
          offset += take;
          if (this.remaining === 0) {
            this.phase = 'chunk-crlf';
          }
          break;
        }
        default:
          offset = chunk.byteLength;
          break;
      }
    }
  }

  /** Signals that the peer closed the connection. */
  end(): void {
    if (this.phase === 'done') {
      return;
    }
    if (this.phase === 'close') {
      // Close-delimited body: the close IS the end of the message.
      this.phase = 'done';
      return;
    }
    if (this.phase === 'headers') {
      this.fail(
        this.sawAnyByte
          ? 'Connection closed before the response headers were complete'
          : 'Connection closed without a response',
      );
      return;
    }
    if (this.phase === 'length') {
      const declared = this.declaredLength ?? 0;
      this.fail(
        `Response body incomplete: received ${String(declared - this.remaining)} of ${String(declared)} bytes declared by Content-Length before the connection closed`,
      );
      return;
    }
    this.fail('Response body incomplete: chunked body ended before the terminating chunk');
  }

  result(): ParsedHttp1Response {
    return {
      status: this.status,
      headers: this.headers,
      setCookies: this.setCookies,
      body:
        this.bodyChunks.length === 1
          ? (this.bodyChunks[0] ?? Buffer.alloc(0))
          : Buffer.concat(this.bodyChunks),
      truncated: this.truncated,
      error: this.error,
    };
  }

  private fail(message: string): void {
    this.error = message;
    this.phase = 'done';
  }

  private appendBody(part: Buffer): void {
    if (part.byteLength === 0) {
      return;
    }
    const room = this.maxBodyBytes - this.bodyBytes;
    if (part.byteLength > room) {
      if (room > 0) {
        this.bodyChunks.push(part.subarray(0, room));
        this.bodyBytes += room;
      }
      this.truncated = true;
      this.phase = 'done';
      return;
    }
    this.bodyChunks.push(part);
    this.bodyBytes += part.byteLength;
  }

  private consumeHeaders(chunk: Buffer, start: number): number {
    for (let i = start; i < chunk.byteLength; i += 1) {
      const byte = chunk[i];
      // Terminator "\r\n\r\n": progress 0..4.
      if (byte === 0x0d) {
        this.terminatorProgress = this.terminatorProgress === 2 ? 3 : 1;
      } else if (byte === 0x0a) {
        this.terminatorProgress =
          this.terminatorProgress === 1 ? 2 : this.terminatorProgress === 3 ? 4 : 0;
      } else {
        this.terminatorProgress = 0;
      }
      this.headerBytes += 1;
      if (this.terminatorProgress === 4) {
        this.headerChunks.push(chunk.subarray(start, i + 1));
        const block = Buffer.concat(this.headerChunks).toString('latin1');
        this.headerChunks = [];
        this.headerBytes = 0;
        this.terminatorProgress = 0;
        this.interpretHeaderBlock(block);
        return i + 1;
      }
      if (this.headerBytes > MAX_HEADER_BYTES) {
        this.fail(`Response headers exceed ${String(MAX_HEADER_BYTES)} bytes`);
        return chunk.byteLength;
      }
    }
    this.headerChunks.push(chunk.subarray(start));
    return chunk.byteLength;
  }

  private interpretHeaderBlock(block: string): void {
    const lines = block.split('\r\n');
    const statusLine = lines[0] ?? '';
    const match = /^HTTP\/1\.[01] (\d{3})(?: |$)/.exec(statusLine);
    if (!match) {
      this.fail('Malformed HTTP/1.1 response (invalid status line)');
      return;
    }
    const status = Number(match[1]);

    const headers: Record<string, string> = {};
    const setCookies: string[] = [];
    const contentLengths: string[] = [];
    let lastKey: string | null = null;
    for (let i = 1; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      if (line.length === 0) {
        continue;
      }
      if ((line.startsWith(' ') || line.startsWith('\t')) && lastKey !== null) {
        // obs-fold continuation of the previous field value.
        headers[lastKey] = `${headers[lastKey] ?? ''} ${line.trim()}`;
        continue;
      }
      const colon = line.indexOf(':');
      if (colon <= 0) {
        continue;
      }
      const key = line.slice(0, colon).trim().toLowerCase();
      const value = line.slice(colon + 1).trim();
      lastKey = key;
      if (key === 'set-cookie') {
        setCookies.push(value);
        headers[key] = headers[key] !== undefined ? `${headers[key]}; ${value}` : value;
      } else {
        if (key === 'content-length') {
          contentLengths.push(value);
        }
        headers[key] = headers[key] !== undefined ? `${headers[key]}, ${value}` : value;
      }
    }

    if (status >= 100 && status < 200 && status !== 101) {
      // Interim response: the final response follows on the same connection.
      this.phase = 'headers';
      return;
    }

    this.status = status;
    this.headers = headers;
    this.setCookies = setCookies;

    // RFC 9112 section 6.3: these responses never carry a body, whatever the headers say.
    if (this.isHeadRequest || status === 204 || status === 304 || status === 101) {
      this.phase = 'done';
      return;
    }

    const transferEncoding = (headers['transfer-encoding'] ?? '').toLowerCase();
    if (transferEncoding.length > 0) {
      const codings = transferEncoding.split(',').map((c) => c.trim());
      if (codings[codings.length - 1] === 'chunked') {
        this.phase = 'chunk-size';
        this.lineBuffer = '';
        return;
      }
      this.phase = 'close';
      return;
    }

    if (contentLengths.length > 0) {
      const distinct = new Set(contentLengths);
      const raw = contentLengths[0] ?? '';
      if (distinct.size > 1 || !/^\d{1,15}$/.test(raw)) {
        this.fail('Malformed HTTP/1.1 response (invalid Content-Length)');
        return;
      }
      const length = Number(raw);
      this.declaredLength = length;
      this.remaining = length;
      this.phase = length === 0 ? 'done' : 'length';
      return;
    }

    this.phase = 'close';
  }

  /** Consumes one CRLF-terminated control line of a chunked body. */
  private consumeLine(chunk: Buffer, start: number): number {
    const newline = chunk.indexOf(0x0a, start);
    const end = newline === -1 ? chunk.byteLength : newline;
    this.lineBuffer += chunk.subarray(start, end).toString('latin1');
    if (this.lineBuffer.length > MAX_CHUNK_LINE_BYTES) {
      this.fail('Malformed chunked response (control line too long)');
      return chunk.byteLength;
    }
    if (newline === -1) {
      return chunk.byteLength;
    }
    const line = this.lineBuffer.endsWith('\r') ? this.lineBuffer.slice(0, -1) : this.lineBuffer;
    this.lineBuffer = '';

    if (this.phase === 'chunk-crlf') {
      if (line.length !== 0) {
        this.fail('Malformed chunked response (missing CRLF after chunk data)');
        return chunk.byteLength;
      }
      this.phase = 'chunk-size';
    } else if (this.phase === 'chunk-size') {
      const sizeText = (line.split(';')[0] ?? '').trim();
      if (!/^[0-9a-fA-F]{1,12}$/.test(sizeText)) {
        this.fail('Malformed chunked response (invalid chunk size)');
        return chunk.byteLength;
      }
      const size = Number.parseInt(sizeText, 16);
      if (size === 0) {
        this.phase = 'trailers';
      } else {
        this.remaining = size;
        this.phase = 'chunk-data';
      }
    } else if (line.length === 0) {
      // Empty line after the (possibly empty) trailer section ends the message.
      this.phase = 'done';
    }
    return newline + 1;
  }
}
