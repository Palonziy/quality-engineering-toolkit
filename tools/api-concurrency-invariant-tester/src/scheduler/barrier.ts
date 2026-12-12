import { EXIT_CODES } from '../cli/exit-codes.js';
import { RaceGuardError } from '../domain/errors.js';

export class ReleaseBarrier {
  private readonly total: number;
  private arrived = 0;
  private released = false;
  private readonly waiters: Array<() => void> = [];

  constructor(totalParticipants: number) {
    this.total = Math.max(1, totalParticipants);
  }

  async arriveAndWait(signal?: AbortSignal): Promise<void> {
    if (this.released || signal?.aborted) {
      return;
    }

    this.arrived += 1;
    if (this.arrived >= this.total) {
      this.releaseAll();
      return;
    }

    await new Promise<void>((resolve) => {
      let done = false;
      const onDone = (): void => {
        if (done) {
          return;
        }
        done = true;
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
        resolve();
      };
      const onAbort = (): void => {
        onDone();
      };
      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }
      this.waiters.push(onDone);
    });
  }

  releaseAll(): void {
    if (this.released) {
      return;
    }
    this.released = true;
    const pending = this.waiters.splice(0, this.waiters.length);
    for (const wake of pending) {
      wake();
    }
  }
}

export class RequestBudget {
  private used = 0;
  private readonly maxTotalRequests: number;

  constructor(maxTotalRequests: number) {
    this.maxTotalRequests = maxTotalRequests;
  }

  /**
   * Counts requests against the budget. With `force` the request is counted but never
   * refused: cleanup must still run when the budget is exhausted, and it must be visible in
   * the reported request total.
   */
  consume(count = 1, force = false): void {
    if (!force && this.used + count > this.maxTotalRequests) {
      throw new RaceGuardError(
        `Request budget exceeded: ${String(this.used + count)} > safety.maxTotalRequests (${String(this.maxTotalRequests)})`,
        EXIT_CODES.INPUT_ERROR,
      );
    }
    this.used += count;
  }

  /** Returns requests that were reserved but never sent (release barrier did not form). */
  refund(count: number): void {
    this.used = Math.max(0, this.used - Math.max(0, count));
  }

  getUsed(): number {
    return this.used;
  }
}
