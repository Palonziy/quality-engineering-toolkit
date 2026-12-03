export class RateLimiter {
  private readonly minIntervalMs: number;
  private nextAvailableMs = 0;
  private chain: Promise<void> = Promise.resolve();

  constructor(rateLimitRps?: number) {
    this.minIntervalMs =
      rateLimitRps !== undefined && rateLimitRps > 0 ? Math.ceil(1000 / rateLimitRps) : 0;
  }

  async waitTurn(): Promise<void> {
    if (this.minIntervalMs <= 0) {
      return;
    }

    const slot = this.chain.then(async () => {
      const now = Date.now();
      const target = Math.max(now, this.nextAvailableMs);
      this.nextAvailableMs = target + this.minIntervalMs;
      const delay = target - now;
      if (delay > 0) {
        await new Promise<void>((resolve) => setTimeout(resolve, delay));
      }
    });

    this.chain = slot.catch(() => undefined);
    await slot;
  }
}
