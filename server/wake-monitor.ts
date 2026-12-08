export interface WakeMonitorOptions {
  intervalMs?: number;
  jumpThresholdMs?: number;
  nowWall?: () => number;
  nowMono?: () => number;
  onWake: (jumpMs: number) => void;
}

const DEFAULT_INTERVAL_MS = 5_000;
const DEFAULT_JUMP_THRESHOLD_MS = 30_000;

export class WakeMonitor {
  private readonly intervalMs: number;
  private readonly jumpThresholdMs: number;
  private readonly nowWall: () => number;
  private readonly nowMono: () => number;
  private readonly onWake: (jumpMs: number) => void;
  private timer: ReturnType<typeof setInterval> | null = null;
  private lastWallMs = 0;
  private lastMonoMs = 0;

  constructor(options: WakeMonitorOptions) {
    this.intervalMs = options.intervalMs ?? DEFAULT_INTERVAL_MS;
    this.jumpThresholdMs = options.jumpThresholdMs ?? DEFAULT_JUMP_THRESHOLD_MS;
    this.nowWall = options.nowWall ?? (() => Date.now());
    this.nowMono = options.nowMono ?? (() => performance.now());
    this.onWake = options.onWake;
  }

  start(): void {
    if (this.timer !== null) return;
    this.lastWallMs = this.nowWall();
    this.lastMonoMs = this.nowMono();
    this.timer = setInterval(() => {
      this.tick();
    }, this.intervalMs);
    if (typeof this.timer === "object" && "unref" in this.timer) {
      this.timer.unref();
    }
  }

  tick(): void {
    const currentWallMs = this.nowWall();
    const currentMonoMs = this.nowMono();
    const wallDelta = currentWallMs - this.lastWallMs;
    const monoDelta = currentMonoMs - this.lastMonoMs;
    this.lastWallMs = currentWallMs;
    this.lastMonoMs = currentMonoMs;

    const driftMs = Math.abs(wallDelta - monoDelta);
    if (driftMs > this.jumpThresholdMs || wallDelta > this.intervalMs + this.jumpThresholdMs) {
      this.onWake(Math.max(driftMs, wallDelta));
    }
  }

  stop(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}
