import { type ServerResponse } from "node:http";

export interface TenantEvent {
  readonly id: number;
  readonly tenantId: string;
  readonly type: string;
  readonly timestamp: string;
  readonly data: Readonly<Record<string, unknown>>;
}

interface SseSubscriber {
  readonly tenantId: string;
  readonly res: ServerResponse;
}

/**
 * Strict tenant-isolated Server-Sent Events (SSE) broadcaster.
 * Events published for tenant A are never delivered to subscribers of tenant B.
 */
export class TenantEventBus {
  private readonly subscribers = new Set<SseSubscriber>();
  private nextEventId = 1;

  subscribe(tenantId: string, res: ServerResponse): () => void {
    const sub: SseSubscriber = { tenantId, res };
    this.subscribers.add(sub);
    return () => {
      this.subscribers.delete(sub);
    };
  }

  publish(tenantId: string, type: string, data: Readonly<Record<string, unknown>>): TenantEvent {
    const event: TenantEvent = {
      id: this.nextEventId++,
      tenantId,
      type,
      timestamp: new Date().toISOString(),
      data,
    };
    const frame = `id: ${event.id}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;

    for (const sub of this.subscribers) {
      if (sub.tenantId === tenantId && !sub.res.writableEnded) {
        sub.res.write(frame);
      }
    }
    return event;
  }

  subscriberCount(tenantId?: string): number {
    if (!tenantId) {
      return this.subscribers.size;
    }
    let count = 0;
    for (const sub of this.subscribers) {
      if (sub.tenantId === tenantId) {
        count += 1;
      }
    }
    return count;
  }

  closeAll(): void {
    for (const sub of this.subscribers) {
      if (!sub.res.writableEnded) {
        sub.res.end();
      }
    }
    this.subscribers.clear();
  }
}
