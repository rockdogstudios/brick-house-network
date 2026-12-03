// Single-process adapter for the local reference issuer. Every user-related
// entry has a TTL and a deletion timer, even if nobody ever reads it again.
import { errors } from 'oidc-provider';

export class Transient<T> {
  private rows = new Map<string, { value: T, deadline: number, timer: ReturnType<typeof setTimeout> }>();

  set(id: string, value: T, seconds = 300) {
    if (!Number.isFinite(seconds) || seconds <= 0 || seconds > 300) throw new Error('unbounded record lifetime');
    this.remove(id);
    if (this.rows.size >= 1024) throw new Error('local authorization store is full');
    const timer = setTimeout(() => this.remove(id), seconds * 1000);
    timer.unref();
    this.rows.set(id, { value, deadline: Date.now() + seconds * 1000, timer });
  }
  get(id: string) {
    const row = this.rows.get(id);
    if (row && row.deadline > Date.now()) return row.value;
    this.remove(id);
  }
  remove(id: string) {
    const row = this.rows.get(id);
    if (row) clearTimeout(row.timer);
    this.rows.delete(id);
  }
  *entries(): IterableIterator<[string,T]> {
    for (const key of this.rows.keys()) {
      const value = this.get(key);
      if (value !== undefined) yield [key,value];
    }
  }
  get size() { return this.rows.size; }
}

// The reference provider calls this public adapter interface. No code or token
// parsing is implemented here. Each peer gets a fresh set of tables at startup.
export function memoryAdapter(isBroker: boolean) {
  type Payload = { grantId?: string, uid?: string, consumed?: number };
  const tables = new Map<string,Transient<Payload>>();
  return (model: string) => {
    let records = tables.get(model);
    if (!records) { records = new Transient(); tables.set(model, records); }
    const rows = records;
    return {
      upsert(id: string, payload: Payload, ttl: number) {
        if (!['Grant','Interaction','Session','AuthorizationCode'].includes(model) &&
            !(model === 'AccessToken' && !isBroker)) throw new Error('unexpected stateful provider model');
        rows.set(id, structuredClone(payload), ttl);
      },
      find(id: string) { return rows.get(id); },
      findByUid(uid: string) {
        for (const [, value] of rows.entries()) if (value.uid === uid) return value;
      },
      destroy(id: string) { rows.remove(id); },
      consume(id: string) {
        const value = rows.get(id);
        if (!value || value.consumed) throw new errors.InvalidGrant('authorization code unavailable');
        // This check and assignment execute together on this single event loop.
        value.consumed = Math.floor(Date.now()/1000);
      },
      revokeByGrantId(grant: string) {
        // The provider calls each revocable model's adapter. An in-flight switch
        // can reference the old grant in an Interaction and must survive logout.
        for (const [id,value] of rows.entries()) if (value.grantId === grant) rows.remove(id);
      },
    };
  };
}
