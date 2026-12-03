import { expect, test } from 'bun:test';
import { memoryAdapter, Transient } from './oauth-memory';

test('idle records are physically removed without another lookup', async () => {
  const rows = new Transient<string>();
  rows.set('synthetic', 'one flow', .02);
  expect(rows.size).toBe(1);
  await Bun.sleep(60);
  expect(rows.size).toBe(0);
});

test('broker storage admits bounded protocol records and records one consumption', () => {
  const adapter = memoryAdapter(true);
  const codes = adapter('AuthorizationCode');
  const interactions = adapter('Interaction');
  interactions.upsert('switch', {grantId:'grant'}, 60);
  codes.upsert('code', {grantId:'grant'}, 60);
  codes.consume('code');
  expect(codes.find('code')?.consumed).toBeGreaterThan(0);
  expect(() => codes.consume('code')).toThrow();
  codes.revokeByGrantId('grant');
  expect(codes.find('code')).toBeUndefined();
  expect(interactions.find('switch')?.grantId).toBe('grant');
  expect(() => adapter('AccessToken').upsert('token',{},300)).toThrow();
  expect(() => adapter('Session').upsert('session',{},301)).toThrow();
});
