import { describe, expect, it } from 'vitest';
import { applyPatch, isPatch, mergeJson } from '../src/cloud/json.ts';

describe('cloud json hardening', () => {
  it('does not pollute Object.prototype when merging __proto__', () => {
    const before = Object.prototype.hasOwnProperty('pollutedByMerge');
    const merged = mergeJson({}, JSON.parse('{"__proto__":{"pollutedByMerge":true},"ok":1}'));
    expect((merged as { ok: number }).ok).toBe(1);
    expect(Object.prototype.hasOwnProperty('pollutedByMerge')).toBe(before);
    expect(({} as { pollutedByMerge?: boolean }).pollutedByMerge).toBeUndefined();
  });

  it('skips constructor and prototype keys during merge', () => {
    const merged = mergeJson({ keep: true }, { constructor: { hacked: true }, prototype: { x: 1 }, safe: 2 });
    expect(merged).toEqual({ keep: true, safe: 2 });
    expect(Object.hasOwn(merged as object, 'constructor')).toBe(false);
  });

  it('rejects JSON Patch paths that target prototype keys', () => {
    expect(isPatch([{ op: 'add', path: '/__proto__/polluted', value: true }])).toBe(false);
    expect(isPatch([{ op: 'add', path: '/constructor/prototype/x', value: 1 }])).toBe(false);
    expect(applyPatch({}, [{ op: 'add', path: '/__proto__', value: { polluted: true } }])).toMatchObject({
      ok: false,
    });
  });
});
