import { describe, it, expect } from 'vitest';
import { AUDIT_FIELDS, AUDIT_RELATIONS } from '../src/schema.js';

describe('AUDIT_FIELDS layout', () => {
  it('every field has a sort, width, and meta block', () => {
    for (const f of AUDIT_FIELDS) {
      const meta = f.meta as Record<string, unknown> | undefined;
      expect(meta, `${f.field}: meta missing`).toBeDefined();
      expect(meta?.sort, `${f.field}: meta.sort missing`).toBeDefined();
      expect(meta?.width, `${f.field}: meta.width missing`).toBeDefined();
    }
  });

  it('sort values are unique and strictly ascending', () => {
    const sorts = AUDIT_FIELDS.map((f) => (f.meta as { sort: number }).sort);
    expect(new Set(sorts).size).toBe(sorts.length);
    for (let i = 1; i < sorts.length; i++) {
      expect(sorts[i]).toBeGreaterThan(sorts[i - 1]);
    }
  });

  it('uses only "half" or "full" widths', () => {
    for (const f of AUDIT_FIELDS) {
      expect(['half', 'full']).toContain(
        (f.meta as { width: string }).width,
      );
    }
  });

  it('m2o fields have a relation entry', () => {
    const m2oFields = AUDIT_FIELDS.filter((f) => {
      const special = (f.meta as { special?: string[] } | undefined)?.special;
      return Array.isArray(special) && special.includes('m2o');
    }).map((f) => f.field);

    const relationFields = AUDIT_RELATIONS.map((r) => r.field);
    for (const m2oField of m2oFields) {
      expect(relationFields).toContain(m2oField);
    }
  });

  it('every relation points at one of: directus_files, directus_users', () => {
    for (const r of AUDIT_RELATIONS) {
      expect(['directus_files', 'directus_users']).toContain(
        r.related_collection,
      );
      expect(r.schema?.on_delete).toBe('SET NULL');
    }
  });
});
