import { describe, it, expect } from 'vitest';
import assert from 'node:assert/strict';
import { ensureAuditCollection, writeAuditRow } from '../src/audit.js';
import { AUDIT_COLLECTION } from '../src/schema.js';
import type { AuditRow } from '../src/types.js';

interface Recorder {
  collectionsCreated: unknown[];
  fieldsCreated: Array<{ collection: string; field: unknown }>;
  fieldsUpdated: Array<{ collection: string; field: string }>;
  relationsCreated: unknown[];
  itemsCreated: Array<{ collection: string; data: unknown }>;
  collectionExists: boolean;
  failOnFieldCreate?: 'duplicate' | 'other';
  failOnRelationCreate?: 'duplicate' | 'other';
}

function makeServices(rec: Recorder) {
  return {
    CollectionsService: class {
      async createOne(data: unknown) {
        if (rec.collectionExists) {
          throw new Error('Collection already exists');
        }
        rec.collectionsCreated.push(data);
        return AUDIT_COLLECTION;
      }
    },
    FieldsService: class {
      async createField(collection: string, field: unknown) {
        rec.fieldsCreated.push({ collection, field });
        if (rec.failOnFieldCreate === 'duplicate') {
          throw new Error('Field already exists');
        }
        if (rec.failOnFieldCreate === 'other') {
          throw new Error('boom');
        }
      }
      async updateField(collection: string, field: { field: string }) {
        rec.fieldsUpdated.push({ collection, field: field.field });
      }
    },
    RelationsService: class {
      async createOne(relation: unknown) {
        rec.relationsCreated.push(relation);
        if (rec.failOnRelationCreate === 'duplicate') {
          throw new Error('Relation already exists');
        }
        if (rec.failOnRelationCreate === 'other') {
          throw new Error('boom');
        }
      }
    },
    ItemsService: class {
      collection: string;
      constructor(collection: string) {
        this.collection = collection;
      }
      async createOne(data: unknown) {
        rec.itemsCreated.push({ collection: this.collection, data });
        return 'audit-id-123';
      }
    },
  };
}

function makeRow(): AuditRow {
  return {
    file_id: 'file-1',
    filename: 'a.pdf',
    filename_disk: 'a.pdf',
    mime_type: 'application/pdf',
    file_size: 100,
    scan_result: 'clean',
    viruses: [],
    action_taken: 'none',
    scanner_backend: 'clamav',
    scanner_version: 'ClamAV 1.4',
    scan_duration_ms: 12,
    scanned_at: new Date().toISOString(),
    error_message: null,
    triggered_by: null,
  };
}

describe('ensureAuditCollection', () => {
  it('creates the audit collection when it does not exist', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: false,
    };
    const services = makeServices(rec);
    await ensureAuditCollection(services as any, {});
    assert.equal(rec.collectionsCreated.length, 1);
    assert.equal(rec.fieldsCreated.length, 1);
    assert.equal(rec.fieldsCreated[0].collection, 'directus_files');
  });

  it('skips collection creation when it already exists', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
    };
    const services = makeServices(rec);
    await ensureAuditCollection(services as any, {});
    assert.equal(rec.collectionsCreated.length, 0);
    assert.equal(rec.fieldsCreated.length, 1);
  });

  it('swallows duplicate-column errors when adding quarantine field', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
      failOnFieldCreate: 'duplicate',
    };
    const services = makeServices(rec);
    await assert.doesNotReject(ensureAuditCollection(services as any, {}));
  });

  it('does not throw when adding quarantine field fails for other reasons', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
      failOnFieldCreate: 'other',
    };
    const services = makeServices(rec);
    await assert.doesNotReject(ensureAuditCollection(services as any, {}));
  });

  it('creates m2o relations for file_id and triggered_by', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
    };
    const services = makeServices(rec);
    await ensureAuditCollection(services as any, {});
    assert.equal(rec.relationsCreated.length, 2);
    const relations = rec.relationsCreated as Array<{
      collection: string;
      field: string;
      related_collection: string;
    }>;
    const byField = Object.fromEntries(relations.map((r) => [r.field, r]));
    assert.equal(byField.file_id.related_collection, 'directus_files');
    assert.equal(byField.triggered_by.related_collection, 'directus_users');
  });

  it('swallows duplicate-relation errors (idempotent)', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
      failOnRelationCreate: 'duplicate',
    };
    const services = makeServices(rec);
    await assert.doesNotReject(ensureAuditCollection(services as any, {}));
  });

  it('does NOT call updateField when resetMeta is false (default)', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
    };
    const services = makeServices(rec);
    await ensureAuditCollection(services as any, {}, { resetMeta: false });
    expect(rec.fieldsUpdated.length).toBe(0);
  });

  it('does NOT call updateField on a fresh collection even if resetMeta is true', async () => {
    // First install — fields just got created via createOne, no need to refresh.
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: false,
    };
    const services = makeServices(rec);
    await ensureAuditCollection(services as any, {}, { resetMeta: true });
    expect(rec.fieldsUpdated.length).toBe(0);
  });

  it('refreshes meta on every audit field when resetMeta is true and the collection exists', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
    };
    const services = makeServices(rec);
    await ensureAuditCollection(services as any, {}, { resetMeta: true });
    // Every field in AUDIT_FIELDS should have been pushed through updateField.
    expect(rec.fieldsUpdated.length).toBeGreaterThan(10);
    const updatedFields = rec.fieldsUpdated.map((u) => u.field);
    expect(updatedFields).toContain('file_id');
    expect(updatedFields).toContain('triggered_by');
    expect(updatedFields).toContain('scan_result');
    for (const u of rec.fieldsUpdated) {
      expect(u.collection).toBe(AUDIT_COLLECTION);
    }
  });
});

describe('writeAuditRow', () => {
  it('writes a row to the audit collection and returns the id', async () => {
    const rec: Recorder = {
      collectionsCreated: [],
      fieldsCreated: [],
      fieldsUpdated: [],
      relationsCreated: [],
      itemsCreated: [],
      collectionExists: true,
    };
    const services = makeServices(rec);
    const id = await writeAuditRow(makeRow(), services as any, {});
    assert.equal(id, 'audit-id-123');
    assert.equal(rec.itemsCreated.length, 1);
    assert.equal(rec.itemsCreated[0].collection, AUDIT_COLLECTION);
  });

  it('regression contract: callers must null file_id when action is "deleted"', async () => {
    // This test documents the second half of the FK delete contract.
    // The first half is implemented in src/index.ts where we set
    // persistedFileId = actionTaken === 'deleted' ? null : fileId.
    // Verifies a row with file_id=null inserts successfully (mocked FK pass).
    const services = {
      ItemsService: class {
        constructor(_c: string) {}
        async createOne(data: { file_id: string | null }) {
          if (data.file_id !== null) {
            throw new Error('FK violation');
          }
          return 'ok';
        }
      },
    } as any;
    const row = { ...makeRow(), file_id: null };
    expect(await writeAuditRow(row, services, {})).toBe('ok');
  });

  it('rejects audit row insertion when the FK target is gone (regression)', async () => {
    // After the scanner deletes the directus_files row, the audit row's
    // file_id must be null — otherwise the FK constraint we added rejects
    // the insert with "Invalid foreign key for field file_id". This test
    // documents the contract that callers must null-out file_id on delete.
    const services = {
      ItemsService: class {
        constructor(_c: string) {}
        async createOne(data: { file_id: string | null }) {
          if (data.file_id !== null) {
            throw new Error(
              'Invalid foreign key for field "file_id" in collection "virus_scan_logs"',
            );
          }
          return 'ok';
        }
      },
    } as any;

    const liveRow = makeRow();
    expect(await writeAuditRow(liveRow, services, {})).toBe(null);

    const postDeleteRow = { ...makeRow(), file_id: null };
    expect(await writeAuditRow(postDeleteRow, services, {})).toBe('ok');
  });

  it('returns null when the items service throws (no propagation)', async () => {
    const services = {
      ItemsService: class {
        constructor(_c: string) {}
        async createOne() {
          throw new Error('db down');
        }
      },
    } as any;
    const id = await writeAuditRow(makeRow(), services, {});
    assert.equal(id, null);
  });
});
