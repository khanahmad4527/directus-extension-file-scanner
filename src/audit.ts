import type { AuditRow, Logger } from './types.js';
import {
  AUDIT_COLLECTION,
  AUDIT_COLLECTION_META,
  AUDIT_FIELDS,
  AUDIT_RELATIONS,
  QUARANTINE_FIELD,
} from './schema.js';

export interface DirectusServices {
  CollectionsService: new (opts: { schema: unknown; accountability?: unknown }) => {
    readByQuery?: (q: unknown) => Promise<unknown>;
    readOne?: (k: string) => Promise<unknown>;
    createOne: (data: unknown) => Promise<unknown>;
  };
  FieldsService: new (opts: { schema: unknown; accountability?: unknown }) => {
    readOne?: (collection: string, field: string) => Promise<unknown>;
    createField: (collection: string, field: unknown) => Promise<unknown>;
    updateField: (collection: string, field: unknown) => Promise<unknown>;
  };
  RelationsService: new (opts: { schema: unknown; accountability?: unknown }) => {
    readOne?: (collection: string, field: string) => Promise<unknown>;
    createOne: (relation: unknown) => Promise<unknown>;
  };
  ItemsService: new (
    collection: string,
    opts: { schema: unknown; accountability?: unknown },
  ) => {
    createOne: (data: unknown) => Promise<string>;
  };
}

type Knex = (table: string) => {
  whereNotNull: (col: string) => {
    whereNotIn: (col: string, sub: unknown) => {
      update: (data: Record<string, unknown>) => Promise<number>;
    };
  };
  select: (col: string) => unknown;
};

interface EnsureAuditOptions {
  logger?: Logger;
  database?: Knex;
  resetMeta?: boolean;
}

const NOOP_LOGGER: Logger = {
  info() {},
  warn() {},
  error() {},
  debug() {},
};

function isDuplicateError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /already exists|already has an associated relationship|duplicate|RECORD_NOT_UNIQUE/i.test(
    msg,
  );
}

export async function ensureAuditCollection(
  services: DirectusServices,
  schema: unknown,
  opts: EnsureAuditOptions = {},
): Promise<void> {
  const logger = opts.logger ?? NOOP_LOGGER;
  const collectionsService = new services.CollectionsService({ schema });

  // Try to create the collection unconditionally. CollectionsService doesn't
  // expose a reliable readOne in Directus 11, so we use the duplicate-error
  // path as the "already exists" signal.
  let preExisted = false;
  try {
    await collectionsService.createOne({
      ...AUDIT_COLLECTION_META,
      fields: AUDIT_FIELDS,
    });
    logger.info(`Created audit collection "${AUDIT_COLLECTION}"`);
  } catch (err) {
    if (isDuplicateError(err)) {
      preExisted = true;
      logger.info(`Audit collection "${AUDIT_COLLECTION}" already exists`);
    } else {
      logger.error(`Unexpected error during collection setup`, {
        error: err instanceof Error ? err.message : String(err),
      });
      throw err;
    }
  }

  const fieldsService = new services.FieldsService({ schema });

  // Opt-in: refresh meta on every existing field to match the current shipped
  // schema. Off by default — we never want to clobber a user's hand-tuned UI.
  logger.debug(
    `Schema refresh check: preExisted=${preExisted}, resetMeta=${!!opts.resetMeta}`,
  );
  if (preExisted && opts.resetMeta) {
    logger.warn(
      `FILE_SCANNER_RESET_META is on — overwriting field meta on "${AUDIT_COLLECTION}". ` +
        `Disable after one boot to stop overwriting on every restart.`,
    );
    for (const field of AUDIT_FIELDS) {
      try {
        await fieldsService.updateField(AUDIT_COLLECTION, field);
        logger.info(`Refreshed meta for ${AUDIT_COLLECTION}.${field.field}`);
      } catch (err) {
        logger.warn(
          `Failed to refresh meta for ${AUDIT_COLLECTION}.${field.field}`,
          { error: err instanceof Error ? err.message : String(err) },
        );
      }
    }
  }
  try {
    await fieldsService.createField('directus_files', QUARANTINE_FIELD);
    logger.info('Added quarantine column to directus_files');
  } catch (err) {
    if (isDuplicateError(err)) {
      logger.debug('quarantine column already exists on directus_files');
    } else {
      logger.warn('Failed to add quarantine column to directus_files', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const relationsService = new services.RelationsService({ schema });
  const database = opts.database;
  for (const relation of AUDIT_RELATIONS) {
    // Null out any pre-existing references to rows that have since been deleted,
    // otherwise creating the FK constraint will fail with "violates foreign key constraint".
    if (database) {
      try {
        const cleared = await database(relation.collection)
          .whereNotNull(relation.field)
          .whereNotIn(
            relation.field,
            database(relation.related_collection).select('id'),
          )
          .update({ [relation.field]: null });
        if (typeof cleared === 'number' && cleared > 0) {
          logger.info(
            `Nulled ${cleared} orphaned ${relation.collection}.${relation.field} reference(s) before adding FK`,
          );
        }
      } catch (err) {
        logger.debug(
          `Orphan cleanup skipped for ${relation.collection}.${relation.field}`,
          { error: err instanceof Error ? err.message : String(err) },
        );
      }
    }

    try {
      await relationsService.createOne(relation);
      logger.info(
        `Created relation ${relation.collection}.${relation.field} -> ${relation.related_collection}`,
      );
    } catch (err) {
      if (isDuplicateError(err)) {
        logger.debug(
          `Relation ${relation.collection}.${relation.field} already exists`,
        );
      } else {
        logger.warn(
          `Failed to create relation ${relation.collection}.${relation.field}`,
          { error: err instanceof Error ? err.message : String(err) },
        );
      }
    }
  }
}

export async function writeAuditRow(
  row: AuditRow,
  services: DirectusServices,
  schema: unknown,
  logger: Logger = NOOP_LOGGER,
): Promise<string | null> {
  try {
    const itemsService = new services.ItemsService(AUDIT_COLLECTION, { schema });
    const id = await itemsService.createOne(row);
    return typeof id === 'string' ? id : String(id);
  } catch (err) {
    logger.error('Failed to write audit row', {
      error: err instanceof Error ? err.message : String(err),
      filename_disk: row.filename_disk,
    });
    return null;
  }
}
