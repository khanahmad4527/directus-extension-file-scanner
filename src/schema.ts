export const AUDIT_COLLECTION = 'virus_scan_logs';

export interface FieldDefinition {
  field: string;
  type: string;
  schema?: Record<string, unknown>;
  meta?: Record<string, unknown>;
}

const SCAN_RESULT_CHOICES = [
  { text: 'Clean', value: 'clean' },
  { text: 'Infected', value: 'infected' },
  { text: 'Scan error', value: 'scan_error' },
  { text: 'Skipped', value: 'skipped' },
];

const ACTION_TAKEN_CHOICES = [
  { text: 'None', value: 'none' },
  { text: 'Deleted', value: 'deleted' },
  { text: 'Quarantined', value: 'quarantined' },
  { text: 'Logged', value: 'logged' },
];

/**
 * Field layout — designed to minimise scrolling in the admin detail view.
 *
 *   Row 1   id (hidden)
 *   Row 2   ───── File ───── (full)            file_id
 *   Row 3   filename                  | filename_disk
 *   Row 4   mime_type                 | file_size
 *   Row 5   ───── Result ───── (full) scan_result | action_taken (half/half)
 *   Row 6   viruses (full)
 *   Row 7   scanner_backend           | scanner_version
 *   Row 8   scan_duration_ms          | scanned_at
 *   Row 9   error_message (full)
 *   Row 10  triggered_by (full — m2o renders nicest at full width)
 */
export const AUDIT_FIELDS: FieldDefinition[] = [
  {
    field: 'id',
    type: 'uuid',
    schema: { is_primary_key: true, has_auto_increment: false },
    meta: {
      special: ['uuid'],
      interface: 'input',
      readonly: true,
      hidden: true,
      sort: 1,
      width: 'full',
    },
  },
  {
    field: 'file_id',
    type: 'uuid',
    schema: { is_nullable: true },
    meta: {
      special: ['m2o'],
      interface: 'file',
      options: {
        template: '{{filename_download}}',
        enableCreate: false,
        enableSelect: false,
      },
      display: 'image',
      display_options: {},
      readonly: true,
      sort: 2,
      width: 'full',
    },
  },
  {
    field: 'filename',
    type: 'string',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      readonly: true,
      sort: 3,
      width: 'half',
    },
  },
  {
    field: 'filename_disk',
    type: 'string',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      readonly: true,
      sort: 4,
      width: 'half',
    },
  },
  {
    field: 'mime_type',
    type: 'string',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      readonly: true,
      sort: 5,
      width: 'half',
    },
  },
  {
    field: 'file_size',
    type: 'bigInteger',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      display: 'formatted-value',
      readonly: true,
      sort: 6,
      width: 'half',
    },
  },
  {
    field: 'scan_result',
    type: 'string',
    schema: { is_nullable: false },
    meta: {
      interface: 'select-dropdown',
      options: { choices: SCAN_RESULT_CHOICES },
      display: 'labels',
      display_options: { choices: SCAN_RESULT_CHOICES },
      sort: 7,
      width: 'half',
    },
  },
  {
    field: 'action_taken',
    type: 'string',
    schema: { is_nullable: true },
    meta: {
      interface: 'select-dropdown',
      options: { choices: ACTION_TAKEN_CHOICES },
      display: 'labels',
      display_options: { choices: ACTION_TAKEN_CHOICES },
      sort: 8,
      width: 'half',
    },
  },
  {
    field: 'viruses',
    type: 'json',
    schema: { is_nullable: true },
    meta: {
      special: ['cast-json'],
      interface: 'tags',
      display: 'labels',
      sort: 9,
      width: 'full',
    },
  },
  {
    field: 'scanner_backend',
    type: 'string',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      readonly: true,
      sort: 10,
      width: 'half',
    },
  },
  {
    field: 'scanner_version',
    type: 'string',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      readonly: true,
      sort: 11,
      width: 'half',
    },
  },
  {
    field: 'scan_duration_ms',
    type: 'integer',
    schema: { is_nullable: true },
    meta: {
      interface: 'input',
      readonly: true,
      sort: 12,
      width: 'half',
    },
  },
  {
    field: 'scanned_at',
    type: 'timestamp',
    schema: { is_nullable: true },
    meta: {
      interface: 'datetime',
      display: 'datetime',
      display_options: { relative: true },
      readonly: true,
      sort: 13,
      width: 'half',
    },
  },
  {
    field: 'error_message',
    type: 'text',
    schema: { is_nullable: true },
    meta: {
      interface: 'input-multiline',
      readonly: true,
      sort: 14,
      width: 'full',
    },
  },
  {
    field: 'triggered_by',
    type: 'uuid',
    schema: { is_nullable: true },
    meta: {
      special: ['m2o'],
      interface: 'select-dropdown-m2o',
      options: {
        template: '{{first_name}} {{last_name}}',
        enableCreate: false,
        enableLink: true,
        enableSelect: false,
      },
      display: 'user',
      readonly: true,
      sort: 15,
      width: 'full',
    },
  },
];

export interface RelationDefinition {
  collection: string;
  field: string;
  related_collection: string;
  schema?: { on_delete?: 'SET NULL' | 'CASCADE' | 'NO ACTION' | 'RESTRICT' };
  meta?: Record<string, unknown>;
}

export const AUDIT_RELATIONS: RelationDefinition[] = [
  {
    collection: AUDIT_COLLECTION,
    field: 'file_id',
    related_collection: 'directus_files',
    schema: { on_delete: 'SET NULL' },
  },
  {
    collection: AUDIT_COLLECTION,
    field: 'triggered_by',
    related_collection: 'directus_users',
    schema: { on_delete: 'SET NULL' },
  },
];

export const AUDIT_COLLECTION_META = {
  collection: AUDIT_COLLECTION,
  meta: {
    collection: AUDIT_COLLECTION,
    icon: 'shield',
    note: 'File scanner audit log — one row per scan attempt.',
    display_template: '{{scan_result}} — {{filename}}',
    archive_field: null,
    sort_field: 'scanned_at',
    accountability: 'all',
    singleton: false,
    hidden: false,
  },
  schema: {},
};

export const QUARANTINE_FIELD: FieldDefinition = {
  field: 'quarantine',
  type: 'boolean',
  schema: { default_value: false, is_nullable: true },
  meta: {
    interface: 'boolean',
    special: ['cast-boolean'],
    note: 'Set to true by file-scanner when a malware verdict triggered the "quarantine" action.',
  },
};
