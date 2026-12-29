'use strict';

// The direct adapters and all delivery workers write the same audit columns.
// Use their existing shape, never a caller's catalog names, for diagnostics.
const columns = require('../portable/shape').tables().audit.columns;
const document = { _id: 'str255', ...columns };

function strictMode(value = false) {
  if (typeof value !== 'boolean') throw new TypeError('strictSchema requires a boolean');
  return value;
}

function schemaStatus(schemaChecked = false, incompatibleColumns = []) {
  return { schemaChecked, incompatibleColumns: Object.freeze(incompatibleColumns) };
}

function compatible(status) {
  return !status || (status.schemaChecked && status.incompatibleColumns.length === 0);
}

function matchesSql(row, spec, engine) {
  const pg = engine === 'postgres', ms = engine === 'mssql';
  const kind = row.data_kind.toLowerCase();
  if (Number(row.is_generated_flag) !== 0 || Number(row.is_nullable_flag) !== Number(spec.endsWith('?'))) return false;
  if (spec === 'int') return kind === (pg ? 'int8' : 'bigint');
  if (spec === 'bool') return kind === (pg ? 'bool' : ms ? 'bit' : 'tinyint');
  if (spec === 'date') {
    const scale = Number(row.date_scale);
    return kind === (pg ? 'timestamptz' : ms ? 'datetime2' : 'datetime') &&
      (scale >= 3 || (pg && scale === -1)); // Unspecified PostgreSQL precision defaults to microseconds.
  }
  const width = spec === 'text' ? Infinity : parseInt(spec.slice(3), 10);
  const capacity = Number(row.char_capacity);
  if (pg) return kind === 'text' || (kind === 'varchar' && (capacity === -1 || capacity >= width));
  // sys.columns.max_length counts bytes. NVARCHAR(MAX) is represented by -1.
  if (ms) return kind === 'nvarchar' && (capacity === -1 || capacity >= 2 * width);
  return row.char_set === 'utf8mb4' && (kind === 'longtext' || (kind === 'varchar' && capacity >= width));
}

function sqlSchema(rows, engine) {
  const fields = new Map(rows.map(row => [row.attname ?? row.colname, row]));
  const incompatible = [];
  if (!rows.length) return schemaStatus();
  for (const [name, spec] of Object.entries(columns)) {
    const row = fields.get(name);
    if (!row) continue; // Already reported separately by missingColumns.
    if (typeof row.data_kind !== 'string' || row.is_generated_flag == null || row.is_nullable_flag == null) return schemaStatus();
    if (!matchesSql(row, spec, engine)) incompatible.push(name);
  }
  return schemaStatus(true, incompatible);
}

// MongoDB normally has no declared columns. Check only provable constraints
// on the document we write. Arbitrary validator expressions are not evaluated.
function onlyKeys(object, keys) {
  return object && typeof object === 'object' && !Array.isArray(object) && Object.keys(object).every(k => keys.includes(k));
}

function mongoSchema(options) {
  if (!options || options.viewOn || options.timeseries) return schemaStatus();
  const { validator, validationLevel, validationAction } = options;
  if (validationLevel === 'off' || validationAction === 'warn' || validator === undefined || onlyKeys(validator, [])) return schemaStatus(true);
  if (!onlyKeys(validator, ['$jsonSchema'])) return schemaStatus();
  const schema = validator.$jsonSchema;
  if (!onlyKeys(schema, ['bsonType', 'required', 'properties', 'additionalProperties', 'description', 'title']) ||
      (schema.bsonType !== undefined && schema.bsonType !== 'object') ||
      (schema.required !== undefined && !schema.required.every(k => Object.hasOwn(document, k)))) return schemaStatus();
  const properties = schema.properties ?? {};
  const incompatible = [];
  for (const [name, spec] of Object.entries(document)) {
    if (!Object.hasOwn(properties, name)) {
      if (schema.additionalProperties === false) incompatible.push(name);
      else if (schema.additionalProperties !== undefined && schema.additionalProperties !== true) return schemaStatus();
      continue;
    }
    const rule = properties[name];
    if (!onlyKeys(rule, ['bsonType', 'maxLength', 'description', 'title'])) return schemaStatus();
    const types = [rule.bsonType].flat();
    const matches = spec === 'int' ? types.includes('number') || (types.includes('int') && types.includes('double')) :
      types.includes(spec === 'date' ? 'date' : spec === 'bool' ? 'bool' : 'string');
    const narrow = rule.maxLength !== undefined &&
      (spec === 'text' || (spec.startsWith('str') && rule.maxLength < parseInt(spec.slice(3), 10)));
    if (narrow || (rule.bsonType !== undefined && (!matches || (spec.endsWith('?') && !types.includes('null'))))) incompatible.push(name);
  }
  return schemaStatus(true, incompatible);
}

module.exports = { strictMode, schemaStatus, compatible, sqlSchema, mongoSchema };
