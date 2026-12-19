/** Value types every SQLite driver accepts as a bound parameter (booleans and undefined are not allowed). */
export type SqliteParam = string | number | bigint | null | Uint8Array;

export interface SqliteStatement {
  run(...params: SqliteParam[]): unknown;
  /** The first row, or `undefined` when there is none. */
  get(...params: SqliteParam[]): unknown;
  all(...params: SqliteParam[]): unknown[];
}

/**
 * The minimal synchronous driver surface Authloom needs. Satisfied by `DatabaseSync` from
 * `node:sqlite` (Node 22.5+), by `Database` from `bun:sqlite` and by `better-sqlite3`.
 */
export interface SqliteDatabase {
  exec(sql: string): unknown;
  prepare(sql: string): SqliteStatement;
  close?(): unknown;
}
