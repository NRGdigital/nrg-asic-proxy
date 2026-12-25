import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import type { BindValue, Database, Result, Statement } from "./db.ts";

const migrationsDir = new URL("../migrations/", import.meta.url);
const migrations = readdirSync(migrationsDir)
  .filter(name => name.endsWith(".sql"))
  .sort()
  .map(name => readFileSync(new URL(name, migrationsDir), "utf8"));

class FakeStatement implements Statement {
  readonly sqlite: DatabaseSync;
  private readonly sql: string;
  private readonly values: BindValue[];

  constructor(sqlite: DatabaseSync, sql: string, values: BindValue[] = []) {
    this.sqlite = sqlite;
    this.sql = sql;
    this.values = values;
  }

  bind(...values: BindValue[]): FakeStatement {
    return new FakeStatement(this.sqlite, this.sql, values);
  }

  async first<T>(): Promise<T | null> {
    const row = this.sqlite.prepare(this.sql).get(...this.values);
    return row ? { ...row } as T : null;
  }

  execute<T>(): Result<T> {
    const query = this.sqlite.prepare(this.sql);
    if (query.columns().length) {
      const results = query.all(...this.values).map(row => ({ ...row }) as T);
      return { success: true, results, meta: { changes: 0 } };
    }
    const { changes } = query.run(...this.values);
    return { success: true, results: [], meta: { changes: Number(changes) } };
  }

  async all<T>(): Promise<Result<T>> {
    return this.execute<T>();
  }

  async run<T>(): Promise<Result<T>> {
    return this.execute<T>();
  }
}

export class FakeD1 implements Database {
  readonly sqlite = new DatabaseSync(":memory:");

  constructor() {
    for (const sql of migrations) {
      this.sqlite.exec(sql);
    }
  }

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this.sqlite, sql);
  }

  async batch<T>(statements: Statement[]): Promise<Result<T>[]> {
    // Keep the transaction synchronous so concurrent requests cannot interleave.
    this.sqlite.exec("BEGIN");
    try {
      const results = statements.map(statement => {
        if (!(statement instanceof FakeStatement) || statement.sqlite !== this.sqlite) {
          throw new TypeError("Expected a statement prepared by this database");
        }
        return statement.execute<T>();
      });
      this.sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      this.sqlite.exec("ROLLBACK");
      throw error;
    }
  }

  close(): void {
    this.sqlite.close();
  }
}
