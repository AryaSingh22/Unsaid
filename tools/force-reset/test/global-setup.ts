// One MongoDB for every test file (each test still gets its own database). The launch timeout
// is generous: under load (Argon2id tests in parallel) mongod can take over 10 s to start.

import { MongoMemoryServer } from "mongodb-memory-server";
import type { TestProject } from "vitest/node";

let mongod: MongoMemoryServer | undefined;

export async function setup(project: TestProject): Promise<void> {
  mongod = await MongoMemoryServer.create({ instance: { launchTimeout: 180_000 } });
  project.provide("mongoUri", mongod.getUri());
}

export async function teardown(): Promise<void> {
  await mongod?.stop();
}

declare module "vitest" {
  export interface ProvidedContext {
    mongoUri: string;
  }
}
