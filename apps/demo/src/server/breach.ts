/**
 * The attack lab's "dump DB" (SPEC §14 panel 3, S23, D-071): what an attacker who has stolen the
 * user database, and nothing else, gets to work with. The lab's cracker (a Web Worker in the page)
 * then runs a small wordlist against it.
 *
 * `POST <BREACH_BASE>/dump` → `200` with a {@link Dump}:
 * - `legacy`: `{username, hash}` from `lab_legacy_users` (the legacy site is lab-only).
 * - `unsaid`: `{username, mode: "schnorr-v1", salt, kdf, public_key}` and
 *   `{username, mode: "opaque-v1", opaque_record}`, exactly the stored credential fields, only for
 *   records whose address is the lab's throwaway one ({@link LAB_EMAIL_PATTERN}). An account made on
 *   the ordinary register page is never dumped.
 *
 * The newest {@link DUMP_LIMIT} of each kind. Emails, user ids, statuses and every verification or
 * upgrade token hash stay on the server: the projection never reads them. Server secrets
 * (`server_secret`, the OPAQUE `ServerSetup`) are not in the database at all (SPEC §7.2), which is
 * why the dump cannot contain them and why OPAQUE records cannot be attacked from it.
 *
 * Same guards as the legacy router: `POST` only, our own `Origin` only (`403`), `no-store`. Nothing
 * here logs.
 */

import express, { type NextFunction, type Request, type Response, type Router } from "express";
import type { Db } from "mongodb";

import { LAB_EMAIL_PATTERN } from "../shared/config.js";
import { parseDump, type Dump } from "../shared/dump.js";

/** Most records of each kind (legacy, Unsaid) in one dump. */
export const DUMP_LIMIT = 20;

/**
 * The dump router, to mount at `BREACH_BASE`. `usersCollection` is `@unsaid/server`'s users
 * collection (`mongoStores`' default prefix gives `unsaid_users`); `origin` is the demo's origin.
 */
export function breachRouter(db: Db, origin: string, usersCollection = "unsaid_users"): Router {
  const legacy = db.collection("lab_legacy_users");
  const users = db.collection(usersCollection);

  const router = express.Router();
  router.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader("Cache-Control", "no-store");
    if (req.method !== "POST") {
      res.status(405).json({ error: "method_not_allowed" });
      return;
    }
    if (req.headers.origin !== origin) {
      res.status(403).json({ error: "forbidden_origin" });
      return;
    }
    next();
  });

  router.post("/dump", async (_req: Request, res: Response) => {
    try {
      const legacyRows = await legacy
        .find({}, { projection: { _id: 1, hash: 1 } })
        .sort({ created_at: -1 })
        .limit(DUMP_LIMIT)
        .toArray();
      const unsaidRows = await users
        .find(
          { email: { $regex: LAB_EMAIL_PATTERN }, mode: { $in: ["schnorr-v1", "opaque-v1"] } },
          { projection: { _id: 0, username: 1, mode: 1, salt: 1, kdf: 1, public_key: 1, opaque_record: 1 } },
        )
        .sort({ created_at: -1 })
        .limit(DUMP_LIMIT)
        .toArray();
      const dump: Dump = parseDump({
        legacy: legacyRows.map((r) => ({ username: r._id, hash: r["hash"] })),
        unsaid: unsaidRows,
      });
      res.json(dump);
    } catch {
      res.status(500).json({ error: "internal_error" });
    }
  });

  router.use((_req: Request, res: Response) => {
    res.status(404).json({ error: "not_found" });
  });

  return router;
}
