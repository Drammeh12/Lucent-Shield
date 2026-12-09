import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { HybridSigner, checkSigned, parsePublished, publishedDoc, PQ_AVAILABLE } from "../src/server/hybrid.ts";

const signer = () => new HybridSigner(randomBytes(32), randomBytes(32));

test("hybrid signatures: Ed25519 + ML-DSA-65 when the runtime has it, and no downgrade", async () => {
  const a = signer();
  const keys = parsePublished(publishedDoc(a, "test"));
  const t = a.sign("x1", "x2", { hello: "world" });
  assert.equal(t.split(".")[0], PQ_AVAILABLE ? "x2" : "x1");
  assert.equal(a.pqActive, PQ_AVAILABLE);
  const c = checkSigned(t, "x1", "x2", keys, 1000);
  assert.ok(c.ok);
  if (c.ok) assert.deepEqual(JSON.parse(Buffer.from(c.body, "base64url").toString()), { hello: "world" });

  // Changing the body breaks it.
  const [v, , ed, pq] = t.split(".");
  const other = Buffer.from(JSON.stringify({ hello: "mars" })).toString("base64url");
  assert.equal(checkSigned([v, other, ed, pq].filter(Boolean).join("."), "x1", "x2", keys, 1000).ok, false);

  // Someone else's key is refused.
  assert.equal(checkSigned(signer().sign("x1", "x2", { hello: "world" }), "x1", "x2", keys, 1000).ok, false);

  if (PQ_AVAILABLE) {
    const parts = t.split(".");
    // Stripping the post-quantum signature (a downgrade to Ed25519 only) is refused.
    // (an attacker able to forge Ed25519, as a quantum computer could, signs the classic form)
    const { sign } = await import("node:crypto");
    const edOnly = sign(null, Buffer.from(`x1.${parts[1]}`), a.ed).toString("base64url");
    const classic = checkSigned(`x1.${parts[1]}.${edOnly}`, "x1", "x2", keys, 1000);
    assert.equal(classic.ok, false);
    if (!classic.ok) assert.equal(classic.reason, "downgrade");
    // A valid Ed25519 signature with a wrong ML-DSA signature is refused.
    const wrongPq = signer().sign("x1", "x2", { hello: "world" }).split(".")[3];
    assert.equal(checkSigned(`x2.${parts[1]}.${parts[2]}.${wrongPq}`, "x1", "x2", keys, 1000).ok, false);
    // The published document carries the ML-DSA-65 key.
    assert.equal(publishedDoc(a, "t").pq?.alg, "ML-DSA-65");
  }
  // Keys from the same seeds are the same keys (derived, nothing to store).
  const s1 = randomBytes(32), s2 = randomBytes(32);
  assert.deepEqual(new HybridSigner(s1, s2).publicKeys(), new HybridSigner(s1, s2).publicKeys());
});

test("Argon2id passwords when available", async () => {
  const { ARGON2_AVAILABLE, argonHash, argonCheck, argonUpgradeDue } = await import("../src/server/argon.ts");
  if (!ARGON2_AVAILABLE) return;
  const h = argonHash("Correct-Horse-2026");
  assert.match(h, /^argon2id\$v=19\$m=47104,t=1,p=1\$/);
  assert.ok(argonCheck("Correct-Horse-2026", h));
  assert.equal(argonCheck("wrong", h), false);
  assert.equal(argonUpgradeDue(h), false);
  assert.equal(argonUpgradeDue("scrypt$abc$def"), true);
  // A stored row asking for absurd memory is refused, not run.
  assert.equal(argonCheck("x", h.replace("m=47104", "m=99999999")), false);
});
