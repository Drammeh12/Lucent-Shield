import { test } from "node:test";
import assert from "node:assert/strict";
import { registrationOptions, loginOptions, verifyRegistration, verifyLogin, newUserHandle, PasskeyError, type StoredPasskey } from "../src/server/webauthn.ts";
import { SoftPasskey } from "./softauth.ts";

const rpId = "app.example.com", origin = "https://app.example.com", origins = [origin];

function enroll(pk: SoftPasskey) {
  const handle = newUserHandle();
  const opts = registrationOptions({ rpId, rpName: "Test", userHandle: handle, userName: "ada@example.com", displayName: "Ada", exclude: [], subject: "usr_1" });
  const reg = verifyRegistration(pk.create(opts, origin), { rpId, origins });
  return { reg, stored: { id: reg.id, publicKey: reg.publicKey, alg: reg.alg, signCount: reg.signCount, userHandle: handle } as StoredPasskey };
}

for (const kind of ["es256", "ed25519"] as const) {
  test(`passkeys (${kind}): enroll, sign in, and the attacks are refused`, () => {
    const phone = new SoftPasskey(kind);
    const { reg, stored } = enroll(phone);
    assert.equal(reg.subject, "usr_1");
    assert.equal(reg.alg, kind === "es256" ? -7 : -8);
    const find = (id: string) => (id === stored.id ? stored : null);

    const o1 = loginOptions({ rpId });
    const ok = verifyLogin(phone.get(o1, origin), { rpId, origins, find });
    assert.equal(ok.passkey.id, stored.id);
    stored.signCount = ok.signCount;

    // The same answer twice (replay): the challenge is single-use.
    assert.throws(() => verifyLogin(phone.get(o1, origin), { rpId, origins, find }), /expired/);
    // A phishing site's origin.
    assert.throws(() => verifyLogin(phone.get(loginOptions({ rpId }), "https://app-example.com.evil.ng"), { rpId, origins, find }), /different website/);
    // A passkey made for a different site (rpId).
    assert.throws(() => verifyLogin(phone.get(loginOptions({ rpId }), origin, "evil.ng"), { rpId, origins, find }), /different website/);
    // No fingerprint, face or PIN check.
    phone.uv = false;
    assert.throws(() => verifyLogin(phone.get(loginOptions({ rpId }), origin), { rpId, origins, find }), /fingerprint, face or PIN/);
    phone.uv = true;
    // Someone else's passkey with a made-up id of ours.
    const thief = new SoftPasskey(kind);
    (thief as any).credId = phone.credId; thief.userHandle = phone.userHandle;
    assert.throws(() => verifyLogin(thief.get(loginOptions({ rpId }), origin), { rpId, origins, find }), /not valid/);
    // A copied key whose counter goes backwards.
    phone.counter = 0;
    assert.throws(() => verifyLogin(phone.get(loginOptions({ rpId }), origin), { rpId, origins, find }), /copied/);
    phone.counter = 50;
    assert.ok(verifyLogin(phone.get(loginOptions({ rpId }), origin), { rpId, origins, find }));
    // Unknown passkey.
    assert.throws(() => verifyLogin(new SoftPasskey(kind).get(loginOptions({ rpId }), origin), { rpId, origins, find: () => null }), /not linked/);
    // Garbage.
    assert.throws(() => verifyLogin({ response: { clientDataJSON: "!!" } }, { rpId, origins, find }), PasskeyError);
  });
}

test("passkey registration: wrong origin, no user check, or a reused challenge are refused", () => {
  const phone = new SoftPasskey();
  const opts = registrationOptions({ rpId, rpName: "T", userHandle: newUserHandle(), userName: "a", displayName: "a", exclude: [], subject: "u" });
  assert.throws(() => verifyRegistration(phone.create(opts, "https://evil.ng"), { rpId, origins }), /different website/);
  assert.throws(() => verifyRegistration(phone.create(opts, origin), { rpId, origins }), /expired/, "the challenge was used up by the failed try");
  phone.uv = false;
  assert.throws(() => verifyRegistration(phone.create(registrationOptions({ rpId, rpName: "T", userHandle: "x", userName: "a", displayName: "a", exclude: [], subject: "u" }), origin), { rpId, origins }), /fingerprint, face or PIN/);
});
