import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { verifyPkce, isValidCodeVerifier } from "../src/utils/pkce.js";

const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");

test("PKCE: matching verifier is accepted", () => {
    assert.equal(verifyPkce(verifier, challenge), true);
});

test("PKCE: wrong verifier is rejected", () => {
    const other = randomBytes(32).toString("base64url");
    assert.equal(verifyPkce(other, challenge), false);
});

test("PKCE: malformed or missing input is rejected", () => {
    assert.equal(verifyPkce("short", challenge), false);
    assert.equal(verifyPkce(verifier, undefined), false);
    assert.equal(verifyPkce(undefined, challenge), false);
    assert.equal(isValidCodeVerifier("has spaces " + "a".repeat(40)), false);
});

test("PKCE: RFC 7636 appendix B test vector", () => {
    const v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const c = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert.equal(verifyPkce(v, c), true);
});
