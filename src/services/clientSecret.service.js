import {
    scrypt as scryptCallback,
    timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);

export async function verifyClientSecret(secret, storedHash) {
    if (
        typeof secret !== "string" ||
        typeof storedHash !== "string"
    ) {
        return false;
    }

    const separator = storedHash.indexOf(":");

    if (separator < 1) {
        return false;
    }

    const salt = storedHash.slice(0, separator);
    const hashHex = storedHash.slice(separator + 1);

    if (!/^[a-f0-9]{128}$/i.test(hashHex)) {
        return false;
    }

    const expected = Buffer.from(hashHex, "hex");
    const actual = await scrypt(secret, salt, 64);

    return (
        expected.length === actual.length &&
        timingSafeEqual(expected, actual)
    );
}