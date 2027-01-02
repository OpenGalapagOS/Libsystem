# SPDX-License-Identifier: Apache-2.0
"""C2SP Wycheproof vector runner for Libsystem elliptic curves (ECDSA, ECDH).

Reads vectors from $LIBSYSTEM_WORK/src/wycheproof/testvectors_v1/ (or
.scratch/work/src/wycheproof/testvectors_v1/). Vectors are never committed.
Skips cleanly if the wycheproof checkout is absent.
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"
WYCHEPROOF = WORK / "src/wycheproof/testvectors_v1"

sys.path.insert(0, str(HERE / "tests/sourced"))
import ec_test  # noqa: E402

MAIN_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <corecrypto/ccec.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int from_hex(const char *s, uint8_t *out, size_t max, size_t *out_len) {
    size_t slen = strlen(s);
    if (slen % 2 != 0) return -1;
    size_t n = slen / 2;
    if (n > max) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(s[2 * i]);
        int lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return 0;
}

static void print_hex(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

/* Line-based protocol over stdin for fast batch execution:
 *   V <bits> <pub_x963_hex> <digest_hex> <sig_hex>   -> "1" (valid) or "0" (invalid)
 *   D <bits> <priv_hex> <pub_x963_hex>                -> "OK <shared_hex>" or "ERR"
 */
int main(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    while ((nread = getline(&line, &cap, stdin)) >= 0) {
        size_t len = (size_t)nread;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len == 0) continue;

        char *op = strtok(line, " ");
        char *bits_s = strtok(NULL, " ");
        char *a_hex = strtok(NULL, " ");
        char *b_hex = strtok(NULL, " ");
        if (!op || !bits_s || !a_hex || !b_hex) {
            printf("ERR\n");
            continue;
        }
        ccec_const_cp_t cp = ccec_get_cp((size_t)atoi(bits_s));
        if (!cp) {
            printf("ERR\n");
            continue;
        }

        if (strcmp(op, "V") == 0) {
            char *sig_hex = strtok(NULL, " ");
            if (!sig_hex) sig_hex = "";
            uint8_t pub_raw[256], digest[128], sig[2048];
            size_t pub_len = 0, dig_len = 0, sig_len = 0;
            if (from_hex(a_hex, pub_raw, sizeof(pub_raw), &pub_len) != 0 ||
                from_hex(b_hex, digest, sizeof(digest), &dig_len) != 0 ||
                from_hex(sig_hex, sig, sizeof(sig), &sig_len) != 0) {
                printf("0\n");
                continue;
            }
            struct ccec_pub_ctx pub;
            if (ccec_x963_import_pub(cp, pub_len, pub_raw, &pub) != 0) {
                printf("0\n");
                continue;
            }
            bool valid = false;
            int rc = ccec_verify(&pub, dig_len, digest, sig_len, sig, &valid);
            printf("%d\n", (rc == 0 && valid) ? 1 : 0);
        } else if (strcmp(op, "D") == 0) {
            uint8_t priv_raw[128], pub_raw[256], shared[128];
            size_t priv_len = 0, pub_len = 0;
            if (from_hex(a_hex, priv_raw, sizeof(priv_raw), &priv_len) != 0 ||
                from_hex(b_hex, pub_raw, sizeof(pub_raw), &pub_len) != 0) {
                printf("ERR\n");
                continue;
            }
            /* Build full key from private scalar bytes using x963_import_priv:
             * we pass dummy/zero public point via zero-prefix? No, check length.
             * ccec_x963_import_priv expects 0x04 || X || Y || d or 0x04 || ...
             */
            struct ccec_pub_ctx peer;
            if (ccec_x963_import_pub(cp, pub_len, pub_raw, &peer) != 0) {
                printf("ERR\n");
                continue;
            }
            uint8_t full_raw[320];
            size_t nb = cp->nbytes;
            if (priv_len > nb) {
                /* Skip leading zero bytes if present (ASN.1 style). */
                size_t diff = priv_len - nb;
                int all_zero = 1;
                for (size_t i = 0; i < diff; i++) if (priv_raw[i] != 0) all_zero = 0;
                if (!all_zero) { printf("ERR\n"); continue; }
                memmove(priv_raw, priv_raw + diff, nb);
                priv_len = nb;
            }
            (void)full_raw;
            struct ccec_full_ctx priv;
            memset(&priv, 0, sizeof(priv));
            priv.pub.cp = cp;
            memcpy(priv.d + (nb - priv_len), priv_raw, priv_len);
            priv.has_priv = 1;
            size_t out_len = sizeof(shared);
            if (ccecdh_compute_shared_secret(&priv, &peer, &out_len, shared, NULL) != 0) {
                printf("ERR\n");
                continue;
            }
            printf("OK ");
            print_hex(shared, out_len);
            printf("\n");
        } else {
            printf("ERR\n");
        }
        fflush(stdout);
    }
    free(line);
    return 0;
}
"""


def _extract_spki_point(der: bytes):
    """Extract raw EC point bytes from a SubjectPublicKeyInfo DER blob."""
    if len(der) < 8 or der[0] != 0x30:
        return None
    i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7f)
    if i >= len(der) or der[i] != 0x30:
        return None
    alen = der[i + 1]
    if alen >= 0x80:
        return None
    i += 2 + alen
    if i >= len(der) or der[i] != 0x03:
        return None
    i += 1
    if i >= len(der):
        return None
    if der[i] < 0x80:
        blen = der[i]
        i += 1
    else:
        nlen = der[i] & 0x7f
        i += 1
        if i + nlen > len(der):
            return None
        blen = int.from_bytes(der[i:i + nlen], "big")
        i += nlen
    if i + blen != len(der) or blen < 2 or der[i] != 0x00:
        return None
    return der[i + 1:]


class WycheproofTest(unittest.TestCase):
    @unittest.skipUnless(OPENSSL.exists() and WYCHEPROOF.exists(),
                         "OpenSSL or Wycheproof sources not present")
    def test_wycheproof_ecdsa_and_ecdh(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            support_c = tmp / "support.c"
            support_c.write_text(ec_test.SUPPORT_C)
            main_c = tmp / "main.c"
            main_c.write_text(MAIN_C)

            ossl_inc = [
                f"-I{HERE / 'lib/openssl'}",
                f"-I{OPENSSL}",
                f"-I{OPENSSL / 'include'}",
                f"-I{OPENSSL / 'crypto/include'}",
            ]
            objs = []
            for sub, files in [("bn", ec_test.BN_FILES), ("ec", ec_test.EC_FILES),
                               ("sha", ["sha1dgst.c", "sha256.c", "sha512.c"])]:
                for fname in files:
                    src = OPENSSL / "crypto" / sub / fname
                    obj = tmp / f"{sub}_{fname}.o"
                    res = subprocess.run(
                        ["cc", "-O2", "-ffunction-sections", "-fdata-sections",
                         "-fstack-protector-strong", "-c", str(src), "-o", str(obj),
                         *ossl_inc, "-Wno-unused-parameter"],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(res.returncode, 0, f"failed {sub}/{fname}:\n{res.stderr}")
                    objs.append(str(obj))

            bin_path = tmp / "wp_test"
            res = subprocess.run(
                [
                    "cc", "-O1", "-g", "-Wall", "-Werror", "-fstack-protector-strong",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    f"-I{HERE / 'include'}",
                    f"-I{HERE / 'lib/openssl'}",
                    f"-I{OPENSSL / 'include'}",
                    f"-I{OPENSSL}",
                    f"-I{OPENSSL / 'crypto/include'}",
                    f"-I{OPENSSL / 'crypto/ec'}",
                    f"-I{OPENSSL / 'crypto/bn'}",
                    "-Wno-unused-parameter",
                    str(HERE / "lib/ec.c"),
                    *(str(HERE / f"lib/{name}.c") for name in ("bignum", "rsa", "clear", "digest")),
                    str(support_c),
                    str(main_c),
                    *objs,
                    "-Wl,--gc-sections", "-o", str(bin_path),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, f"compile/link failed:\n{res.stderr}")

            # Build batch commands for ECDSA and ECDH.
            ecdsa_files = [
                (224, "ecdsa_secp224r1_sha224_test.json", hashlib.sha224),
                (256, "ecdsa_secp256r1_sha256_test.json", hashlib.sha256),
                (384, "ecdsa_secp384r1_sha384_test.json", hashlib.sha384),
                (521, "ecdsa_secp521r1_sha512_test.json", hashlib.sha512),
            ]
            cmds = []
            meta = []
            for bits, fname, hfn in ecdsa_files:
                nb = (bits + 7) // 8
                data = json.loads((WYCHEPROOF / fname).read_text())
                for g in data["testGroups"]:
                    pk = g["publicKey"]
                    wx = int(pk["wx"], 16).to_bytes(nb + 1, "big")[-nb:]
                    wy = int(pk["wy"], 16).to_bytes(nb + 1, "big")[-nb:]
                    pub_hex = (b"\x04" + wx + wy).hex()
                    for tc in g["tests"]:
                        dig = hfn(bytes.fromhex(tc["msg"])).hexdigest()
                        cmds.append(f"V {bits} {pub_hex} {dig} {tc['sig']}")
                        meta.append(("ecdsa", fname, tc["tcId"], tc["result"], tc.get("flags", [])))

            ecdh_files = [
                (224, "ecdh_secp224r1_test.json"),
                (256, "ecdh_secp256r1_test.json"),
                (384, "ecdh_secp384r1_test.json"),
                (521, "ecdh_secp521r1_test.json"),
            ]
            ecdh_skipped_invalid_spki = 0
            for bits, fname in ecdh_files:
                data = json.loads((WYCHEPROOF / fname).read_text())
                for g in data["testGroups"]:
                    for tc in g["tests"]:
                        pt = _extract_spki_point(bytes.fromhex(tc["public"]))
                        if pt is None:
                            if tc["result"] == "valid":
                                self.fail(f"{fname} tc {tc['tcId']}: valid SPKI failed parse")
                            ecdh_skipped_invalid_spki += 1
                            continue
                        cmds.append(f"D {bits} {tc['private']} {pt.hex()}")
                        meta.append(("ecdh", fname, tc["tcId"], tc["result"], tc["shared"]))

            run = subprocess.run(
                [str(bin_path)],
                input="\n".join(cmds) + "\n",
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, f"ASan/UBSan or crash:\n{run.stderr}")
            outputs = run.stdout.splitlines()
            if len(outputs) != len(meta):
                extras = [o for o in outputs if o not in ("0", "1") and not o.startswith(("OK ", "ERR"))]
                print("EXTRA:", len(outputs), "vs", len(meta), "sample:", extras[:10])
            self.assertEqual(len(outputs), len(meta))

            ecdsa_pass = ecdsa_acc = ecdsa_fail = 0
            ecdh_pass = ecdh_acc = ecdh_fail = 0
            failures = []
            for out, m in zip(outputs, meta):
                kind = m[0]
                if kind == "ecdsa":
                    _, fname, tcid, expected, flags = m
                    got_valid = (out == "1")
                    if expected == "valid":
                        if got_valid:
                            ecdsa_pass += 1
                        else:
                            ecdsa_fail += 1
                            failures.append(f"ECDSA {fname} tc#{tcid}: expected valid, got {out} ({flags})")
                    elif expected == "invalid":
                        if not got_valid:
                            ecdsa_pass += 1
                        else:
                            ecdsa_fail += 1
                            failures.append(f"ECDSA {fname} tc#{tcid}: expected invalid, got {out} ({flags})")
                    else:  # acceptable
                        ecdsa_acc += 1
                else:
                    _, fname, tcid, expected, exp_shared = m
                    if expected == "valid":
                        if out == f"OK {exp_shared}":
                            ecdh_pass += 1
                        else:
                            ecdh_fail += 1
                            failures.append(f"ECDH {fname} tc#{tcid}: expected OK {exp_shared}, got {out}")
                    elif expected == "invalid":
                        if out == "ERR":
                            ecdh_pass += 1
                        else:
                            ecdh_fail += 1
                            failures.append(f"ECDH {fname} tc#{tcid}: expected ERR, got {out}")
                    else:  # acceptable
                        ecdh_acc += 1

            print(f"\nWycheproof ECDSA: {ecdsa_pass} passed, {ecdsa_acc} acceptable, {ecdsa_fail} failed")
            print(f"Wycheproof ECDH:  {ecdh_pass} passed, {ecdh_acc} acceptable, {ecdh_fail} failed "
                  f"({ecdh_skipped_invalid_spki} invalid SPKI rejected at parse)")
            if failures:
                self.fail("\n".join(failures[:25]) + (f"\n... ({len(failures)} total)" if len(failures) > 25 else ""))


if __name__ == "__main__":
    unittest.main()
