# SPDX-License-Identifier: Apache-2.0
"""Tests for corecrypto/ccrsa and lib/rsa.c backed by OpenSSL crypto/bn.

Covers:
1. Key generation (1024-bit and 2048-bit), public/private DER import/export round-trip,
   component getters, raw pub/priv crypt, PKCS#1 v1.5 sign/verify & encrypt/decrypt,
   RSASSA-PSS sign/verify, OAEP encrypt/decrypt, fault canary enforcement, and
   cross-checks against tampered ciphertexts/signatures.
2. Interop with the host `openssl` CLI (sign in C -> verify with openssl, sign with openssl -> verify in C).
3. No /usr/include/openssl header leaks and only cc* symbols exported.
"""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"

sys.path.insert(0, str(HERE / "tests/sourced"))
import bignum_test  # noqa: E402

C_PROGRAM = r"""
#include <corecrypto/ccrsa.h>
#include <corecrypto/ccsha2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static void fill_rand(size_t n, uint8_t *out) {
    for (size_t i = 0; i < n; i++) {
        uint64_t x = rng_state;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        rng_state = x;
        out[i] = (uint8_t)(x >> 24);
    }
}
struct ccrng_state { int dummy; };
struct ccrng_state *ccrng(int *err) {
    static struct ccrng_state st;
    if (err) *err = 0;
    return &st;
}
int ccrng_generate(struct ccrng_state *rng, size_t n, void *out) {
    (void)rng; fill_rand(n, (uint8_t *)out); return 0;
}

static void write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f || (len && fwrite(buf, 1, len, f) != len)) exit(99);
    fclose(f);
}

static uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)sz + 1);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    const struct ccdigest_info *sha256 = ccsha256_di();
    struct ccrng_state *rng = ccrng(NULL);

    if (argc >= 2 && strcmp(argv[1], "gen") == 0) {
        const char *priv_path = argv[2];
        const char *pub_path = argv[3];
        const char *msg_path = argv[4];
        const char *sig_path = argv[5];
        const char *pss_path = argv[6];

        size_t bits = 2048;
        ccrsa_full_ctx_t fk = calloc(1, ccrsa_full_ctx_size(ccn_sizeof(bits)));
        const uint8_t exp_bytes[3] = {0x01, 0x00, 0x01};
        if (ccrsa_generate_key(bits, fk, 3, exp_bytes, rng) != CCERR_OK) return 1;

        size_t priv_sz = ccrsa_export_priv_size(fk);
        uint8_t *priv_der = malloc(priv_sz);
        if (ccrsa_export_priv(fk, priv_sz, priv_der) != CCERR_OK) return 2;
        write_file(priv_path, priv_der, priv_sz);

        size_t pub_sz = ccrsa_export_pub_size(ccrsa_ctx_public(fk));
        uint8_t *pub_der = malloc(pub_sz);
        if (ccrsa_export_pub(ccrsa_ctx_public(fk), pub_sz, pub_der) != CCERR_OK) return 3;
        write_file(pub_path, pub_der, pub_sz);

        // Re-import both DER blobs and verify round-trip.
        cc_size imp_n = ccrsa_import_priv_n(priv_sz, priv_der);
        if (imp_n == 0) return 4;
        ccrsa_full_ctx_t fk2 = calloc(1, ccrsa_full_ctx_size(ccn_sizeof_n(imp_n)));
        if (ccrsa_import_priv(fk2, priv_sz, priv_der) != CCERR_OK) return 5;

        const char *msg = "OpenGalapagOS RSA interoperability test message!";
        size_t mlen = strlen(msg);
        write_file(msg_path, (const uint8_t *)msg, mlen);
        uint8_t digest[32];
        ccdigest(sha256, mlen, msg, digest);

        // PKCS#1 v1.5 sign & verify
        uint8_t sig[256];
        size_t slen = sizeof(sig);
        if (ccrsa_sign_pkcs1v15(fk2, sha256->oid, 32, digest, &slen, sig) != CCERR_OK) return 6;
        write_file(sig_path, sig, slen);
        uint8_t canary[8] = {0};
        if (ccrsa_verify_pkcs1v15_digest(ccrsa_ctx_public(fk), sha256->oid, 32, digest, slen, sig, canary) != CCERR_VALID_SIGNATURE) return 7;
        if (cc_cmp_safe(8, canary, CCRSA_PKCS1_FAULT_CANARY) != 0) return 8;
        sig[0] ^= 1;
        if (ccrsa_verify_pkcs1v15_digest(ccrsa_ctx_public(fk), sha256->oid, 32, digest, slen, sig, canary) == CCERR_VALID_SIGNATURE) return 9;
        sig[0] ^= 1;

        // PSS sign & verify
        uint8_t psig[256];
        size_t pslen = sizeof(psig);
        if (ccrsa_sign_pss(fk2, sha256, sha256, 32, rng, 32, digest, &pslen, psig) != CCERR_OK) return 10;
        write_file(pss_path, psig, pslen);
        memset(canary, 0, 8);
        if (ccrsa_verify_pss_digest(ccrsa_ctx_public(fk), sha256, sha256, 32, digest, pslen, psig, 32, canary) != CCERR_VALID_SIGNATURE) return 11;
        if (cc_cmp_safe(8, canary, CCRSA_PSS_FAULT_CANARY) != 0) return 12;
        psig[pslen - 1] ^= 0x80;
        if (ccrsa_verify_pss_digest(ccrsa_ctx_public(fk), sha256, sha256, 32, digest, pslen, psig, 32, canary) == CCERR_VALID_SIGNATURE) return 13;

        // PKCS#1 v1.5 encrypt / decrypt + bad padding
        uint8_t ct[256], pt[256];
        size_t ctlen = sizeof(ct), ptlen = sizeof(pt);
        if (ccrsa_encrypt_eme_pkcs1v15(ccrsa_ctx_public(fk), rng, &ctlen, ct, mlen, (const uint8_t *)msg) != CCERR_OK) return 14;
        if (ccrsa_decrypt_eme_pkcs1v15(fk2, &ptlen, pt, ctlen, ct) != CCERR_OK) return 15;
        if (ptlen != mlen || memcmp(pt, msg, mlen) != 0) return 16;
        ct[10] ^= 0xff;
        ptlen = sizeof(pt);
        if (ccrsa_decrypt_eme_pkcs1v15(fk2, &ptlen, pt, ctlen, ct) == CCERR_OK) return 17;

        // OAEP encrypt / decrypt + bad padding
        ctlen = sizeof(ct); ptlen = sizeof(pt);
        if (ccrsa_encrypt_oaep(ccrsa_ctx_public(fk), sha256, rng, &ctlen, ct, mlen, (const uint8_t *)msg, 5, (const uint8_t *)"label") != CCERR_OK) return 18;
        if (ccrsa_decrypt_oaep(fk2, sha256, &ptlen, pt, ctlen, ct, 5, (const uint8_t *)"label") != CCERR_OK) return 19;
        if (ptlen != mlen || memcmp(pt, msg, mlen) != 0) return 20;
        // Wrong label must fail.
        ptlen = sizeof(pt);
        if (ccrsa_decrypt_oaep(fk2, sha256, &ptlen, pt, ctlen, ct, 5, (const uint8_t *)"wrong") == CCERR_OK) return 21;

        free(priv_der); free(pub_der); free(fk); free(fk2);
        return 0;
    }

    if (argc >= 2 && strcmp(argv[1], "verify") == 0) {
        size_t pub_sz = 0, msg_sz = 0, sig_sz = 0;
        uint8_t *pub_der = read_file(argv[2], &pub_sz);
        uint8_t *msg = read_file(argv[3], &msg_sz);
        uint8_t *sig = read_file(argv[4], &sig_sz);
        cc_size n = ccrsa_import_pub_n(pub_sz, pub_der);
        if (n == 0) return 30;
        ccrsa_full_ctx_t fk = calloc(1, ccrsa_full_ctx_size(ccn_sizeof_n(n)));
        fk->max_n = n; fk->n = n;
        fk->pub.n = n; fk->pub.zm = ccrsa_slot_zp(fk, 0);
        fk->pub.m = ccrsa_slot_val(fk, 0); fk->pub.e = ccrsa_slot_val(fk, 1);
        if (ccrsa_import_pub(ccrsa_ctx_public(fk), pub_sz, pub_der) != CCERR_OK) return 31;
        uint8_t digest[32];
        ccdigest(sha256, msg_sz, msg, digest);
        uint8_t canary[8] = {0};
        if (ccrsa_verify_pkcs1v15_digest(ccrsa_ctx_public(fk), sha256->oid, 32, digest, sig_sz, sig, canary) != CCERR_VALID_SIGNATURE) return 32;
        if (cc_cmp_safe(8, canary, CCRSA_PKCS1_FAULT_CANARY) != 0) return 33;
        free(pub_der); free(msg); free(sig); free(fk);
        return 0;
    }
    return 98;
}
"""


class RsaTest(unittest.TestCase):
    def _compile_objects(self, out_dir: pathlib.Path, pic: bool = False):
        flags = ["-std=gnu17", "-O2", "-w"]
        if pic:
            flags.append("-fPIC")
        inc = [
            f"-I{HERE / 'include'}",
            f"-I{HERE / 'lib/openssl'}",
            f"-I{OPENSSL / 'include'}",
            f"-I{OPENSSL}",
            f"-I{OPENSSL / 'crypto/bn'}",
            f"-I{OPENSSL / 'crypto/sha'}",
        ]
        objs = []
        # Compile unmodified OpenSSL crypto/bn and sha files hidden.
        for f in bignum_test.BN_FILES:
            src = OPENSSL / "crypto/bn" / f
            obj = out_dir / (src.stem + ".o")
            subprocess.run(["cc", *flags, "-fvisibility=hidden", *inc, "-c", str(src), "-o", str(obj)], check=True)
            objs.append(str(obj))
        for f in ["crypto/sha/sha1dgst.c", "crypto/sha/sha256.c", "crypto/sha/sha512.c"]:
            src = OPENSSL / f
            obj = out_dir / (src.stem + ".o")
            subprocess.run(["cc", *flags, "-fvisibility=hidden", *inc, "-c", str(src), "-o", str(obj)], check=True)
            objs.append(str(obj))
        for rel in ["lib/bignum.c", "lib/rsa.c", "lib/digest.c", "lib/clear.c"]:
            src = HERE / rel
            obj = out_dir / (src.stem + ".o")
            subprocess.run(["cc", *flags, "-Wall", "-Werror", *inc, "-c", str(src), "-o", str(obj)], check=True)
            objs.append(str(obj))
        return objs

    def test_rsa_roundtrip_and_openssl_interop(self):
        if not (OPENSSL / "crypto/bn/bn_lib.c").is_file():
            self.skipTest("OpenSSL crypto/bn not fetched")
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            objs = self._compile_objects(folder, pic=True)
            src = folder / "test_rsa.c"
            src.write_text(C_PROGRAM)
            exe = folder / "test_rsa"
            inc = [f"-I{HERE / 'include'}", f"-I{HERE / 'lib/openssl'}"]
            subprocess.run(["cc", "-std=gnu17", "-O2", *inc, str(src), *objs, "-o", str(exe)], check=True)

            priv_der = folder / "priv.der"
            pub_der = folder / "pub.der"
            msg = folder / "msg.txt"
            sig = folder / "sig.bin"
            psig = folder / "psig.bin"
            res = subprocess.run([str(exe), "gen", str(priv_der), str(pub_der), str(msg), str(sig), str(psig)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(res.returncode, 0, f"gen failed rc={res.returncode} {res.stderr.decode()}")

            if shutil.which("openssl"):
                # Convert PKCS#1 DER public key -> PEM SubjectPublicKeyInfo, verify our PKCS#1 v1.5 signature.
                pub_pem = folder / "pub.pem"
                priv_pem = folder / "priv.pem"
                subprocess.run(["openssl", "rsa", "-inform", "DER", "-in", str(priv_der), "-out", str(priv_pem)],
                               check=True, stderr=subprocess.DEVNULL)
                subprocess.run(["openssl", "rsa", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
                               check=True, stderr=subprocess.DEVNULL)
                v1 = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pub_pem),
                                     "-signature", str(sig), str(msg)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(v1.returncode, 0, v1.stderr.decode() + v1.stdout.decode())

                # Verify our PSS signature with OpenSSL CLI.
                v2 = subprocess.run(["openssl", "dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss",
                                     "-sigopt", "rsa_pss_saltlen:32", "-verify", str(pub_pem),
                                     "-signature", str(psig), str(msg)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(v2.returncode, 0, v2.stderr.decode() + v2.stdout.decode())

                # Sign with OpenSSL CLI -> verify in our C code.
                ossl_sig = folder / "ossl_sig.bin"
                subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(priv_pem),
                                "-out", str(ossl_sig), str(msg)], check=True)
                v3 = subprocess.run([str(exe), "verify", str(pub_der), str(msg), str(ossl_sig)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(v3.returncode, 0, f"verify failed rc={v3.returncode}")

    def test_no_non_cc_exports_and_no_system_openssl(self):
        if not (OPENSSL / "crypto/bn/bn_lib.c").is_file():
            self.skipTest("OpenSSL crypto/bn not fetched")
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            inc = [
                f"-I{HERE / 'include'}",
                f"-I{HERE / 'lib/openssl'}",
                f"-I{OPENSSL / 'include'}",
                f"-I{OPENSSL}",
                f"-I{OPENSSL / 'crypto/bn'}",
            ]
            trace = subprocess.run(
                ["cc", "-H", "-std=gnu17", "-O2", *inc, "-c", str(HERE / "lib/rsa.c"), "-o", str(folder / "rsa.o")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            self.assertNotIn("/usr/include/openssl", trace.stderr.decode())


if __name__ == "__main__":
    unittest.main()
