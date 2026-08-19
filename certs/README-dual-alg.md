# Dual algorithm (X9.146) test certificates

Test-only credentials for the dual algorithm certificate tests
(`tests/test_dual_alg_certs.py`). Never use them for anything real.

| File | Contents |
|---|---|
| `dual-alg-ca-cert.pem` | Self-signed root. ECDSA P-256 native, ML-DSA-44 alternative |
| `dual-alg-server-cert.pem` | Server cert issued by that root, same algorithm pair |
| `dual-alg-server-key.pem` | Server's native (ECDSA P-256) private key |
| `dual-alg-server-alt-key.pem` | Server's alternative (ML-DSA-44) private key |

Both certificates carry the X9.146 extensions: subject alternative public key
info (2.5.29.72), alternative signature algorithm (2.5.29.73) and alternative
signature value (2.5.29.74).

## Regenerating

Build wolfSSL with dual algorithm certificate support and install it:

```sh
./configure --enable-experimental --enable-dual-alg-certs --enable-dilithium
make && sudo make install
```

Then, from a checkout of https://github.com/wolfSSL/wolfssl-examples, in
`X9.146/` (the ML-DSA keys it reads live in that repo's `certs/`):

```sh
make gen_ecdsa_mldsa_dual_keysig_root_cert gen_ecdsa_mldsa_dual_keysig_server_cert

openssl ecparam -name prime256v1 -genkey -noout -outform der -out ca-key.der
openssl ecparam -name prime256v1 -genkey -noout -outform der -out server-key.der

./gen_ecdsa_mldsa_dual_keysig_root_cert 2      # -> ca-cert-pq.der
./gen_ecdsa_mldsa_dual_keysig_server_cert 2    # -> server-cert-pq.der
```

Convert and copy into this directory:

```sh
openssl x509 -inform der -in ca-cert-pq.der     -out dual-alg-ca-cert.pem
openssl x509 -inform der -in server-cert-pq.der -out dual-alg-server-cert.pem
openssl ec   -inform der -in server-key.der     -out dual-alg-server-key.pem
cp ../certs/mldsa44_server_key.pem                 dual-alg-server-alt-key.pem
```

The certificates are valid until January 2028; regenerate them before then.
