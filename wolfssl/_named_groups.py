# -*- coding: utf-8 -*-
#
# _named_groups.py
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL.
#
# wolfSSL is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfSSL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA

# pylint: disable=missing-docstring

"""
TLS named group (key share) identifiers.

These mirror the "Named Groups" enum in <wolfssl/ssl.h> and are the values
accepted by SSLSocket.use_key_share() and SSLSocket.use_supported_curve().
A group being listed here does not mean the linked libwolfSSL supports it;
that depends on how wolfSSL was configured.
"""

WOLFSSL_NAMED_GROUP_INVALID = 0

# ECC groups
WOLFSSL_ECC_SECP160K1 = 15
WOLFSSL_ECC_SECP160R1 = 16
WOLFSSL_ECC_SECP160R2 = 17
WOLFSSL_ECC_SECP192K1 = 18
WOLFSSL_ECC_SECP192R1 = 19
WOLFSSL_ECC_SECP224K1 = 20
WOLFSSL_ECC_SECP224R1 = 21
WOLFSSL_ECC_SECP256K1 = 22
WOLFSSL_ECC_SECP256R1 = 23
WOLFSSL_ECC_SECP384R1 = 24
WOLFSSL_ECC_SECP521R1 = 25
WOLFSSL_ECC_BRAINPOOLP256R1 = 26
WOLFSSL_ECC_BRAINPOOLP384R1 = 27
WOLFSSL_ECC_BRAINPOOLP512R1 = 28
WOLFSSL_ECC_X25519 = 29
WOLFSSL_ECC_X448 = 30
WOLFSSL_ECC_BRAINPOOLP256R1TLS13 = 31
WOLFSSL_ECC_BRAINPOOLP384R1TLS13 = 32
WOLFSSL_ECC_BRAINPOOLP512R1TLS13 = 33
WOLFSSL_ECC_SM2P256V1 = 41

# Finite field Diffie-Hellman groups
WOLFSSL_FFDHE_2048 = 256
WOLFSSL_FFDHE_3072 = 257
WOLFSSL_FFDHE_4096 = 258
WOLFSSL_FFDHE_6144 = 259
WOLFSSL_FFDHE_8192 = 260

# Post-quantum: Kyber round 3 code points (OQS provider values)
WOLFSSL_KYBER_LEVEL1 = 570             # KYBER_512
WOLFSSL_KYBER_LEVEL3 = 572             # KYBER_768
WOLFSSL_KYBER_LEVEL5 = 573             # KYBER_1024

WOLFSSL_X25519_KYBER_LEVEL1 = 12089
WOLFSSL_P256_KYBER_LEVEL1 = 12090
WOLFSSL_P384_KYBER_LEVEL3 = 12092
WOLFSSL_P521_KYBER_LEVEL5 = 12093
WOLFSSL_X448_KYBER_LEVEL3 = 12176
WOLFSSL_X25519_KYBER_LEVEL3 = 25497
WOLFSSL_P256_KYBER_LEVEL3 = 25498

# Post-quantum: ML-KEM (draft-ietf-tls-mlkem)
WOLFSSL_ML_KEM_512 = 512
WOLFSSL_ML_KEM_768 = 513
WOLFSSL_ML_KEM_1024 = 514

# Post-quantum hybrids (draft-ietf-tls-ecdhe-mlkem)
WOLFSSL_SECP256R1MLKEM768 = 4587
WOLFSSL_X25519MLKEM768 = 4588
WOLFSSL_SECP384R1MLKEM1024 = 4589

# Post-quantum hybrids (OQS provider code points)
WOLFSSL_P256_ML_KEM_512_OLD = 12103
WOLFSSL_P384_ML_KEM_768_OLD = 12104
WOLFSSL_P521_ML_KEM_1024_OLD = 12105
WOLFSSL_SECP256R1MLKEM512 = 12107
WOLFSSL_SECP384R1MLKEM768 = 12108
WOLFSSL_SECP521R1MLKEM1024 = 12109
WOLFSSL_X25519MLKEM512 = 12214
WOLFSSL_X448MLKEM768 = 12215

NAMED_GROUPS = {
    name: value for name, value in sorted(globals().items())
    if name.startswith("WOLFSSL_") and isinstance(value, int)
}

__all__ = sorted(NAMED_GROUPS) + ["NAMED_GROUPS"]
