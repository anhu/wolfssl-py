# -*- coding: utf-8 -*-
#
# test_dual_alg_certs.py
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

# pylint: disable=missing-docstring, invalid-name, import-error
# pylint: disable=redefined-outer-name

import socket
import threading

import pytest
import wolfssl

DUAL_ALG_CA = "certs/dual-alg-ca-cert.pem"
DUAL_ALG_CERT = "certs/dual-alg-server-cert.pem"
DUAL_ALG_KEY = "certs/dual-alg-server-key.pem"
DUAL_ALG_ALT_KEY = "certs/dual-alg-server-alt-key.pem"

DUAL_ALG_CERTS = wolfssl.has_native("wolfSSL_CTX_UseCKS")
KEY_SHARE = wolfssl.has_native("wolfSSL_UseKeyShare")

needs_dual_alg = pytest.mark.skipif(
    not DUAL_ALG_CERTS,
    reason="wolfSSL not built with --enable-dual-alg-certs")
needs_key_share = pytest.mark.skipif(
    not KEY_SHARE, reason="wolfSSL not built with TLS 1.3")


@pytest.fixture
def tls13_socket():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ssl_sock = context.wrap_socket(sock, do_handshake_on_connect=False)
    yield ssl_sock
    ssl_sock.close()


def test_named_groups_table():
    assert wolfssl.NAMED_GROUPS["WOLFSSL_ECC_SECP256R1"] == 23
    assert wolfssl.WOLFSSL_ECC_X25519 == 29
    assert wolfssl.WOLFSSL_FFDHE_2048 == 256
    assert wolfssl.WOLFSSL_ML_KEM_768 == 513
    assert wolfssl.WOLFSSL_X25519MLKEM768 == 4588
    assert wolfssl.WOLFSSL_P521_KYBER_LEVEL5 == 12093


def test_cks_constants():
    assert wolfssl.CKS_SIGSPEC_NATIVE == 1
    assert wolfssl.CKS_SIGSPEC_ALTERNATIVE == 2
    assert wolfssl.CKS_SIGSPEC_BOTH == 3
    assert wolfssl.CKS_SIGSPEC_EXTERNAL == 4


@needs_key_share
def test_use_key_share(tls13_socket):
    tls13_socket.use_key_share(wolfssl.WOLFSSL_ECC_SECP256R1)


@needs_key_share
def test_use_key_share_invalid_group(tls13_socket):
    with pytest.raises(wolfssl.SSLError):
        tls13_socket.use_key_share(wolfssl.WOLFSSL_NAMED_GROUP_INVALID)


@needs_key_share
def test_no_key_shares(tls13_socket):
    tls13_socket.no_key_shares()


@needs_key_share
def test_use_supported_curve():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)
    context.use_supported_curve(wolfssl.WOLFSSL_ECC_SECP384R1)


@needs_dual_alg
def test_context_use_cks():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)
    context.use_cks(wolfssl.CKS_SIGSPEC_BOTH)
    context.use_cks([wolfssl.CKS_SIGSPEC_ALTERNATIVE,
                     wolfssl.CKS_SIGSPEC_BOTH,
                     wolfssl.CKS_SIGSPEC_NATIVE])


@needs_dual_alg
def test_socket_use_cks(tls13_socket):
    tls13_socket.use_cks(wolfssl.CKS_SIGSPEC_NATIVE)


@needs_dual_alg
def test_use_cks_rejects_bad_spec():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)

    with pytest.raises(ValueError):
        context.use_cks(wolfssl.CKS_SIGSPEC_EXTERNAL)

    with pytest.raises(ValueError):
        context.use_cks([])


@needs_dual_alg
def test_use_cks_rejects_tls12():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_2)

    with pytest.raises(wolfssl.SSLError):
        context.use_cks(wolfssl.CKS_SIGSPEC_BOTH)


@needs_dual_alg
def test_use_alt_private_key_missing_file():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)

    with pytest.raises(wolfssl.SSLError):
        context.use_alt_private_key("certs/no-such-key.pem")


@needs_dual_alg
def test_use_alt_private_key_buffer_garbage():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)

    with pytest.raises(wolfssl.SSLError):
        context.use_alt_private_key_buffer(b"not a key")


def test_unavailable_native_raises():
    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)

    if not DUAL_ALG_CERTS:
        with pytest.raises(NotImplementedError):
            context.use_cks(wolfssl.CKS_SIGSPEC_BOTH)
        with pytest.raises(NotImplementedError):
            context.use_alt_private_key("certs/server-key.pem")


def _dual_alg_server(sig_spec, ready, result):
    """
    Serves exactly one TLS 1.3 connection using the dual algorithm
    certificate, then records what happened for the test to assert on.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("localhost", 0))
    listener.listen(1)
    ready["port"] = listener.getsockname()[1]
    ready["event"].set()

    try:
        context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3, server_side=True)
        context.load_cert_chain(DUAL_ALG_CERT, DUAL_ALG_KEY)
        context.use_alt_private_key(DUAL_ALG_ALT_KEY)
        context.use_cks(sig_spec)

        conn, _ = listener.accept()
        try:
            ssl_conn = context.wrap_socket(conn, server_side=True)
            ssl_conn.recv(1024)
            ssl_conn.sendall(b"dual alg ok")
            result["served"] = True
        finally:
            conn.close()
    except Exception as exception:            # pylint: disable=broad-except
        result["error"] = exception
    finally:
        listener.close()


def _dual_alg_exchange(sig_spec):
    ready = {"event": threading.Event()}
    result = {}

    server = threading.Thread(target=_dual_alg_server,
                              args=(sig_spec, ready, result))
    server.daemon = True
    server.start()

    assert ready["event"].wait(10), "server never started"

    context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)
    context.verify_mode = wolfssl.CERT_REQUIRED
    context.load_verify_locations(DUAL_ALG_CA)
    context.use_cks(sig_spec)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ssl_sock = context.wrap_socket(sock)

    try:
        ssl_sock.connect(("localhost", ready["port"]))
        ssl_sock.write(b"hello")
        echo = ssl_sock.read(1024)
        peer_cert = ssl_sock.getpeercert(binary_form=True)
    finally:
        ssl_sock.close()

    server.join(10)

    if "error" in result:
        raise result["error"]

    assert result.get("served"), "server did not complete the handshake"

    # The peer certificate must carry the X9.146 extensions: subject alt
    # public key info (2.5.29.72), alt signature algorithm (2.5.29.73) and alt
    # signature value (2.5.29.74).
    for oid in (b"\x06\x03\x55\x1d\x48", b"\x06\x03\x55\x1d\x49",
                b"\x06\x03\x55\x1d\x4a"):
        assert oid in peer_cert, "peer cert is not a dual algorithm cert"

    return echo


@needs_dual_alg
@pytest.mark.parametrize("sig_spec", [
    pytest.param(wolfssl.CKS_SIGSPEC_NATIVE, id="native"),
    pytest.param(wolfssl.CKS_SIGSPEC_ALTERNATIVE, id="alternative"),
    pytest.param(wolfssl.CKS_SIGSPEC_BOTH, id="both"),
])
def test_dual_alg_handshake(sig_spec):
    """
    End to end TLS 1.3 handshake with an X9.146 dual algorithm certificate
    (ECDSA P-256 native, ML-DSA-44 alternative), for each CKS signature
    specifier.
    """
    assert _dual_alg_exchange(sig_spec) == b"dual alg ok"


@needs_dual_alg
def test_dual_alg_handshake_preference_list():
    assert _dual_alg_exchange([wolfssl.CKS_SIGSPEC_BOTH,
                               wolfssl.CKS_SIGSPEC_ALTERNATIVE,
                               wolfssl.CKS_SIGSPEC_NATIVE]) == b"dual alg ok"

