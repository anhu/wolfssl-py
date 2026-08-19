Basic Usage
===========

The SSL/TLS protocol works securing an underlying TCP connection, this module
adds the secure layer around the Python standard library 
`socket <https://docs.python.org/3.6/library/socket.html>`_ module.

There are three different paths to secure a socket in this module:

* Using the top level function wolfssl.wrap_socket();
* Using the method wrap_socket() from a SSLContext instance;
* Creating an SSLSocket object from the scratch.

Note 1:
    It is possible to use the same SSLContext for multiple SSLSockets to save
    time and resources.

Note 2:
    Each path provides its own options for fine-tuning the security parameters.
    Check them out in the API documentation.


Using the top level function wolfssl.wrap_socket()
--------------------------------------------------

.. code-block:: python

    >>> import socket
    >>> import wolfssl
    >>>
    >>> sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
    >>>
    >>> secure_socket = wolfssl.wrap_socket(sock)
    >>>
    >>> secure_socket.connect(("www.python.org", 443))
    >>>
    >>> secure_socket.write(b"GET / HTTP/1.1\n\n")
    >>>
    >>> print(secure_socket.read())
    b'HTTP/1.1 500 Domain Not Found\r\nServer: Varnish\r\nRetry-After: 0\r\ncontent-type: text/html\r\nCache-Control: private, no-cache\r\nconnection: keep-alive\r\nContent-Length: 179\r\nAccept-Ranges: bytes\r\nDate: Sun, 05 Feb 2017 21:26:48 GMT\r\nVia: 1.1 varnish\r\nConnection: keep-alive\r\n\r\n\n<html>\n<head>\n<title>Fastly error: unknown domain </title>\n</head>\n<body>\nFastly error: unknown domain: . Please check that this domain has been added to a service.</body></html>'
    >>>
    >>> secure_socket.close()


Using the method wrap_socket() from a SSLContext instance
---------------------------------------------------------

.. code-block:: python

    >>> import socket
    >>> import wolfssl
    >>>
    >>> sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
    >>>
    >>> context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_2)
    >>>
    >>> secure_socket = context.wrap_socket(sock)
    >>>
    >>> secure_socket.connect(("www.python.org", 443))
    >>>
    >>> secure_socket.write(b"GET / HTTP/1.1\n\n")
    >>>
    >>> print(secure_socket.read())
    b'HTTP/1.1 500 Domain Not Found\r\nServer: Varnish\r\nRetry-After: 0\r\ncontent-type: text/html\r\nCache-Control: private, no-cache\r\nconnection: keep-alive\r\nContent-Length: 179\r\nAccept-Ranges: bytes\r\nDate: Sun, 05 Feb 2017 21:26:48 GMT\r\nVia: 1.1 varnish\r\nConnection: keep-alive\r\n\r\n\n<html>\n<head>\n<title>Fastly error: unknown domain </title>\n</head>\n<body>\nFastly error: unknown domain: . Please check that this domain has been added to a service.</body></html>'
    >>>
    >>> secure_socket.close()

Creating an SSLSocket object from the scratch
---------------------------------------------

.. code-block:: python

    >>> import socket
    >>> import wolfssl
    >>>
    >>> sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
    >>>
    >>> secure_socket = wolfssl.SSLSocket(sock)
    >>>
    >>> secure_socket.connect(("www.python.org", 443))
    >>>
    >>> secure_socket.write(b"GET / HTTP/1.1\n\n")
    >>>
    >>> print(secure_socket.read())
    b'HTTP/1.1 500 Domain Not Found\r\nServer: Varnish\r\nRetry-After: 0\r\ncontent-type: text/html\r\nCache-Control: private, no-cache\r\nconnection: keep-alive\r\nContent-Length: 179\r\nAccept-Ranges: bytes\r\nDate: Sun, 05 Feb 2017 21:26:48 GMT\r\nVia: 1.1 varnish\r\nConnection: keep-alive\r\n\r\n\n<html>\n<head>\n<title>Fastly error: unknown domain </title>\n</head>\n<body>\nFastly error: unknown domain: . Please check that this domain has been added to a service.</body></html>'
    >>>
    >>> secure_socket.close()

Key shares (TLS 1.3)
--------------------

TLS 1.3 clients can choose which named groups they generate key shares for,
including the post-quantum and hybrid groups. The group identifiers live in
``wolfssl.NAMED_GROUPS`` and are also exported as module level constants.

.. code-block:: python

    >>> import socket
    >>> import wolfssl
    >>>
    >>> context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3)
    >>> sock = context.wrap_socket(socket.socket(socket.AF_INET,
    ...                                          socket.SOCK_STREAM),
    ...                            do_handshake_on_connect=False)
    >>>
    >>> sock.use_key_share(wolfssl.WOLFSSL_X25519MLKEM768)
    >>> sock.use_key_share(wolfssl.WOLFSSL_ECC_SECP256R1)
    >>>
    >>> sock.connect(("example.com", 443))

Call ``use_key_share()`` once per group, in order of preference. To send no key
share at all and let the server pick a group through a HelloRetryRequest, call
``sock.no_key_shares()``.

Dual algorithm (hybrid) certificates
------------------------------------

Dual algorithm certificates carry a second, "alternative" public key and
signature alongside the conventional ones, letting a peer be authenticated by
both a classic and a post-quantum algorithm. This needs wolfSSL built with
``--enable-experimental --enable-dual-alg-certs``; when building the bundled
wolfSSL, set ``WOLFSSLPY_ENABLE_DUAL_ALG_CERTS=1`` in the environment. Use
``wolfssl.has_native("wolfSSL_CTX_UseCKS")`` to test at runtime whether the
linked library supports it.

The certificate is loaded as usual; only the alternative private key needs a
separate call.

.. code-block:: python

    >>> import wolfssl
    >>>
    >>> context = wolfssl.SSLContext(wolfssl.PROTOCOL_TLSv1_3, server_side=True)
    >>> context.load_cert_chain("server-dual-alg-cert.pem", "server-key.pem")
    >>> context.use_alt_private_key("server-alt-key.pem")
    >>>
    >>> # Sign with both the native and the alternative key.
    >>> context.use_cks(wolfssl.CKS_SIGSPEC_BOTH)

``use_cks()`` also accepts an ordered preference list, e.g.
``[wolfssl.CKS_SIGSPEC_BOTH, wolfssl.CKS_SIGSPEC_ALTERNATIVE,
wolfssl.CKS_SIGSPEC_NATIVE]``. The same methods, plus
``use_alt_private_key_buffer()``, are available per connection on
``SSLSocket``.
