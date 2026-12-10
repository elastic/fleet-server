// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips

// Enforce FIPS 140-3 mode at runtime so the binary rejects non-compliant crypto.
//go:debug fips140=on

// Disable ML-KEM hybrid key exchange in TLS. Some OpenSSL FIPS providers (for example
// Chainguard's 3.6.0 module) support ML-KEM but refuse to import a key from its seed,
// which the microsoft/go OpenSSL backend relies on; that makes the first TLS handshake
// panic. See https://github.com/elastic/fleet-server/issues/8457.
//go:debug tlsmlkem=0

package main
