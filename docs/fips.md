# FIPS support

**NOTE: FIPS Support is in-progress**

The fleet-server can be built in a FIPS capable mode using the FIPS 140-3 Go Cryptographic Module that is part of the Go standard library.
This is pure Go and does not require an external crypto provider, such as OpenSSL, or CGO.

## Build changes

FIPS builds require the `requirefips` build tag and `GOFIPS140=v1.0.0` set at compile time.

The `FIPS=true` env var is used by the magefile as the FIPS toggle.
When set, the magefile automatically applies the `requirefips` tag and sets `GOFIPS140=v1.0.0` for all build and test targets.

FIPS artifacts are only produced for `linux/amd64` and `linux/arm64`.

## Usage

Binaries produced with `FIPS=true` run with `GODEBUG=fips140=on` by default, and refuse to start if FIPS mode is disabled with `GODEBUG=fips140=off`.

- `GODEBUG=fips140=on` - enables FIPS mode, non-approved algorithms outside of TLS are still usable
- `GODEBUG=fips140=only` - enforces strict FIPS mode, returns an error or panics if a non-FIPS operation is attempted

The binaries do not use the OpenSSL installation of the system.
A FIPS provider for OpenSSL is not required to run them, and OpenSSL configuration has no effect on them.

## Testing

Two unit test targets are available for FIPS testing:

- `FIPS=true mage test:unit` - runs unit tests compiled with `requirefips` and `GOFIPS140=v1.0.0`
- `FIPS=true mage test:unitFIPSOnly` - runs the above with `GODEBUG=fips140=only` enforced at runtime

Note: `test:unitFIPSOnly` also sets `GODEBUG=tlsmlkem=0` to disable the X25519MLKEM768 TLS key exchange, as `fips140=only` rejects its X25519 component.
