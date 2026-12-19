# Third-party notices

A2A is licensed under the Apache License 2.0 (see [`LICENSE`](LICENSE)).

The project vendors the following Go modules for reproducible builds. Each is distributed
under the BSD 3-Clause License; the full license text is also present in the corresponding
vendor directory.

| Module | Version | License | Vendored license |
|---|---|---|---|
| `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | `vendor/golang.org/x/crypto/LICENSE` |
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause | `vendor/golang.org/x/sys/LICENSE` |

Copyright notices for these modules are retained in their source files and license
files. No other third-party runtime dependencies are declared in `go.mod`.

If a future release adds or updates a dependency, update this file in the same change
and confirm the license is compatible with Apache-2.0 and the project's distribution
model.
