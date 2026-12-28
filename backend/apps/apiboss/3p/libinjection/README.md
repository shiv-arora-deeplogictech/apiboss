# libinjection

SQL injection detection from https://github.com/libinjection/libinjection, version 4.0.3, commit
40946c5c6a0800a6d6c77d829635e66a6353a934. BSD-3-Clause licensed, see COPYING.

It is a C library with no NPM, so it is built as WebAssembly. That is one file which runs on every
platform, with no compiler needed on the server. `lib/sqlinjection.js` is the only user.

To upgrade, change the version and commit in `build.sh` and here, run `build.sh`, then run `npm test` in
`backend/apps/apiboss`. The build was made with clang 22 and wasm-ld from Android NDK 27. The same tools give
the same file, SHA-256 `e24841f310ae7896b2cb14b594f6b85993f1793319633ca5676239e8231b7d5e`.
