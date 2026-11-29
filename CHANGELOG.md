# Changelog

## [2.0.2](https://github.com/cyr-ius/scanavasservice/compare/2.0.1...2.0.2) (2026-11-29)


### Bug Fixes

* **api:** throttle failed logins, cut oversized streamed bodies and sanitize download names ([8ac929b](https://github.com/cyr-ius/scanavasservice/commit/8ac929bfa7a74f0581566b73906b1f092594ed5e))

## [2.0.1](https://github.com/cyr-ius/scanavasservice/compare/2.0.0...2.0.1) (2026-11-29)


### Bug Fixes

* **docker:** add all app ([d6b158f](https://github.com/cyr-ius/scanavasservice/commit/d6b158f2bf3b1dcc4393116f05bc40abddaae835))
* **docker:** copy only the virtualenv into the runtime image ([ef433be](https://github.com/cyr-ius/scanavasservice/commit/ef433bea924827ac1eced51ee2f366c113854d7d))
* **examples:** align Kafka and ClamAV images with the devcontainer ([6ccae97](https://github.com/cyr-ius/scanavasservice/commit/6ccae978812b60f6651d50ee92d4d3dd43a1388d))

## [2.0.0](https://github.com/cyr-ius/scanavasservice/compare/1.4.5...2.0.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* GET /api/heartbeat is replaced by GET /api/health. SSL_VERIFY_MODE and SSL_CHECK_HOSTNAME are removed (TLS is always verified). S3_ACCESS_KEY/S3_SECRET_KEY and SECRET_KEY have no default. Files uploaded through the API are only visible to their uploader. requirements*.txt, Makefile and the root docker-compose.yaml are removed (see examples/docker/docker-compose.yaml).
* S3_ACCESS_KEY and S3_SECRET_KEY no longer default to minioadmin, SECRET_KEY no longer defaults to "secret" (a random key is generated when it is absent), and SSL_CHECK_HOSTNAME / SSL_VERIFY_MODE are replaced by the KAFKA_SSL_* settings.

### Features

* harden the API and the scanner, move to uv and release-please ([d8cd8d8](https://github.com/cyr-ius/scanavasservice/commit/d8cd8d840259a2159a2332331c50108c27d7c1aa))


### Bug Fixes

* **demo:** refactorigng demo to task ([c1df384](https://github.com/cyr-ius/scanavasservice/commit/c1df38412d72075558e72eac9a135c95d99f8809))
* **devcontainer:** fix service config and prettier hook ([bb35285](https://github.com/cyr-ius/scanavasservice/commit/bb352859e4f163fa5f697e7f1b77d33bd13649cf))


### Code Refactoring

* migrate the project to uv and pyproject.toml ([457c1ff](https://github.com/cyr-ius/scanavasservice/commit/457c1ffb392d76bbc7879cd8bf71d829c678a549))
