# Changelog

## [0.2.4](https://github.com/jwyattgh/pidchain/compare/v0.2.3...v0.2.4) (2027-01-02)


### Dependencies

* bump golang.org/x/sys from 0.50.0 to 0.51.0 ([#60](https://github.com/jwyattgh/pidchain/issues/60)) ([729da10](https://github.com/jwyattgh/pidchain/commit/729da10b597b4849f411bc6ef3eec9a49af359ef))
* bump golang.org/x/text from 0.17.0 to 0.39.0 ([#59](https://github.com/jwyattgh/pidchain/issues/59)) ([114cecd](https://github.com/jwyattgh/pidchain/commit/114cecda067e5c8dd41424fdc5188f6ffa6c6efe))

## [0.2.3](https://github.com/jwyattgh/pidchain/compare/v0.2.2...v0.2.3) (2026-12-28)


### Dependencies

* bump golang.org/x/sys from 0.49.0 to 0.50.0 ([#53](https://github.com/jwyattgh/pidchain/issues/53)) ([fb561a0](https://github.com/jwyattgh/pidchain/commit/fb561a053af4c9da19d6ff4163da02e9f7e58f7e))

## [0.2.2](https://github.com/jwyattgh/pidchain/compare/v0.2.1...v0.2.2) (2026-11-02)


### Dependencies

* bump golang.org/x/sys from 0.48.0 to 0.49.0 ([#45](https://github.com/jwyattgh/pidchain/issues/45)) ([e948638](https://github.com/jwyattgh/pidchain/commit/e94863860952784ee5fdaca8a9bc428df04732f8))

## [0.2.1](https://github.com/jwyattgh/pidchain/compare/v0.2.0...v0.2.1) (2026-10-10)


### Bug Fixes

* stop the ancestry walk when a parent PID repeats ([#43](https://github.com/jwyattgh/pidchain/issues/43)) ([eab0776](https://github.com/jwyattgh/pidchain/commit/eab0776bb75b3039dcfa64cf3d9251e6205e0782))


### Documentation

* explain which pid to pass to Fingerprint and Chain ([7ccad4a](https://github.com/jwyattgh/pidchain/commit/7ccad4a3fca6130ca8b1a555455934a5c50c314a))

## [0.2.0](https://github.com/jwyattgh/pidchain/compare/v0.1.2...v0.2.0) (2026-10-10)


### Bug Fixes

* return ErrPlatformUnsupported instead of panicking when CGo is off ([#40](https://github.com/jwyattgh/pidchain/issues/40)) ([b504559](https://github.com/jwyattgh/pidchain/commit/b504559c31ce58c71e01b9cd9cef9b2fc0587a80))


### Dependencies

* require Go 1.26 and bump golang.org/x/sys to 0.48.0 ([#39](https://github.com/jwyattgh/pidchain/issues/39)) ([04f8594](https://github.com/jwyattgh/pidchain/commit/04f859407fc4cf867639eb3ef9c5e6ced086c75a))

## [0.1.2](https://github.com/jwyattgh/pidchain/compare/v0.1.1...v0.1.2) (2026-09-28)


### Dependencies

* bump golang.org/x/sys from 0.43.0 to 0.47.0 ([#26](https://github.com/jwyattgh/pidchain/issues/26)) ([40ed1d3](https://github.com/jwyattgh/pidchain/commit/40ed1d38d6857e260d6ffd24177afdee5d2bb030))

## [0.1.1](https://github.com/jwyattgh/pidchain/compare/v0.1.0...v0.1.1) (2026-04-30)


### Features

* **security:** add CodeQL, Scorecard, and Dependabot alerts ([e916967](https://github.com/jwyattgh/pidchain/commit/e9169676f3d501c3a22153ad7d9a1f9e5fffa864))


### Misc

* release 0.1.1 ([b37ffad](https://github.com/jwyattgh/pidchain/commit/b37ffadcac1c8615430038aa6e7fe42181254caf))

## 0.1.0 (2026-04-28)


### Features

* add MIT license, security policy, public README, and godoc examples ([0e7d040](https://github.com/jwyattgh/pidchain/commit/0e7d0402c9e2923580f8862dd98102eda332358c))


### Bug Fixes

* keep pre-1.0 versioning until explicit 1.0 cut ([0f37ccc](https://github.com/jwyattgh/pidchain/commit/0f37ccc7a7b20377fb80904307c3a9fae2f4f98d))
