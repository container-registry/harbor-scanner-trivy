# Changelog

## [0.45.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.44.0...v0.45.0) (2026-12-31)


### Features

* Read hard-linked OS files with a patched Trivy ([#237](https://github.com/container-registry/harbor-scanner-trivy/issues/237)) ([1bb567c](https://github.com/container-registry/harbor-scanner-trivy/commit/1bb567c492d50979fca2c446a796326e54d03d24))
* Read the dpkg database in /usr/lib/sysimage/dpkg by default ([#232](https://github.com/container-registry/harbor-scanner-trivy/issues/232)) ([c57d591](https://github.com/container-registry/harbor-scanner-trivy/commit/c57d59110055728dc4c33688bf90206b2371ec6f))
* Warn when a scan covers no OS packages ([#234](https://github.com/container-registry/harbor-scanner-trivy/issues/234)) ([12bfb6b](https://github.com/container-registry/harbor-scanner-trivy/commit/12bfb6b121326fab4b35488b2a4da2ccd2289f5a))


### Bug Fixes

* **deps:** Override golang.org/x/net in the Trivy build ([#236](https://github.com/container-registry/harbor-scanner-trivy/issues/236)) ([9fe5261](https://github.com/container-registry/harbor-scanner-trivy/commit/9fe5261b17e795b097d6153076ceb7b73376a501))
* **deps:** Update Go to 1.27.5 ([#235](https://github.com/container-registry/harbor-scanner-trivy/issues/235)) ([eed1b23](https://github.com/container-registry/harbor-scanner-trivy/commit/eed1b23d7aec9e264eb1498f5fe0d44524d074b6))
* Keep packages of unsupported OSes in SBOMs ([#233](https://github.com/container-registry/harbor-scanner-trivy/issues/233)) ([a4a1bde](https://github.com/container-registry/harbor-scanner-trivy/commit/a4a1bdeaea03986a1803f531c9a78687c5740458))
* Keep The Image CA Directories When extraCA Is Set ([#240](https://github.com/container-registry/harbor-scanner-trivy/issues/240)) ([6797aae](https://github.com/container-registry/harbor-scanner-trivy/commit/6797aae0fbbed349f0f37ea42db8b48e5113f47f))
* Trust Mounted CA Certificates In The Adapter Image ([#208](https://github.com/container-registry/harbor-scanner-trivy/issues/208)) ([39f68a0](https://github.com/container-registry/harbor-scanner-trivy/commit/39f68a08f5a5c5e1bdb7b44f0ee262702b6bac06))


### Upstream

* fix: return an error where config checks and basic auth parsing panic ([#216](https://github.com/container-registry/harbor-scanner-trivy/issues/216)) ([eec22e0](https://github.com/container-registry/harbor-scanner-trivy/commit/eec22e0919ac339c57dc11b421371aae345b3adf))

## [0.44.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.43.1...v0.44.0) (2026-12-02)


### Features

* **deps:** update aquasec/trivy docker tag to v0.77.0 ([#206](https://github.com/container-registry/harbor-scanner-trivy/issues/206)) ([62f1a40](https://github.com/container-registry/harbor-scanner-trivy/commit/62f1a402ba9631e413779b4b5ae64433dcd56b13))


### Bug Fixes

* **deps:** Build with Go 1.27.4 and patched docker/distribution ([#181](https://github.com/container-registry/harbor-scanner-trivy/issues/181)) ([6bd332c](https://github.com/container-registry/harbor-scanner-trivy/commit/6bd332cecc61fd68da27be708d84d33e8ef9d757))
* **deps:** update go minor and patch updates ([#193](https://github.com/container-registry/harbor-scanner-trivy/issues/193)) ([6ffd5cb](https://github.com/container-registry/harbor-scanner-trivy/commit/6ffd5cb1b769c316f3b7929a11da958a956f3cc1))

## [0.43.1](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.43.0...v0.43.1) (2026-11-26)


### Bug Fixes

* **deps:** update aquasec/trivy docker tag to v0.76.2 ([843a2bb](https://github.com/container-registry/harbor-scanner-trivy/commit/843a2bbcdc64308fedba23fba9d41f996fbe4b1f))

## [0.43.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.42.1...v0.43.0) (2026-10-24)


### Features

* **deps:** release the adapter with Trivy 0.76.1 and Go 1.27.3 ([#147](https://github.com/container-registry/harbor-scanner-trivy/issues/147)) ([96044b6](https://github.com/container-registry/harbor-scanner-trivy/commit/96044b6e6981e00245eaa1845994bbcf61f1ac20))


### Bug Fixes

* **trivy:** classify an artifact deleted before its scan as artifact_not_found, not auth ([#134](https://github.com/container-registry/harbor-scanner-trivy/issues/134)) ([b559fc2](https://github.com/container-registry/harbor-scanner-trivy/commit/b559fc216324f6fc4fc1c9d23a51d40f1f036a6a))

## [0.42.1](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.42.0...v0.42.1) (2026-10-12)


### Bug Fixes

* **image:** replace lprobe with healthprobe for the HEALTHCHECK ([#133](https://github.com/container-registry/harbor-scanner-trivy/issues/133)) ([879c0ba](https://github.com/container-registry/harbor-scanner-trivy/commit/879c0ba67e24f2e873cb717eca24b83518ebfeb9))


### Documentation

* merge Redis examples into one multi-pod high-throughput example ([#120](https://github.com/container-registry/harbor-scanner-trivy/issues/120)) ([8f8f25c](https://github.com/container-registry/harbor-scanner-trivy/commit/8f8f25c3edc2b676f0c28c71ca1f6f0c3f06141c))

## [0.42.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.41.0...v0.42.0) (2026-09-21)


### Features

* **metrics:** classify scan failures, real readiness, queue self-recovery and engine defaults ([#110](https://github.com/container-registry/harbor-scanner-trivy/issues/110)) ([858421c](https://github.com/container-registry/harbor-scanner-trivy/commit/858421c001baa144c38cfd32c614d4ed693ce4fe))
* **metrics:** Expose scanner operational telemetry ([#98](https://github.com/container-registry/harbor-scanner-trivy/issues/98)) ([2dcf13c](https://github.com/container-registry/harbor-scanner-trivy/commit/2dcf13cf9a893f618004e055694accb65b9ab732))
* **perf:** Trivy scans with durable workers and dedicated Valkey ([#106](https://github.com/container-registry/harbor-scanner-trivy/issues/106)) ([903c5e2](https://github.com/container-registry/harbor-scanner-trivy/commit/903c5e252d6c6ac6da2ce48e44a4202adfdb76a4))


### Upstream

* feat: restrict TLS cipher suites and curves for FIPS 140 compliance ([#109](https://github.com/container-registry/harbor-scanner-trivy/issues/109)) ([5c73f0f](https://github.com/container-registry/harbor-scanner-trivy/commit/5c73f0f3fd1bcc4a0683facb4807d6d102465bd8))

## [0.41.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.40.1...v0.41.0) (2026-09-14)


### Features

* **chart:** production-ready chart with an independent release line ([fa76805](https://github.com/container-registry/harbor-scanner-trivy/commit/fa768059b4f418419dddf8aaf20030ab08b7d215))


### Bug Fixes

* **chart:** let the chart release PR restamp the version in the generated README ([#72](https://github.com/container-registry/harbor-scanner-trivy/issues/72)) ([9102e9b](https://github.com/container-registry/harbor-scanner-trivy/commit/9102e9b77f39253b25f9b36ec01492a00762c6c8))
* **deps:** Bump x/crypto to v0.56.0 and x/text to v0.41.0 ([#108](https://github.com/container-registry/harbor-scanner-trivy/issues/108)) ([b248e36](https://github.com/container-registry/harbor-scanner-trivy/commit/b248e36ddbdaf4496d582f70470abf01933ae7b3))


### Documentation

* add production Scan All numbers to the SBOM fast-path bullet ([#71](https://github.com/container-registry/harbor-scanner-trivy/issues/71)) ([3726fa8](https://github.com/container-registry/harbor-scanner-trivy/commit/3726fa8e4116b754a3421fb893745a86f6e4e1b5))
* drop obsolete README content and fix config table facts ([#80](https://github.com/container-registry/harbor-scanner-trivy/issues/80)) ([bd4dd61](https://github.com/container-registry/harbor-scanner-trivy/commit/bd4dd6116c44d188eccb05a55e3f7c8dfedc7830))

## [0.40.1](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.40.0...v0.40.1) (2026-08-28)


### Bug Fixes

* **build:** apply CVE overrides when building Trivy from source ([#55](https://github.com/container-registry/harbor-scanner-trivy/issues/55)) ([107677e](https://github.com/container-registry/harbor-scanner-trivy/commit/107677e2669ed3a933875022f512dcdafd3d8f1e))
* **deps:** bump Go to 1.26.6 for stdlib vulnerability fixes ([#50](https://github.com/container-registry/harbor-scanner-trivy/issues/50)) ([d69d98d](https://github.com/container-registry/harbor-scanner-trivy/commit/d69d98d03cd6188a4c4b8ae8de7a088977cb3dcd))


### Performance Improvements

* **redis:** split scan report into its own key ([#43](https://github.com/container-registry/harbor-scanner-trivy/issues/43)) ([dee1707](https://github.com/container-registry/harbor-scanner-trivy/commit/dee1707e740dad6c13ce74079d38ac05efffd7e7))


### Documentation

* restructure README around fork rationale and measured performance ([#53](https://github.com/container-registry/harbor-scanner-trivy/issues/53)) ([039fcfb](https://github.com/container-registry/harbor-scanner-trivy/commit/039fcfb4875410da6f4d16d36b132255afbfb92a))

## [0.40.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.39.1...v0.40.0) (2026-07-21)


### Features

* **build:** include Trivy commit hash in scanner metadata ([#35](https://github.com/container-registry/harbor-scanner-trivy/issues/35)) ([5e93741](https://github.com/container-registry/harbor-scanner-trivy/commit/5e9374182943fabb2cb9cd4448d8759b85728ccc))
* Scan pre-existing SBOM accessory instead of image layers ([#38](https://github.com/container-registry/harbor-scanner-trivy/issues/38)) ([7d97d36](https://github.com/container-registry/harbor-scanner-trivy/commit/7d97d36b5a34e1335a7613143dcd366a33ddb16c))


### Bug Fixes

* **docker:** derive HEALTHCHECK port and scheme from server config ([#34](https://github.com/container-registry/harbor-scanner-trivy/issues/34)) ([55d74dc](https://github.com/container-registry/harbor-scanner-trivy/commit/55d74dcd67f98d13ced413b8cfec83c433dd7c0a))

## [0.39.1](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.39.0...v0.39.1) (2026-07-12)


### Bug Fixes

* Add lprobe and align image user with harbor-next trivy-adapter ([#33](https://github.com/container-registry/harbor-scanner-trivy/issues/33)) ([78eb9d3](https://github.com/container-registry/harbor-scanner-trivy/commit/78eb9d380a1354527b323218f2c9c7f14f111560))
* **ci:** bump Go to 1.26.5 to resolve GO-2026-5856 ([#32](https://github.com/container-registry/harbor-scanner-trivy/issues/32)) ([344d2e4](https://github.com/container-registry/harbor-scanner-trivy/commit/344d2e46de76c5fcd8f054a50e34e12997f34391))


### Performance Improvements

* add benchmark tests for trivy and scan packages ([#12](https://github.com/container-registry/harbor-scanner-trivy/issues/12)) ([e053ae4](https://github.com/container-registry/harbor-scanner-trivy/commit/e053ae4c8e85d71aca02dd37315fd14891c3e55f))
* **redis:** gzip-compress stored scan job values ([#31](https://github.com/container-registry/harbor-scanner-trivy/issues/31)) ([df82d98](https://github.com/container-registry/harbor-scanner-trivy/commit/df82d9869cdf5836cdbe8c6649841fcd96446640))

## [0.39.0](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.38.1...v0.39.0) (2026-07-03)


### Features

* build Trivy from source and publish adapter and Trivy binaries ([#24](https://github.com/container-registry/harbor-scanner-trivy/issues/24)) ([0b3893e](https://github.com/container-registry/harbor-scanner-trivy/commit/0b3893e2f835ca9ed38bcf3cc76b6649bcd47bfb))

## [0.38.1](https://github.com/container-registry/harbor-scanner-trivy/compare/v0.38.0...v0.38.1) (2026-07-03)


### Bug Fixes

* validate layer media types and return structured scan errors ([4fd69a4](https://github.com/container-registry/harbor-scanner-trivy/commit/4fd69a409468695aeb9c9acc07962cc539f6b981))


### Code Refactoring

* rename Go module to github.com/container-registry/harbor-scanner-trivy ([#20](https://github.com/container-registry/harbor-scanner-trivy/issues/20)) ([3aecb90](https://github.com/container-registry/harbor-scanner-trivy/commit/3aecb90cdf0475bd9301cc9d80de996f2bd8b07a))
