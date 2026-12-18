## [2.0.2](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/2.0.1...2.0.2) (2026-12-18)


### Bug Fixes

* harden xml body validation (APIM-17121) ([#72](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/issues/72)) ([73d9978](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/73d9978fe385e0269e121706063a52ec70f409c8))

## [2.0.1](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/2.0.0...2.0.1) (2026-12-15)


### Bug Fixes

* detect xml content type by media type (APIM-16960) ([b767fa2](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/b767fa26362ec02c6443bb88b85c98eb1857a55b))

# [2.0.0](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.5.1...2.0.0) (2026-09-25)


* chore(deps)!: move to the gravitee orb 5 and parent 23 ([50bc566](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/50bc5662350488feae6b4dc558ec8139cb1109fd))


### BREAKING CHANGES

* the artifact is now compiled for Java 21, up from Java 11, and
requires a Java 21 runtime or later.

https://gravitee.atlassian.net/browse/BX-403

# [2.0.0](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.5.1...2.0.0) (2026-09-23)


* chore(deps)!: move to the gravitee orb 5 and parent 23 ([50bc566](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/50bc5662350488feae6b4dc558ec8139cb1109fd))


### BREAKING CHANGES

* the artifact is now compiled for Java 21, up from Java 11, and
requires a Java 21 runtime or later.

https://gravitee.atlassian.net/browse/BX-403

## [1.5.1](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.5.0...1.5.1) (2024-02-15)


### Bug Fixes

* update woodstox to 6.6.0 ([3ac68d5](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/3ac68d5898f74eab0d55e919543c31729fc6147f))

# [1.5.0](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.4.1...1.5.0) (2023-12-19)


### Features

* enable policy on REQUEST phase for message APIs ([a607f1a](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/a607f1ab723fe964b123f5c12ba22111895bac7f)), closes [gravitee-io/issues#9430](https://github.com/gravitee-io/issues/issues/9430)

## [1.4.1](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.4.0...1.4.1) (2023-07-20)


### Bug Fixes

* update policy description ([5744728](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/57447283ad555249fe10d86b4e83dc418b07069d))

# [1.4.0](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.3.3...1.4.0) (2023-07-07)


### Features

* add execution phase for proxy api ([9ac2731](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/9ac27310ac441b4604a7d21438a01333e6d47ddb))

## [1.3.3](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.3.2...1.3.3) (2023-06-23)


### Bug Fixes

* **xml:** Do not resolve external entities ([5f3f79f](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/5f3f79f3c0e3ea6fee0a5437a4f5388038df0805))

## [1.3.2](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.3.1...1.3.2) (2022-04-28)


### Bug Fixes

* stop propagating request to backend if not valid ([dc68115](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/dc68115c28ebebc033bf063a82fee6c0d92b0ad1))

## [1.2.2](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.2.1...1.2.2) (2022-03-28)

### Bug Fixes

* stop propagating request to backend if not valid ([dc68115](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/dc68115c28ebebc033bf063a82fee6c0d92b0ad1))

## [1.3.1](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.3.0...1.3.1) (2022-03-28)

### Bug Fixes

* stop propagating request to backend if not valid ([926e820](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/926e82068a9e244e525524fbe4f06f64b1c566be))

# [1.3.0](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/compare/1.2.1...1.3.0) (2022-01-21)


### Features

* **headers:** Internal rework and introduce HTTP Headers API ([013ab67](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/013ab6707489a819cd1886340394393e98531a1a)), closes [gravitee-io/issues#6772](https://github.com/gravitee-io/issues/issues/6772)
* **perf:** adapt policy for new classloader system ([0f24da8](https://github.com/gravitee-io/gravitee-policy-xml-threat-protection/commit/0f24da855269059d10a6047de32f8913b0da7f40)), closes [gravitee-io/issues#6758](https://github.com/gravitee-io/issues/issues/6758)
