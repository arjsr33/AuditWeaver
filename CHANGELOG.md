# Changelog

## 0.0.3

Updated the development lockfile to `tedious` 20.6.0 and `semver` 7.8.6 to address [GHSA-2mw9-3rwf-qwcg](https://github.com/advisories/GHSA-2mw9-3rwf-qwcg) and [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6). The runtime and public API are unchanged. Applications that install their own database drivers or frameworks should check their own lockfiles.

## 0.0.2

The npm README now links directly to the [developer guide](https://github.com/arjsr33/AuditWeaver/blob/main/docs/GUIDE.md). The package includes installation, database and framework recipes, and the API and operations reference.

## 0.0.1

First release of the server-side audit logging library. Includes tenant-bound event capture, configurable privacy policies, signed events, five database transports, PostgreSQL transactional delivery, HTTP framework hooks and verified exports. The [integration matrix](docs/INTEGRATIONS.md) lists the supported source operations and their limits.
