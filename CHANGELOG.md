# Changelog

All notable changes to this project will be documented in this file.

## [4.10.7]

## [4.10.6]

### Added

- Added `wait_for_tcp_port` to wait until a TCP port accepts connections instead of relying on a daemon's startup log. ([wazuh/wazuh#39611](https://github.com/wazuh/wazuh/issues/39611))

### Fixed

- Fixed `query_wdb` not waiting for the wdb socket after the last wazuh-db restart, and restarting wazuh-db even when it was still alive and simply slow to create its socket. ([wazuh/wazuh#39611](https://github.com/wazuh/wazuh/issues/39611))
- Fixed `get_client_keys` callers racing authd's writer thread with a fixed sleep instead of polling for the entry. ([wazuh/wazuh#39611](https://github.com/wazuh/wazuh/issues/39611))
- Fixed `check_if_process_is_running` returning `False` for a running process when another process exits during the check. ([wazuh/wazuh#39611](https://github.com/wazuh/wazuh/issues/39611))

## [4.10.5]

## [4.10.4]

### Fixed

- Fixed certificate generation breaking on pyOpenSSL 26.x by migrating to the `cryptography` API. ([#688](https://github.com/wazuh/qa-integration-framework/pull/688))

## [4.10.3]

## [4.10.2]

## [4.10.1]

## [4.10.0]

### Added
- Added a script and dependencies to get the Python unit tests coverage. ([#254](https://github.com/wazuh/qa-integration-framework/pull/254))

## [4.9.2]

## [4.9.1]

## [4.9.0]

### Added
- Added `/manager/configuration` endpoint route constant. ([#63](https://github.com/wazuh/qa-integration-framework/pull/63))
- Added support for the `enrollment` integration tests. ([#123](https://github.com/wazuh/qa-integration-framework/pull/123))
- Added support for the `wazuh-logcollector` integration tests. ([#122](https://github.com/wazuh/qa-integration-framework/pull/122))
- Added patterns for inotify and max eps cases in the FIM integration tests. ([#119](https://github.com/wazuh/qa-integration-framework/pull/119))
- Added support for the `integratord` integration tests. ([#118](https://github.com/wazuh/qa-integration-framework/pull/118))
- Added support for `logtest` and `remoted` integration tests. ([#102](https://github.com/wazuh/qa-integration-framework/pull/102))
- Added AWS module related functions and data generation methods. ([#25](https://github.com/wazuh/qa-integration-framework/pull/25))

### Changed
- Updated the API script file name. ([#154](https://github.com/wazuh/qa-integration-framework/pull/154))

### Fixed
- Fixed bug in the service control function for Windows agents. ([#121](https://github.com/wazuh/qa-integration-framework/pull/121))
- Fixed bug in the RemotedSimulator udp connections mocker. ([#86](https://github.com/wazuh/qa-integration-framework/pull/86))
- Fixed agent_simulator response for active-response configuration commands. ([#139](https://github.com/wazuh/qa-integration-framework/pull/139))

## [4.8.2]

## [4.8.1]

## [4.8.0]

### Added
- Added the `/manager/configuration` endpoint route constant. ([#131](https://github.com/wazuh/qa-integration-framework/pull/131))

### Changed
- Updated name of the `vulnerability-detection` configuration block in the `all_disabled_ossec.conf` file. ([#51](https://github.com/wazuh/qa-integration-framework/pull/51))
- Updated the `wazuh-db_template.json` to remove vulnerability detector fields. ([#89](https://github.com/wazuh/qa-integration-framework/pull/89))

## [4.7.5]

## [4.7.4]

## [4.7.3]

## [4.7.2]

## [4.7.1]
