# Fireshark Testing Guide

[Open the current guide](../development/testing.md) or follow a section link below. [All documentation](../README.md)

## [Table of Contents](../development/testing.md#table-of-contents)

## [Test Architecture](../development/testing.md#test-architecture)

- <a name="unit-tests-inline"></a>[Unit Tests (Inline)](../development/testing.md#unit-tests-inline)
- <a name="integration-tests-separate-files"></a>[Integration Tests (Separate Files)](../development/testing.md#integration-tests-separate-files)
- <a name="fixture-based-testing"></a>[Fixture-Based Testing](../development/testing.md#fixture-based-testing)

## [Running Tests](../development/testing.md#running-tests)

- <a name="full-test-suite"></a>[Full Test Suite](../development/testing.md#full-test-suite)
- <a name="single-crate"></a>[Single Crate](../development/testing.md#single-crate)
- <a name="single-test-by-name"></a>[Single Test by Name](../development/testing.md#single-test-by-name)
- <a name="full-ci-gate"></a>[Full CI Gate](../development/testing.md#full-ci-gate)

## [Fixture Files](../development/testing.md#fixture-files)

- <a name="fixturesbytes----protocol-binary-fixtures"></a>[`fixtures/bytes/` -- Protocol Binary Fixtures](../development/testing.md#fixturesbytes----protocol-binary-fixtures)
- <a name="fixturessmoke----capture-files"></a>[`fixtures/smoke/` -- Capture Files](../development/testing.md#fixturessmoke----capture-files)

## [Writing a New Test](../development/testing.md#writing-a-new-test)

- <a name="dissector-test-pattern"></a>[Dissector Test Pattern](../development/testing.md#dissector-test-pattern)
- <a name="file-reader-test-pattern"></a>[File Reader Test Pattern](../development/testing.md#file-reader-test-pattern)
- <a name="cli-test-pattern"></a>[CLI Test Pattern](../development/testing.md#cli-test-pattern)
- <a name="error-case-test-pattern"></a>[Error Case Test Pattern](../development/testing.md#error-case-test-pattern)

## [Fuzz Testing](../development/testing.md#fuzz-testing)

## [Test Coverage by Crate](../development/testing.md#test-coverage-by-crate)

- <a name="fireshark-core"></a>[fireshark-core](../development/testing.md#fireshark-core)
- <a name="fireshark-dissectors"></a>[fireshark-dissectors](../development/testing.md#fireshark-dissectors)
- <a name="fireshark-file"></a>[fireshark-file](../development/testing.md#fireshark-file)
- <a name="fireshark-filter"></a>[fireshark-filter](../development/testing.md#fireshark-filter)
- <a name="fireshark-cli"></a>[fireshark-cli](../development/testing.md#fireshark-cli)
- <a name="fireshark-mcp"></a>[fireshark-mcp](../development/testing.md#fireshark-mcp)
- <a name="fireshark-backend"></a>[fireshark-backend](../development/testing.md#fireshark-backend)
- <a name="fireshark-tshark"></a>[fireshark-tshark](../development/testing.md#fireshark-tshark)
- <a name="fireshark-monitor-and-fireshark-collector"></a>[fireshark-monitor and fireshark-collector](../development/testing.md#fireshark-monitor-and-fireshark-collector)

## [Current Metrics](../development/testing.md#current-metrics)
