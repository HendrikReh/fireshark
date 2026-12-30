# Developer Guide

[Open the current guide](../development/contributing.md) or follow a section link below. [All documentation](../README.md)

## [Table of Contents](../development/contributing.md#table-of-contents)

## [1. Getting Started](../development/contributing.md#1-getting-started)

- <a name="prerequisites"></a>[Prerequisites](../development/contributing.md#prerequisites)
- <a name="clone-and-build"></a>[Clone and build](../development/contributing.md#clone-and-build)
- <a name="run-the-full-gate"></a>[Run the full gate](../development/contributing.md#run-the-full-gate)
- <a name="first-run"></a>[First run](../development/contributing.md#first-run)
- <a name="available-just-recipes"></a>[Available just recipes](../development/contributing.md#available-just-recipes)

## [2. Code Conventions](../development/contributing.md#2-code-conventions)

- <a name="rust-edition-and-tooling"></a>[Rust edition and tooling](../development/contributing.md#rust-edition-and-tooling)
- <a name="error-handling"></a>[Error handling](../development/contributing.md#error-handling)
- <a name="naming"></a>[Naming](../development/contributing.md#naming)
- <a name="testing"></a>[Testing](../development/contributing.md#testing)

## [3. Project Structure](../development/contributing.md#3-project-structure)

- <a name="workspace-layout"></a>[Workspace layout](../development/contributing.md#workspace-layout)
- <a name="crate-dependency-graph"></a>[Crate dependency graph](../development/contributing.md#crate-dependency-graph)
- <a name="what-lives-where"></a>[What lives where](../development/contributing.md#what-lives-where)

## [4. How to Add a New Protocol Dissector](../development/contributing.md#4-how-to-add-a-new-protocol-dissector)

- <a name="step-1-add-the-layer-type-to-fireshark-core"></a>[Step 1: Add the layer type to `fireshark-core`](../development/contributing.md#step-1-add-the-layer-type-to-fireshark-core)
- <a name="step-2-create-the-dissector-module"></a>[Step 2: Create the dissector module](../development/contributing.md#step-2-create-the-dissector-module)
- <a name="step-3-wire-it-into-the-decode-pipeline"></a>[Step 3: Wire it into the decode pipeline](../development/contributing.md#step-3-wire-it-into-the-decode-pipeline)
- <a name="step-4-create-test-fixtures"></a>[Step 4: Create test fixtures](../development/contributing.md#step-4-create-test-fixtures)
- <a name="step-5-add-unit-tests"></a>[Step 5: Add unit tests](../development/contributing.md#step-5-add-unit-tests)
- <a name="step-6-update-the-summary-module"></a>[Step 6: Update the summary module](../development/contributing.md#step-6-update-the-summary-module)
- <a name="step-7-update-cli-detail-rendering"></a>[Step 7: Update CLI detail rendering](../development/contributing.md#step-7-update-cli-detail-rendering)
- <a name="step-8-add-a-color-for-the-protocol"></a>[Step 8: Add a color for the protocol](../development/contributing.md#step-8-add-a-color-for-the-protocol)
- <a name="step-9-update-the-mcp-model"></a>[Step 9: Update the MCP model](../development/contributing.md#step-9-update-the-mcp-model)
- <a name="step-10-update-the-filter-field-registry"></a>[Step 10: Update the filter field registry](../development/contributing.md#step-10-update-the-filter-field-registry)
- <a name="step-11-run-the-gate"></a>[Step 11: Run the gate](../development/contributing.md#step-11-run-the-gate)

## [5. Native Dissector vs tshark: When to Use Which](../development/contributing.md#5-native-dissector-vs-tshark-when-to-use-which)

- <a name="add-a-native-dissector-when"></a>[Add a native dissector when:](../development/contributing.md#add-a-native-dissector-when)
- <a name="rely-on-tshark-when"></a>[Rely on tshark when:](../development/contributing.md#rely-on-tshark-when)
- <a name="the-backendcapture-abstraction"></a>[The BackendCapture abstraction](../development/contributing.md#the-backendcapture-abstraction)

## [6. How to Add a New Filter Field](../development/contributing.md#6-how-to-add-a-new-filter-field)

- <a name="adding-a-field-to-an-existing-protocol"></a>[Adding a field to an existing protocol](../development/contributing.md#adding-a-field-to-an-existing-protocol)
- <a name="string-typed-fields"></a>[String-typed fields](../development/contributing.md#string-typed-fields)
- <a name="adding-a-new-protocol-to-the-filter-system"></a>[Adding a new protocol to the filter system](../development/contributing.md#adding-a-new-protocol-to-the-filter-system)

## [7. How to Add a New CLI Command](../development/contributing.md#7-how-to-add-a-new-cli-command)

- <a name="step-1-add-the-subcommand-variant"></a>[Step 1: Add the subcommand variant](../development/contributing.md#step-1-add-the-subcommand-variant)
- <a name="step-2-create-the-implementation-module"></a>[Step 2: Create the implementation module](../development/contributing.md#step-2-create-the-implementation-module)
- <a name="step-3-wire-it-up-in-main"></a>[Step 3: Wire it up in main](../development/contributing.md#step-3-wire-it-up-in-main)
- <a name="step-4-add-an-integration-test"></a>[Step 4: Add an integration test](../development/contributing.md#step-4-add-an-integration-test)
- <a name="json-output---json-flag"></a>[JSON Output (`--json` Flag)](../development/contributing.md#json-output---json-flag)

## [8. Testing Guide](../development/contributing.md#8-testing-guide)

- <a name="unit-tests"></a>[Unit tests](../development/contributing.md#unit-tests)
- <a name="integration-tests"></a>[Integration tests](../development/contributing.md#integration-tests)
- <a name="creating-fixture-files"></a>[Creating fixture files](../development/contributing.md#creating-fixture-files)
- <a name="fuzz-testing"></a>[Fuzz testing](../development/contributing.md#fuzz-testing)
- <a name="the-just-check-workflow"></a>[The `just check` workflow](../development/contributing.md#the-just-check-workflow)

## [9. Common Patterns](../development/contributing.md#9-common-patterns)

- <a name="the-layer--decode--summary-pattern"></a>[The Layer / decode / summary pattern](../development/contributing.md#the-layer--decode--summary-pattern)
- <a name="the-networkpayload-pattern"></a>[The NetworkPayload pattern](../development/contributing.md#the-networkpayload-pattern)
- <a name="the-frame-builder-pattern"></a>[The Frame builder pattern](../development/contributing.md#the-frame-builder-pattern)
- <a name="the-pipeline-iterator-pattern"></a>[The Pipeline iterator pattern](../development/contributing.md#the-pipeline-iterator-pattern)
- <a name="the-trackingpipeline--streamtracker-pattern"></a>[The TrackingPipeline / StreamTracker pattern](../development/contributing.md#the-trackingpipeline--streamtracker-pattern)
- <a name="the-color--protocol_color-pattern"></a>[The color / protocol_color pattern](../development/contributing.md#the-color--protocol_color-pattern)
- <a name="the-subprocess-io-pattern"></a>[The subprocess I/O pattern](../development/contributing.md#the-subprocess-io-pattern)
- <a name="the-filter-evaluate-pattern"></a>[The filter evaluate pattern](../development/contributing.md#the-filter-evaluate-pattern)
- <a name="the-layerspan--hex-dump-pattern"></a>[The LayerSpan / hex dump pattern](../development/contributing.md#the-layerspan--hex-dump-pattern)
