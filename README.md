# Github workflows to build and test ESP firmware

Repo with workflows build and test ESP firmware images:
* `standard.yml`: Standard ESP firmware images (without Secure Boot)
* `secure_bootloader.yml`: Signed Bootloaders for Secure Boot
* `secure_app.yml`: Secure firmware images (referencing a signed bootloader)
* `release.yml`: Releases what the other workflows built in the same workflow run (see [Several builds in one workflow](#several-builds-in-one-workflow))

Beside the firmware package, the workflows also create a license archive containing
* SPDX SBOM (Software Bill of Materials) in SPDX format
* All 3rd party licenses
* Notices File

## Repo requirements
In the repo using this actions you must have

* `devcontainer/devcontainer.json` - The action extracts the build container out of it. The image must be one of `ci4rail/esp-idf*` with esp-idf version >= 5.4.
  
* `fw-package.env`- The action extracts the project name out of it. Not required for secure bootloader builds.

To create correct SBOM, you should have sbom.yml manifests in the top level and in each component folder.

If the repo has a `CHANGELOG.md` in its top level, the release in the public repo (`public-release-repo`) commits it to
the default branch of the public repo and attaches it to the release.

### Dependency-Track (secure app only)

With `publish-sbom: true`, `secure_app.yml` builds a CycloneDX SBOM (`sbom.cdx.json` in the `build_output` artifact)
on every run. On tags, after a successful release, it uploads the SBOM to Dependency-Track (project name from
`fw-package.env`, version = tag), copies the audit decisions of the previous version and applies the VEX statements
in the SBOM (`actions/dependency_track`). Requirements:

* repo or org variable `DEPENDENCY_TRACK_URL`
* secret passed as `dependency-track-api-key`

### Repo Environments

For secure workflows, you must have the following environments configured in your repo:

* production
* staging

In both environments, you must have the following vars (not secrets) configured:
  * `FIRMWARE_SIGNING_AZURE_APP_ID`
  * `FIRMWARE_SIGNING_AZURE_KEY_ID` - for secure app builds
  * `FIRMWARE_SIGNING_AZURE_KEY_IDS` - for secure bootloader builds


## External services required

* Self-hosted github runner with dind, tags [self-hosted, linux, x64]
* Ci4Rail test stations with an MQTT broker that the self-hosted runner reaches (if tests are not skipped)
* Azure key vault(s) for secure bootloader and app signing

## Logic

This action can be used in push-tag and pull-request workflows. 

### Behavior in PR request workflows
```
build firmware
  V
sign firmware package for production and staging (if secure)
  V
create firmware package
  V
test on all test setups in parallel (if configured)
```

### Behavior in push-tag workflows

same as above, plus
```
  V
create github release in current repo
  V
create github release in public repo (if configured)
```


## Hardware tests

`test-setups` of `secure_app.yml` and `standard.yml` is a JSON list. Each entry runs as its own job, in parallel:

| key | meaning |
|---|---|
| `name` | unique name of the test setup |
| `broker` | `IP:Port` of the test station's MQTT broker |
| `master-topic` | the request is published to `<master-topic>/request` |
| `environment` | newline-delimited `KEY=VALUE` entries (`\n` in JSON), optional. Set while `make pytest-bundle` runs, and stored as `test-environment.env` in the bundle |

`secure_app.yml` tests the staging image. `make pytest-bundle` of the repo must create `pytest-bundle.zip`, with
`test-script.sh` at its root. The [test scheduler](https://github.com/ci4rail/test-scheduler) of the test station runs it.

* `teststation-request-timeout`: how long to wait for a busy test station, in seconds (default 1 h)
* `test-timeout-minutes`: time limit of the test job, including that wait (default 6 h)
* `test-runner-label`: label of the runners for the test jobs. A test job occupies its runner while it waits for the test
  station, and setups are only tested in parallel if there are enough runners. Register these runners with
  `--no-default-labels --labels <label>`, otherwise they also take build jobs. They need Docker, as the build runners do
* `tests-required: false`: a failed test is only reported. It neither fails the workflow nor prevents the release

## Several builds in one workflow

To release only when several builds and their tests have passed, call the build workflows with `release: false` and
different `artifact-prefix`es, then `release.yml`:

```yaml
jobs:
  secure:
    uses: ci4rail/fw_esp-action/.github/workflows/secure_app.yml@v14
    with:
      release: false
      artifact-prefix: "secure-"
      # ...
  nonsecure:
    uses: ci4rail/fw_esp-action/.github/workflows/standard.yml@v14
    with:
      release: false
      artifact-prefix: "nonsecure-"
      # ...
  release:
    needs: [secure, nonsecure]
    uses: ci4rail/fw_esp-action/.github/workflows/release.yml@v14
    with:
      public-release-repo: ""
    secrets:
      access-token: ${{ secrets.FW_CI_TOKEN }}
```

The file names of the release assets must differ between the builds. `licensing.tar.gz` always has the same name, so
only one build may generate it. `publish-sbom` publishes nothing with `release: false`.

## Changes from v13

* `test-setups` replaces `teststation-broker`, `teststation-master-topic` and `test-environment`. Without it, there are
  no hardware tests.
* `teststation-request-timeout` works. v13 always waited 1 h.
* Several builds and hardware tests can run in one workflow run, also on the same runner host.

## Usage

### Secure Bootloader example

```yaml
name: CI
on:
  push:
    tags:
      - "[0-9]+.[0-9]+.[0-9]+*"
  pull_request:
    branches:
      - main

jobs:
  ci:
    uses: ci4rail/fw_esp-action/.github/workflows/secure_bootloader.yml@v14
    with:
      firmware_signing_azure_subscription_id: ${{ vars.FIRMWARE_SIGNING_AZURE_SUBSCRIPTION_ID }}
      firmware_signing_azure_tenant_id: ${{ vars.FIRMWARE_SIGNING_AZURE_TENANT_ID }}
```

### Secure App example

```yaml
name: CI
on:
  push:
    tags:
      - "[0-9]+.[0-9]+.[0-9]+*"
  pull_request:
    branches:
      - main

jobs:
  ci:
    uses: ci4rail/fw_esp-action/.github/workflows/secure_app.yml@v14
    with:
      firmware_signing_azure_subscription_id: ${{ vars.FIRMWARE_SIGNING_AZURE_SUBSCRIPTION_ID }}
      firmware_signing_azure_tenant_id: ${{ vars.FIRMWARE_SIGNING_AZURE_TENANT_ID }}
      test-setups: |
        [{"name": "sio06", "broker": "lizard-rpi:1883", "master-topic": "teststation-sio06",
          "environment": "DUT_FIRMWARE_BUILD_DIR=build-secure"}]
      target-commitish: "main"
      bootloader-repo: "ci4rail/fw_esp_sio06_01_bootloader"
      bootloader-release-tag: "1.0.0"
      license-contact: "info@ci4rail.com"
      company: "Ci4rail GmbH"
      public-release-repo: "ci4rail/fw_sio06_01_default_releases"
      publish-sbom: true
    secrets:
      access-token: ${{ secrets.FW_CI_TOKEN }}
      dependency-track-api-key: ${{ secrets.DEPENDENCY_TRACK_API_KEY }}
```

### Standard App example

```yaml
name: CI
on:
  push:
    # Sequence of patterns matched against refs/tags
    tags:
      - '[0-9]+\.[0-9]+\.[0-9]+*'
  pull_request:
    branches:
      - main

jobs:
  ci:
    uses: ci4rail/fw_esp-action/.github/workflows/standard.yml@v14
    with:
      target-commitish: ""
      license-contact: "info@ci4rail.com"
      company: "Ci4rail GmbH"
      public-release-repo: ""
      generate-licensing-info: false
    secrets:
      access-token: ${{ secrets.FW_CI_TOKEN }}
