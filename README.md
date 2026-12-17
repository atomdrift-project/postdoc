# postdoc

postdoc runs the Atomdrift analysis engines over software artifacts. It
reports one verdict per artifact, and what each engine said. It replaces
`atomscan worker` and `atomscan serve`.

- `postdoc worker` claims jobs from hopper and posts results. No listener.
- `postdoc serve` answers the `/v1` HTTP API on 127.0.0.1:49999.

## Why

- A release that looks clean alone can still have added something. When
  hopper holds an earlier release, isomer judges the difference.
- postdoc holds no thresholds, rules or prompts. The verdict is the worse
  of scan's and isomer's, and names the engine that decided it.
- One binary and one set of defaults: Linux, FreeBSD, macOS, Windows.

## Before you deploy

- Analysis is static. Samples are unpacked and parsed, not executed.
- Both daemons fetch the packages and URLs that a sample names.
- Sample content goes to the LLM endpoints. `LLM=` turns that off.
- `serve` has no TLS. Every route but `/_/health` requires a bearer token.
- Except on macOS, a deploy stops and disables atomscan services.
- On Linux the service runs as user `postdoc` under systemd: no
  capabilities, a system call filter, a read-only system, a memory limit.

## Deploy

Put one credential per file in `~/.tok/`. The deploy installs each for the
service account, mode 0600 on Unix. None appears in argv or environment.

| File     | Holds                       | Needed               |
| -------- | --------------------------- | -------------------- |
| `hopper` | hopper token                | unless `HOPPER=none` |
| `scan`   | API bearer token, 16+ bytes | by a server          |
| `rules`  | rule feed token             | unless `FEED=oss`    |
| `llm`    | LLM endpoint key            | unless `LLM=`        |

Run as yourself; the scripts call doas or sudo. `HOPPER` and `LLM` default
to Atomdrift's hosts, so name your own:

    make deploy-worker HOPPER=https://hopper.example LLM=http://llm.example/v1
    make deploy-server HOPPER=none LLM= FEED=oss    # stands alone
    make rollout DRY_RUN=1                          # plan a fleet redeploy

A deploy pulls, builds, installs upx, innoextract and 7z, and starts the
service. `BIND=` and `ALLOW_CIDR=` expose a server; put TLS in front of it.

See [docs/](docs/): DEPLOY, SERVER_API, WORKERS, DESIGN. License: Apache-2.0.
