# postdoc

postdoc is the analysis daemon of the Atomdrift fleet. It runs each software
artifact through several scanning engines and reports one verdict, with
what each engine said. It runs on Linux, FreeBSD, macOS and Windows.

## Why

[scan](https://github.com/atomdrift-project/scan) is one engine. Its daemons,
`atomscan worker` and `atomscan serve`, can report only what scan thinks.
postdoc replaces both, so that several engines can judge the same artifact:

| Engine                       | Question                                   |
| ---------------------------- | ------------------------------------------ |
| scan                         | Is this file malicious?                    |
| isomer                       | What did this release add to the last one? |
| ClamAV, malcontent, GuardDog | What do other scanners say? Optional.      |

postdoc adds no opinion of its own. The verdict is the worse of scan's and
isomer's, and names the engine that decided it. The other scanners are
reported beside the verdict and never change it.

## Modes

- `postdoc worker` takes jobs from hopper, the fleet's queue and sample
  store, and posts results back. It listens on no port.
- `postdoc serve` answers analysis requests over HTTP on 127.0.0.1:49999.

## Deploy

Run make on the target host as yourself. The scripts call doas or sudo.

    make deploy-worker HOPPER=https://hopper.example LLM=http://llm.example/v1
    make deploy-server HOPPER=none LLM= FEED=oss    # no queue, no LLM

`HOPPER` and `LLM` default to Atomdrift's own hosts; name yours. A deploy
builds postdoc, installs upx, innoextract and 7z, and starts a supervised
service. Except on macOS it first stops atomscan's services. Credentials
come from files in `~/.tok/`: `hopper` (queue), `scan` (API token, servers
only), `rules` (rule feed, unless `FEED=oss`) and `llm` (unless `LLM=`).

## Security

- Samples are unpacked and parsed, not executed.
- Both modes fetch the packages and URLs that a sample names.
- Sample content is sent to the LLM endpoints unless `LLM=` is set.
- `serve` requires a bearer token and has no TLS. Put TLS in front of it.
- On Linux the service runs unprivileged in a systemd sandbox.

More in [docs/](docs/): DEPLOY, SERVER_API, WORKERS, JSON. License: Apache-2.0.
