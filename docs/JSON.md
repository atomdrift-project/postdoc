# What postdoc sends

postdoc sends scan's result, not one of its own. `postdoc worker` posts it
to hopper's `/v1/work/result`, and `postdoc serve` answers `/v1/analyze?full=1`
with it. It is the version 8 body specified in scan's `JSON_PLAN.md` and
summarized in scan's `docs/JSON.md`: JSON lines (`application/x-ndjson`,
zstd-compressed on the way to hopper), a header, one line per file, then one
line per report.

This page covers only what postdoc adds to that body. Everything else is
scan's, built by scan's upload document, and postdoc writes no field outside
what is listed here.

## The header

```json
{"v":8,"scan":{"engine":"3.0.0","ruleset":"76e61","level":25,"worker":"nuc","at":"2026-11-12T15:00:00Z","ms":4120},"files":3}
```

| Field | Worker post | `?full=1` |
| --- | --- | --- |
| `scan.worker` | the worker's `--name`; hopper refuses a body without one | absent |
| `scan.ms` | how long the analysis took, in milliseconds | absent |

## The drift jurors

When fletch finds a predecessor for a claimed package release, scan records
drift on the artifact's first file line. Hopper keeps its stored drift
opinions during an ordinary renewal that omits them all, and a new comparison
replaces the whole set.

```json
"drift_traits":{"class":"hostile","fires_at":25,"base":"9e1c…","patch":"f3a9…","engine":"3.4.2","trait_id":"objectives/…::gains-hook"},
"drift_heuristic":{"class":"hostile","fires_at":25,"base":"9e1c…","patch":"f3a9…","engine":"3.4.2"},
"drift_llm":{"class":"suspicious","fires_at":550,"base":"9e1c…","patch":"f3a9…","corroborated":false,"reason":"Adds a new install step"}
"drift_ml":{"class":"benign","fires_at":-1,"base":"9e1c…","patch":"f3a9…","engine":"3.4.2","prob":0.02,"model":"v28.23"}
```

| Field | Juror | Meaning |
| --- | --- | --- |
| `class` | all | `benign`, `suspicious` or `hostile` on scan's scale |
| `base` | all | SHA-256 of the baseline artifact |
| `patch` | all | SHA-256 of the rendered patch |
| `fires_at` | all | placement of the juror's opinion on scan's level grid |
| `engine` | `drift_traits`, `drift_heuristic`, `drift_ml` | scan version |
| `trait_id`, `path`, `reason` | `drift_traits`, `drift_heuristic` | strongest evidence, when not benign |
| `corroborated`, `reason` | `drift_llm` | whether the cited evidence was verified, and the model's summary |
| `prob`, `model` | `drift_ml` | the file model's score for the changed content alone, and its version |

Each object fits hopper's 900-byte limit. The artifact's `verdict` blends
these votes with scan's own (scan's `docs/grading.md`), and `verdict.by` can name
any of them. Member lines carry scan's ordinary analysis.

## Other scanners

`postdoc worker` and `postdoc serve` can run ClamAV (through clamd),
malcontent and GuardDog on every artifact they analyze, and send what each
said on the artifact's line under `scanners`, keyed by name (scan's
`JSON_PLAN.md`, "Other scanners"). A scanner never moves the verdict, and
hopper keeps each one's finding as its own verdict row.

Each scanner is found when postdoc starts (clamd's socket from its
`clamd.conf`, `mal` and `guarddog` on `PATH`) and checked: clamd must answer,
`mal` must give its version, and GuardDog must scan an empty npm package,
which proves the sandbox it insists on works. postdoc refuses to start
without a scanner it was asked for, and says which and why. `--scanners`
(`POSTDOC_SCANNERS`) picks which run — `none` by default, or any of
`clamav,malcontent,guarddog` — and `--clamav`, `--malcontent` and `--guarddog` name
where one is when discovery will not find it. `make scanners`, and a deploy
with `SCANNERS=` naming some, install them.

```json
"scanners":{
  "clamav":{"class":"hostile","signature":"Eicar-Test-Signature","engine":"1.5.4","db":"28044"},
  "malcontent":{"class":"hostile","risk":"critical","files":1,"behaviors":["3P/elastic/multi_eicar"],"engine":"1.28.1","ruleset":"1.28.1"},
  "guarddog":{"class":"suspicious","risk":5.5,"label":"suspicious","threats":["shady-links"],"engine":"3.0.1","ruleset":"3.0.1"}}
```

| Scanner | `class` | Its own fields |
| --- | --- | --- |
| `clamav` | `hostile` for a malware signature, `suspicious` for ClamAV's hedges (`PUA.*`, `Heuristics.*`) and grayware categories (`Adware`, `Packed`, `Tool`, `Joke`), `benign` for none | `signature`; `engine` and `db`, from clamd's `VERSION` at scan time |
| `malcontent` | its worst file's risk: `critical` is hostile, `high` suspicious, anything lower benign | `risk`, how many `files` reached it, and up to five `behaviors` at that risk; `engine`, and `ruleset` (the same version: its rules ship inside it) |
| `guarddog` | its risk score (0–10): 7 and up hostile, 5 and up suspicious, else benign | `risk`, GuardDog's `label` for it, and up to five `threats` (the threat rules that fired); `engine` and `ruleset` as for malcontent |

ClamAV runs only on file types where its signature database has meaningful
coverage: native executables (`pe`, `ne`, `elf`, `macho`), Office/PDF/CHM
documents (`ole_doc`, `ooxml`, `rtf`, `pdf`, `chm`), and binary installers and
packages (`msi`, `cab`, `dmg`, `pkg_macos`, `iso`, `apk_android`, `deb`, `rpm`,
`nupkg`, `lnk`). Direct covered files run in parallel with native analysis. For
archives and source packages (`npm`, `whl`, `zip`, `tar.gz`, etc.), the archive
itself is never sent to clamd: only matching embedded members (such as a PE or
ELF inside an npm tarball) are extracted and streamed to clamd, recording
`member` on hits. Pure source code, scripts, configs, media, and source-only
packages are skipped without contacting clamd.

GuardDog reads only the packages it knows: npm packages, Python wheels,
sdists and eggs, Go modules and Ruby gems. For anything else it does not run
and sends nothing. It reads an unpacked tree, so the package is unpacked into
a temporary directory first (at most 20,000 entries and 512 MiB, links and
anything that would leave the directory skipped), and without `--metadata`
only its source rules run, offline. A clean score from rules that failed is
sent as an error, not as benign.

A scanner that ran always reports; one that did not run is left out, which
hopper reads as no statement, so a host without clamd (or `atomscan
--hopper`) never erases ClamAV's finding. One that failed sends `outcome`
and `error` instead of a class, which leaves its last finding standing: `timeout` (clamd
silent for 300 s, malcontent or GuardDog over 600 s), `unsupported` (over clamd's
`StreamMaxLength`, or a ClamAV scan limit reached), or `error`.

ClamAV is streamed the bytes (`INSTREAM`), so clamd needs no access to the
worker's files. malcontent reads a path, so a sample held in memory is written
to a temporary directory under its own name first; it runs with one job,
since the worker already runs one analysis per slot.

## Failures

A failed analysis has no version 8 form hopper can classify yet, so the
worker posts it as version 7's error object (`application/json`):

```json
{"sha256":"ab12…","worker":"nuc","error":"analysis exceeded its deadline","duration_ms":0}
```

Hopper reads `error` to decide whether the file is missing, timed out,
unsupported or failed.
