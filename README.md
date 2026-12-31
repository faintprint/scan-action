# Faintprint scan for GitHub Actions

**This step needs a Faintprint subscription:**
[faintprint.com/price/](https://faintprint.com/price/?from=github#plans). Without one it
stops at the install.

Faintprint reads the tool lists of the MCP servers you name and rates each
server twice: **signs of an attack** (is it trying to trick your AI?) and
**what it can do** (files, shell, network, secrets). Every finding quotes
the server's own sentence. It never starts a server and never calls a
tool, and a scan sends nothing to us.

This step installs Faintprint with your deploy token, scans what you name,
keeps the reports as an artefact, and passes or fails the job by the
result. With `upload-sarif: true` the findings also appear in the Security
tab; on a private repository that needs GitHub Code Security.

This repository holds only the wrapper, under the MIT licence. Faintprint
itself is distributed privately: your subscription comes with two deploy
tokens (a name and a secret each), one for people and one for pipelines.
Use the pipeline one here.

## Use

Store the deploy token as two repository or organisation secrets,
`FAINTPRINT_USER` and `FAINTPRINT_TOKEN` (Settings → Secrets and variables
→ Actions). Then:

```yaml
name: faintprint
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: faintprint/scan-action@v1
        with:
          scan: |
            .vscode/mcp.json
            servers/notes-tools.json
          deploy-user: ${{ secrets.FAINTPRINT_USER }}
          deploy-token: ${{ secrets.FAINTPRINT_TOKEN }}
```

For a build check that changes only when you decide, pin the step to a
commit instead of `v1`: `faintprint/scan-action@<full commit> # v1.10.0`.
Dependabot can propose new pins.

## Inputs

| input | what it does | default |
|---|---|---|
| `scan` | what to scan, one per line: a saved tool list, a web address, or an MCP client config file in the repository | required |
| `tools` | saved tool lists for local servers named in a config file, one `NAME=FILE` per line (local servers are never started) | none |
| `fail-on` | the "Signs of an attack" level that fails the job: `minor`, `suspicious`, `likely-attack` or `never` | `suspicious` |
| `review` | run the AI review of borderline passages, on your own Anthropic key | `false` |
| `max-cost` | the most one run's AI review may cost, in US dollars; a review estimated above it does not start | `1.00` |
| `allow-unfinished` | let a "not finished" result pass, with a warning | `false` |
| `version` | the Faintprint version to install | `0.12.0` |
| `reports` | the report folder, and the name of the artefact it is kept as | `faintprint-reports` |
| `upload-sarif` | upload the findings to GitHub code scanning, the Security tab (see below) | `false` |
| `sarif-category` | the code scanning category of the upload; two Faintprint steps in one job, or a matrix, need one each | `faintprint-<job id>` |
| `update-list` | download the public list of reported malicious packages before the scan (see "What it downloads") | `true` |
| `read-packages` | read each local server's npm package from npm, as text, and rate what its new version adds (see "What it downloads"); needs Faintprint 0.11.0 or later | `false` |
| `deploy-user` | your deploy token's name: pass `${{ secrets.FAINTPRINT_USER }}` | required |
| `deploy-token` | your deploy token's secret: pass `${{ secrets.FAINTPRINT_TOKEN }}` | required |
| `anthropic-api-key` | your Anthropic API key, used only when `review` is `true` | none |

Outputs: `exit-code` (Faintprint's exit code) and `reports` (the folder).

## The result

The job ends with Faintprint's own exit code, and one line that says why:

| code | job | meaning |
|---|---|---|
| 0 | passes | every server checked, none at or above `fail-on` |
| 1 | fails | at least one server shows signs of an attack at or above `fail-on` |
| 2 | fails | could not run: a wrong input, an unreadable file, or nothing to scan |
| 3 | fails | not finished: an AI review not run, a server not reachable, or a local server without its saved tool list |

A borderline passage is only settled by the AI review, so without it a
server that has one ends "not finished". Turn on `review`, or set
`allow-unfinished: true` to let such a run pass with a warning.

The reports (one page and one JSON file per server, `index.html`,
`summary.json` and `faintprint.sarif`) are kept as an artefact on the run's
summary page, also when the job fails. **On a public repository anyone can
download them.**

## GitHub's Security tab

With `upload-sarif: true` the step uploads `faintprint.sarif` to GitHub
code scanning, and each finding becomes an alert in the repository's
Security tab:

- each sign of an attack, at GitHub's critical (Likely attack), high
  (Suspicious) or medium (Minor) severity;
- a note for each borderline passage the AI review did not read, or read
  and could not decide on.

Each alert points at the line that holds the passage, in a saved tool list
in the repository, or at the server's entry in a config file. The same
finding stays the same alert from run to run, until it is fixed.

The upload needs the workflow permission `security-events: write`, which a
step cannot give itself:

```yaml
permissions:
  contents: read
  actions: read            # private repositories only
  security-events: write
```

Code scanning is free on public repositories. On a private repository it
needs GitHub Code Security on your organisation; without it the upload is
refused and the job fails with one plain line. The upload runs also when the
scan failed, which is when the alerts matter. `faintprint.sarif` is in the
reports either way, for any other tool that reads SARIF.

## The AI review

The review sends the borderline passages it reads, which are the servers'
own text, to Anthropic under your key; nothing from your config files. In a
pipeline it runs without asking, and only when its estimated price is
within `max-cost`:

```yaml
      - uses: faintprint/scan-action@v1
        with:
          scan: .vscode/mcp.json
          review: true
          max-cost: "0.50"
          deploy-user: ${{ secrets.FAINTPRINT_USER }}
          deploy-token: ${{ secrets.FAINTPRINT_TOKEN }}
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

## How it handles your secrets

- The deploy token goes to the install command only, in the password part
  of the index address, which pip prints as `****`; GitHub also blanks any
  secret value it sees in a log.
- The Anthropic key goes to the key check at the start of the job and to
  the scan, and only when `review` is on. The key check is one free token
  count that sends the key and one fixed word, never a server's text; a
  refused key is said before anything is installed.
- Inputs reach the step's script through environment variables, never as
  text pasted into a command.
- A pull request from a fork gets no secrets, so the step stops there with
  one plain line. Do not work round this with the `pull_request_target`
  trigger: it would run a stranger's changes with your secrets.

## What it installs

Faintprint at the `version` you choose, from the private index, into its
own environment under the runner's temporary folder, with Python 3.13. At
the default version it installs the exact library versions Faintprint was
tested on (`constraints.txt`), so a new release of a library cannot change
your result overnight. It changes nothing else in your job: your own Python
setup is left as it was, and nothing is cached.

Linux and macOS runners. Not Windows.

## What it downloads

With `update-list` on (the default), the job runs `faintprint update-list`
before the scan. It downloads OSV's two public files of reported malicious
packages, for npm and PyPI (about 260 MB together), straight from OSV's
storage, and keeps a list of about 3 MB for the scan, which then checks
how each local server in a config is started. It sends no package name, and
the deploy token and the Anthropic key are not given to it. A failed
download is a warning: the scan goes on without the list, says so, and its
result is what it would have been. Set `update-list: false` to skip it.

With `read-packages` on (off by default), the scan also asks
registry.npmjs.org, for each local server a config starts from an npm
package, for the version the config would start and the newest one at
least a day older (before Faintprint 0.11.2, the one published just before
it), and reads their files as text: nothing is installed or run, nothing
is kept, and dependencies are not read. A new install script, new
obfuscated code or a new dependency from outside the npm registry is a
sign of an attack at *Suspicious*, never more; other changes are notes.
npm sees which packages are read. If npm cannot be read, the result is
"not finished".

## Versions

`v1` moves with every 1.x release; `v1.0.0` and each commit never move. A
new Faintprint release comes with a new 1.x release of this step that makes
it the default. A change that breaks an input would be `v2`.

`v1.1.0` writes `faintprint.sarif` with Faintprint 0.3.0 and later, and adds
`upload-sarif` and `sarif-category`. With an older `version` it scans as
before, without the SARIF file.

`v1.2.0` installs Faintprint 0.4.0 by default. The step itself is unchanged:
it always scans exactly what `scan` names, and never opens a browser.

`v1.3.0` installs Faintprint 0.5.0 by default. With `review: true`, a new
first step checks that Anthropic accepts your key before anything is
installed: one free token count that sends the key and one fixed word,
never a server's text.

`v1.4.0` installs Faintprint 0.6.0 by default, which also reads Codex's
config file (`.codex/config.toml`) when `scan` names it. The step itself is
unchanged.

`v1.5.0` installs Faintprint 0.7.0 by default, which also reads the config
files of eleven more apps when `scan` names one: `.zed/settings.json`,
`opencode.json`, `.gemini/settings.json`, `.kiro/settings/mcp.json` and the
like. The step itself is unchanged.

`v1.6.0` installs Faintprint 0.8.0 by default, which carries a licence
notice and names two apps by their current names. The step itself is unchanged.

`v1.6.1` changes text only: this README now says first that a Faintprint
subscription is needed. The step does exactly what `v1.6.0` did, and
installs Faintprint 0.8.0 by default.

`v1.6.2` changes text only: the price link above now carries one word
saying where you came from (`?from=github`), so we can count the buyers
each listing brings. The step does exactly what `v1.6.1` did, and installs
Faintprint 0.8.0 by default.

`v1.7.0` installs Faintprint 0.9.0 by default, which checks how each local
server in a config is started: a package on the public list of reported
malicious packages is a sign of an attack, and a version that is not
pinned is noted. A new input, `update-list`, downloads that list before the
scan (see "What it downloads").

`v1.8.0` installs Faintprint 0.10.0 by default, which reads an instruction
to keep something from you one sentence at a time, so fewer harmless
servers read *Do not use*. The step itself is unchanged.

`v1.8.2` installs Faintprint 0.10.1 by default, which no longer counts a
report's "every version" claim once its own reporter has narrowed it.
The step itself is unchanged. The tag `v1.8.1` came from a fix that was
replaced before release; use `v1.8.2`.

`v1.9.0` installs Faintprint 0.11.0 by default and adds `read-packages`, off
by default (see "What it downloads"). The input needs Faintprint 0.11.0
or later; with an older `version` and `read-packages` on, the job stops
with exit 2 instead of scanning without it.

`v1.9.1` installs Faintprint 0.11.1 by default, which no longer prints the
command that would start a local server whose package it says not to
start. The step itself is unchanged.

`v1.9.2` installs Faintprint 0.11.2 by default, whose `read-packages`
compares with the newest version at least a day older, so several bad
versions published in a row no longer hide each other. The step itself is
unchanged.

`v1.10.0` installs Faintprint 0.12.0 by default, which reports text hidden
in Unicode's invisible Tags characters: a build that passed before can
fail if one of your tool lists holds one (we have not seen one on a real
server). It also writes a hidden character in a name out as a visible
code in the report. The step itself is unchanged.

## About Faintprint

Faintprint scans the tool lists of Model Context Protocol servers for
signs of a supply-chain attack: hidden instructions to the AI, hidden or
encoded text, look-alike names, and what each server can do.

## Licence

The wrapper in this repository is under the MIT licence (`LICENSE`).
Faintprint itself is not; its terms are at https://faintprint.com/terms/.
