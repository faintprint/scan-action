#!/bin/sh
# Faintprint pipeline step — the one script behind the GitHub Action
# (action.yml) and the GitLab template (templates/scan.yml).
#
#   step.sh check      the inputs make sense and the deploy token is there
#   step.sh key        with the review on, Anthropic accepts the key (free)
#   step.sh install    Faintprint from the private index, into its own environment
#   step.sh list       the list of reported malicious packages, from OSV (1.7.0)
#   step.sh scan       run the scan; ends with Faintprint's own exit code
#   step.sh result N   one plain line for exit code N, then exit N
#
# Everything arrives in environment variables, never as text pasted into a
# command, so nothing fed into an input can run as a command:
#
#   FP_PLATFORM          github | gitlab (how errors and warnings are shown)
#   FP_SCAN              what to scan, one per line
#   FP_TOOLS             NAME=FILE, one per line (may be empty)
#   FP_FAIL_ON           minor | suspicious | likely-attack | never
#   FP_REVIEW            true | false
#   FP_MAX_COST          US dollars, e.g. 1.00
#   FP_ALLOW_UNFINISHED  true | false
#   FP_VERSION           the Faintprint version to install, e.g. 0.2.0
#   FP_REPORTS           the report folder, kept as the job's artefact
#   FP_PYTHON            the Python that builds the environment
#   FP_VENV              where the environment is built
#   FP_CONSTRAINTS       the tested library list (may be empty)
#   FP_KEY_SET           true | false: whether a key was given (GitHub's check)
#   FP_UPLOAD_SARIF      true | false: whether the Action uploads the SARIF file (GitHub)
#   FP_UPDATE_LIST       true | false: whether to download the malicious-package list (1.7.0)
#   FP_READ_PACKAGES     true | false: whether the scan reads local servers' npm packages (1.9.0)
#   FP_SARIF_UPLOAD      the upload step's outcome, for the result line (GitHub)
#   FAINTPRINT_USER, FAINTPRINT_TOKEN   the customer's deploy token
#   ANTHROPIC_API_KEY    the customer's key, for the AI review only
#
# The deploy token goes to pip only, in the password part of the index
# address, which pip prints as ****. The Anthropic key goes to the scan only,
# and only when the review is on. Nothing here prints either, and nothing
# here echoes an input into a GitHub workflow command before checking it.
#
# Since 1.1.0 (Faintprint 0.3.0) the scan also writes the findings as SARIF,
# $FP_REPORTS/faintprint.sarif, whenever the installed Faintprint can.
#
# 1.2.0 (Faintprint 0.4.0) changes only the default version. Faintprint 0.4.0
# reads the machine's own config files when no name is given, and opens its
# report in a browser when typed in a terminal; this step does neither: its
# check stops an empty scan input, the scan always names what it scans after
# --, and a job has no terminal and sets CI.
#
# 1.3.0 (with Faintprint 0.5.0) adds `step.sh key`, at the start of the job when
# the review is on, asks Anthropic's free token-counting endpoint whether it
# accepts the key. It sends the key and one fixed word, never a server's
# text, with Python's standard library only, and never follows a redirect
# (the key would go with it). A refused key is said before anything is
# installed; the job goes on, so the reports are still kept.
#
# 1.4.0 (Faintprint 0.6.0) changes only the default version. Faintprint 0.6.0
# also reads Codex's config file (a .toml file) when one is named in the scan
# input; the step itself is unchanged.
#
# 1.5.0 (Faintprint 0.7.0) changes only the default version. Faintprint 0.7.0
# also reads the config files of eleven more apps (Zed, opencode, Gemini CLI,
# Kiro and others) when one is named in the scan input; the step itself is
# unchanged.
#
# 1.6.0 (Faintprint 0.8.0) changes only the default version. Faintprint 0.8.0
# carries a licence notice and labels two apps by their current names; the
# step itself is unchanged.
#
# 1.7.0 (Faintprint 0.9.0) adds `step.sh list`, between the install and the
# scan: with update-list on (the default), it runs `faintprint update-list`,
# which downloads OSV's public files of reported malicious packages (npm and
# PyPI) and keeps the list in the job's cache folder, so the scan can check how
# each local server in a config is started. A fresh pipeline machine has no
# list; without one the scan says so and its result is what it would have
# been. The download sends no package name and no secret: the deploy token
# and the key are unset for it. A failed download is a warning, never the
# job's result. An older Faintprint, without the command, skips it.
#
# 1.8.0 (Faintprint 0.10.0) changes only the default version. Faintprint
# 0.10.0 reads an instruction to keep something from the user one sentence
# at a time; the step itself is unchanged.
#
# 1.8.2 (Faintprint 0.10.1) changes only the default version. Faintprint
# 0.10.1 no longer counts a report's "every version" claim once its own
# reporter has narrowed it. (A tag 1.8.1 exists on GitHub only, from a fix
# that was replaced before release; it is not used.)
#
# 1.9.0 (Faintprint 0.11.0) adds read-packages, off by default. With it on,
# the scan runs with --read-packages: for each local server a config starts
# from an npm package, Faintprint fetches from registry.npmjs.org the
# version the config would start and the version published before it, reads their
# files as text (never installed or run) and rates what the new version
# adds. A Faintprint without the option (before 0.11.0) stops the job with
# exit 2 rather than scan without it, since the input asked for it.
#
# 1.9.1 (Faintprint 0.11.1) changes only the default version. Faintprint
# 0.11.1 no longer prints the command that would start a local server whose
# package it says not to start; the step itself is unchanged.
#
# 1.9.2 (Faintprint 0.11.2) changes only the default version and the words
# on read-packages. Faintprint 0.11.2 compares with the newest version at
# least a day older than the one the config would start, not with the one
# published just before it; the step itself is unchanged.
#
# 1.10.0 (Faintprint 0.12.0) changes only the default version. Faintprint
# 0.12.0 reports text hidden in Unicode Tags characters, so a build that
# passed before can fail if a tool list holds one, and it writes a hidden
# character in a name out as a visible code; the step itself is unchanged.

set -eu

STEP_VERSION=1.10.0
SARIF_NAME=faintprint.sarif
INDEX=gitlab.com/api/v4/projects/faintprint%2Ffaintprint/packages/pypi/simple

say() { printf '%s\n' "$*"; }

error() {
  if [ "${FP_PLATFORM:-}" = github ]; then
    printf '::error title=Faintprint::%s\n' "$*"
  else
    printf 'ERROR: %s\n' "$*"
  fi
}

warning() {
  if [ "${FP_PLATFORM:-}" = github ]; then
    printf '::warning title=Faintprint::%s\n' "$*"
  else
    printf 'WARNING: %s\n' "$*"
  fi
}

# The non-blank lines of $1, each without surrounding blanks, one per line.
lines() {
  printf '%s\n' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d'
}

where_reports() {
  if [ "${FP_PLATFORM:-}" = github ]; then
    printf "the artefact '%s' on this run's summary page" "$FP_REPORTS"
  else
    printf "this job's artifacts, folder '%s' (Browse on the job page)" "$FP_REPORTS"
  fi
}

do_check() {
  bad=0
  if [ "${RUNNER_OS:-}" = Windows ]; then
    error "Windows runners are not supported. Use a Linux or macOS runner."
    exit 2
  fi
  if [ -z "${FAINTPRINT_USER:-}" ] || [ -z "${FAINTPRINT_TOKEN:-}" ]; then
    if [ "${FP_PLATFORM:-}" = github ]; then
      error "No deploy token reached the step: set the secrets FAINTPRINT_USER and FAINTPRINT_TOKEN and pass them as deploy-user and deploy-token. A pull request from a fork gets no secrets, so the step cannot run there."
    else
      error "No deploy token reached the job: set the CI/CD variables FAINTPRINT_USER and FAINTPRINT_TOKEN (Settings, CI/CD, Variables; the token masked). A protected variable reaches protected branches only."
    fi
    exit 2
  fi
  case "$FAINTPRINT_USER" in
    *[!A-Za-z0-9._+-]*) error "FAINTPRINT_USER has characters a deploy token's name never has. Check the secret."; bad=1 ;;
  esac
  case "$FAINTPRINT_TOKEN" in
    *[!A-Za-z0-9._~-]*) error "FAINTPRINT_TOKEN has characters a deploy token never has. Check the secret."; bad=1 ;;
  esac
  if [ -z "$(lines "${FP_SCAN:-}")" ]; then
    error "scan is empty: name at least one saved tool list, web address or MCP client config file, one per line."
    bad=1
  fi
  case "${FP_FAIL_ON:-}" in
    minor|suspicious|likely-attack|never) ;;
    *) error "fail-on must be one of: minor, suspicious, likely-attack, never."; bad=1 ;;
  esac
  case "${FP_REVIEW:-}" in
    true|false) ;;
    *) error "review must be true or false."; bad=1 ;;
  esac
  case "${FP_ALLOW_UNFINISHED:-}" in
    true|false) ;;
    *) error "allow-unfinished must be true or false."; bad=1 ;;
  esac
  case "${FP_UPLOAD_SARIF:-false}" in
    true|false) ;;
    *) error "upload-sarif must be true or false."; bad=1 ;;
  esac
  case "${FP_UPDATE_LIST:-true}" in
    true|false) ;;
    *) error "update-list must be true or false."; bad=1 ;;
  esac
  case "${FP_READ_PACKAGES:-false}" in
    true|false) ;;
    *) error "read-packages must be true or false."; bad=1 ;;
  esac
  case "${FP_MAX_COST:-}" in
    ''|*[!0-9.]*|.*|*.|*.*.*) error "max-cost must be a number of US dollars, like 1.00."; bad=1 ;;
  esac
  case "${FP_VERSION:-}" in
    *[!0-9.]*|.*|*.|*..*) error "version must look like 0.2.0."; bad=1 ;;
    *.*.*.*) error "version must look like 0.2.0."; bad=1 ;;
    *.*.*) ;;
    *) error "version must look like 0.2.0."; bad=1 ;;
  esac
  case "${FP_REPORTS:-}" in
    ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) error "reports must be a plain folder name: letters, digits, dot, dash and underscore."; bad=1 ;;
  esac
  [ "$bad" = 0 ] || exit 2

  key_set="${FP_KEY_SET:-}"
  if [ -z "$key_set" ]; then
    if [ -n "${ANTHROPIC_API_KEY:-}" ]; then key_set=true; else key_set=false; fi
  fi
  if [ "$FP_REVIEW" = true ] && [ "$key_set" != true ]; then
    warning "review is on but no ANTHROPIC_API_KEY was given: the AI review will not run, and the result will be 'not finished' (exit 3)."
  fi
  say "Faintprint pipeline step $STEP_VERSION: inputs checked."
}

# The model the AI review uses; the scanner's tests hold the two together.
KEY_CHECK_MODEL=claude-opus-5

do_key() {
  if [ "${FP_REVIEW:-}" != true ] || [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    return 0
  fi
  set +e
  KEY_CHECK_MODEL="$KEY_CHECK_MODEL" "$FP_PYTHON" -I - <<'FAINTPRINT_KEY_CHECK'
import json, os, sys, urllib.error, urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

base = (os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
body = json.dumps({"model": os.environ["KEY_CHECK_MODEL"],
                   "messages": [{"role": "user", "content": "ping"}]}).encode()
request = urllib.request.Request(
    base + "/v1/messages/count_tokens", data=body, method="POST",
    headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01",
             "content-type": "application/json"})
try:
    with urllib.request.build_opener(NoRedirect).open(request, timeout=15):
        sys.exit(0)
except urllib.error.HTTPError as failure:
    sys.exit(10 if failure.code in (401, 403) else 11)
except Exception:
    sys.exit(12)
FAINTPRINT_KEY_CHECK
  code=$?
  set -e
  case "$code" in
    0) say "Your Anthropic key was accepted (a free token count; only the key and one fixed word were sent)." ;;
    10) error "Your Anthropic key was refused — nothing was spent. The AI review will not run, and the result will be 'not finished' (exit 3) unless a sign of an attack fails it first. Check the key you gave as ANTHROPIC_API_KEY." ;;
    *) warning "Could not check your Anthropic key (no clear answer from Anthropic); the scan will still try the review." ;;
  esac
}

do_install() {
  started=$(date +%s)
  if ! "$FP_PYTHON" -m venv "$FP_VENV"; then
    error "Could not create a Python environment with $FP_PYTHON."
    exit 2
  fi
  set -- install --quiet --no-input --no-cache-dir --disable-pip-version-check \
    --only-binary :all: --index-url "https://$FAINTPRINT_USER:$FAINTPRINT_TOKEN@$INDEX"
  note="(not at a tested library list)"
  if [ -n "${FP_CONSTRAINTS:-}" ]; then
    tested=$(sed -n 's/^faintprint==//p' "$FP_CONSTRAINTS")
    if [ "$tested" = "$FP_VERSION" ]; then
      set -- "$@" -c "$FP_CONSTRAINTS"
      note="at the library versions it was tested on"
    else
      warning "Installing Faintprint $FP_VERSION without this step's tested library list, which is for Faintprint $tested. The step's release for $FP_VERSION carries its own."
    fi
  fi
  set -- "$@" "faintprint[connect]==$FP_VERSION"
  if ! (unset ANTHROPIC_API_KEY; "$FP_VENV/bin/python" -m pip "$@"); then
    error "Faintprint $FP_VERSION could not be installed from the private index. If pip says 401 or 403 above, the deploy token was refused: it may be wrong, revoked or expired. If it says no matching version, check the version input."
    exit 2
  fi
  installed=$("$FP_VENV/bin/faintprint" --version | sed -n 1p)
  say "Installed $installed $note, in $(( $(date +%s) - started )) s."
}

do_list() {
  if [ "${FP_UPDATE_LIST:-true}" != true ]; then
    say "update-list is off: the scan uses no list of malicious packages unless this machine already has one."
    return 0
  fi
  if ! "$FP_VENV/bin/faintprint" update-list --help >/dev/null 2>&1; then
    say "This Faintprint has no update-list command (0.9.0 and later have it); its scan checks no package list."
    return 0
  fi
  set +e
  (unset FAINTPRINT_USER FAINTPRINT_TOKEN ANTHROPIC_API_KEY; "$FP_VENV/bin/faintprint" update-list)
  code=$?
  set -e
  if [ "$code" != 0 ]; then
    warning "The list of reported malicious packages could not be downloaded (see above). The scan goes on without it and says so; its result is what it would have been."
  fi
  return 0
}

do_scan() {
  set -- scan --fail-on "$FP_FAIL_ON" --out "$FP_REPORTS"
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    set -- "$@" --tools "$line"
  done <<EOF
$(lines "${FP_TOOLS:-}")
EOF
  if [ "$FP_REVIEW" = true ]; then
    set -- "$@" --review --yes --max-cost "$FP_MAX_COST"
  else
    unset ANTHROPIC_API_KEY
  fi
  if [ "$FP_ALLOW_UNFINISHED" = true ]; then
    set -- "$@" --allow-unfinished
  fi
  # The SARIF file, when this Faintprint writes one (0.3.0 and later); an
  # older version pinned with `version` still scans, without it.
  if "$FP_VENV/bin/faintprint" scan --help 2>/dev/null | grep -q -e '--sarif'; then
    set -- "$@" --sarif "$FP_REPORTS/$SARIF_NAME"
  fi
  # Reading local servers' npm packages, only when asked (1.9.0). Asked for
  # and not offered by the installed version: stop, never scan without it.
  if [ "${FP_READ_PACKAGES:-false}" = true ]; then
    if "$FP_VENV/bin/faintprint" scan --help 2>/dev/null | grep -q -e '--read-packages'; then
      set -- "$@" --read-packages
    else
      error "read-packages is on, but Faintprint ${FP_VERSION:-} cannot read packages (0.11.0 and later can). Set version to 0.11.0 or later, or read-packages to false."
      exit 2
    fi
  fi
  set -- "$@" --
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    set -- "$@" "$line"
  done <<EOF
$(lines "$FP_SCAN")
EOF
  unset FAINTPRINT_USER FAINTPRINT_TOKEN

  # A server's own text reaches the log (the passages a review reads); on
  # GitHub a line of it that starts with "::" would be read as a command.
  # Commands are switched off for the scan and back on after it.
  resume=""
  if [ "${FP_PLATFORM:-}" = github ]; then
    resume="faintprint-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    printf '::stop-commands::%s\n' "$resume"
  fi
  say "Running: faintprint $*"
  set +e
  "$FP_VENV/bin/faintprint" "$@"
  code=$?
  set -e
  if [ -n "$resume" ]; then
    printf '::%s::\n' "$resume"
  fi
  exit "$code"
}

do_result() {
  code="${1:-}"
  refused=false
  if [ "${FP_SARIF_UPLOAD:-}" = failure ]; then
    refused=true
    error "The SARIF upload to GitHub code scanning failed. The workflow needs the permission security-events: write (and, on a private repository, actions: read and contents: read), and a private repository needs GitHub Code Security. Faintprint 0.2.0 and earlier write no SARIF file. The scan's own result follows."
  fi
  case "$code" in
    0) say "Faintprint: pass. The reports are in $(where_reports)." ;;
    1) error "Faintprint: fail. At least one server shows signs of an attack at or above the fail-on level ($FP_FAIL_ON). Open index.html in $(where_reports) to see which server and why." ;;
    2) error "Faintprint could not run: an unreadable or invalid file, or nothing to scan. The lines above say which." ;;
    3) error "Faintprint: not finished. Something was not checked: an AI review not run, a server not reachable, or a local server without its saved tool list. To finish it, turn on review (with ANTHROPIC_API_KEY), give the missing tool lists in tools, or set allow-unfinished to true to let it pass with a warning. The reports in $(where_reports) say what is missing." ;;
    *) error "Faintprint ended with an unexpected exit code."; code=2 ;;
  esac
  # A refused upload fails the job even when the scan passed.
  if [ "$refused" = true ] && [ "$code" = 0 ]; then
    code=2
  fi
  exit "$code"
}

case "${1:-}" in
  check) do_check ;;
  key) do_key ;;
  install) do_install ;;
  list) do_list ;;
  scan) do_scan ;;
  result) do_result "${2:-}" ;;
  *) error "usage: step.sh check | key | install | list | scan | result CODE"; exit 2 ;;
esac
