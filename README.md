# Vulnerability Scanner

A command-line tool that checks a Python project's dependencies for known security vulnerabilities. Point it at a folder with a `requirements.txt`, and it installs those packages in a temporary environment, checks each one against the [OSV database](https://osv.dev), and prints a report with the CVEs and the version to upgrade to.

![Demo of the dependency scanner](docs/demo.gif)

## Why this exists

I'm new to dependency vulnerabilities, and I wanted to learn how they're found and reported by building the tool myself. I also wanted a scanner I can run locally, so a project's source code never has to be uploaded anywhere. Only package names and versions are sent to OSV. I plan to run it regularly on my home lab so I'm checking for problems on a schedule, not only when I remember.

## Why I build tools like this

I want to build cyber tools that help people defend their own systems. Defense is where I want to start, and this scanner is my first step toward that.

## Features

- Checks every package your `requirements.txt` installs against OSV
- Warns about unpinned packages, since the version checked may not be the one you use
- Labels each finding as **Direct** (in your requirements file) or **Transitive** (pulled in by another package)
- Shows a fix version for each CVE and one recommended upgrade per package
- Reports each CVE once, even when OSV lists it under several advisories
- `--json` output for scripts and CI
- Exit codes for CI: `0` for no known vulnerabilities, `1` for vulnerabilities found, `2` for a failed scan

## Quick start

```bash
git clone https://github.com/Treytonsimpkins/vul-scanner-Mac-work.git
cd vul-scanner-Mac-work
python3 -m venv venv
source venv/bin/activate
pip install click packaging requests pytest
```

Scan the included test project:

```bash
python3 main.py deps test-target
```

Save the results as JSON:

```bash
python3 main.py deps test-target --json > report.json
```

Run the tests:

```bash
pytest -v
```

## How it works

1. Reads the package names in `requirements.txt` so it can label direct dependencies.
2. Creates a temporary virtual environment and installs the requirements into it, so the scan checks what would actually be installed, including transitive dependencies.
3. Lists the installed packages with `pip freeze`.
4. Queries the OSV API for each package and version.
5. Picks the highest valid fix version from the results. OSV sometimes returns git commit hashes instead of version numbers, and those are skipped.
6. Deletes the temporary environment, even if a step fails.

## Problems I hit

- **Temp environments were left behind.** When a package install failed, the temporary folder stayed on disk. I added cleanup that runs on both success and failure.
- **Pip output broke the JSON.** Install progress printed into the same output as the report. I sent pip's output to `DEVNULL` so the report stays clean.
- **A crash on git hashes.** OSV returned a commit hash as a "fix version," and the version comparison raised `InvalidVersion`. I filter out anything that isn't a valid version number.
- **Duplicate CVE entries.** One CVE appeared several times because OSV lists it under multiple advisories. The scanner now reports each CVE once per package.
- **Dependency conflicts.** Pinning an old `urllib3` next to an old `requests` made pip fail with a conflict. The scanner surfaces that error instead of hiding it. I used this to test the cleanup logic.

## Known limitations

- Installing a package can run that package's code, so only scan projects you trust.
- It only finds known vulnerabilities, not new or deliberately malicious packages.
- It doesn't check whether a recommended upgrade supports your Python version or breaks your project.

## What's next

- Optional VirusTotal lookup for suspicious packages
- Plain-English explanations of each CVE
