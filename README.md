# VulnInspect

A command-line tool that scans a host with Nmap, lists the known CVEs for what it finds, and puts the ones to fix first at the top.

It's a learning project. Only scan systems you own or have permission to test.

## How it works

1. **Scan.** Nmap finds the open ports and the software version behind each one, and its `vulners` script looks up known CVEs for those versions.
2. **Score.** Each CVE gets a severity from its CVSS score. The scores are read as CVSS v2, which has no "Critical" band, so nothing is labelled Critical by mistake.
3. **Sort.** CVEs in CISA's Known Exploited Vulnerabilities list go first. Then the ones most likely to be exploited soon (EPSS), then the highest CVSS score.
4. **Suggest.** Each service gets one suggested fix and an urgency.

## Run it with Docker

The image installs Nmap for you.

```bash
git clone https://github.com/SachinBorse-2003/VulnInspect
cd VulnInspect
docker build -t vulninspect .
docker run --rm vulninspect scanme.nmap.org
```

`scanme.nmap.org` is a host the Nmap project lets people scan for testing.

## Run it without Docker

You need Python 3 and Nmap.

```bash
pip install -r requirements.txt
python main.py scanme.nmap.org
```

## Options

| Option | What it does |
|---|---|
| `target` | IP address or domain name to scan |
| `-p`, `--ports` | Ports to scan, such as `22,80,443` or `1-1024` |
| `--top-ports` | Scan the N most common ports. The default is 1000 |

## Reading the output

- A table of open ports, with the service and version on each.
- Up to eight CVEs per service, with severity, CVSS score and EPSS chance. A red `KEV` tag means it's already used in real attacks, and those are always shown.
- One `FIX` line per service, from `IMMEDIATE` (a KEV match) down to `MEDIUM`.
- A last line that counts the findings, the KEV matches, and those with an EPSS chance of 50% or more.

## Files

| File | Job |
|---|---|
| `main.py` | Command line and printed output |
| `scanner.py` | Runs Nmap and collects open services |
| `analyzer.py` | Pulls CVEs and scores out of the `vulners` output |
| `cvss.py` | Turns a score into a severity, by CVSS version |
| `prioritize.py` | Adds KEV and EPSS, then sorts |
| `remediation.py` | Picks the suggested fix and urgency |
| `utils.py` | Checks that the target is a valid IP or domain |

## Known limits

- Results are printed in the terminal. There is no report file yet.
- CVEs are matched by version number. A server with a fix backported by its Linux distribution can still show up as vulnerable.
- It needs internet access for the CVE, KEV and EPSS lookups. If KEV or EPSS can't be reached, the scan still runs without them.
- IPv6 addresses are accepted but not scanned properly yet.
