# HTTP honeypot

A low-interaction honeypot in Python, with no dependencies. It listens on port 80, answers paths that bots look for with invented content, and logs each request as one JSON line. It never executes what it receives.

[Live data](https://github.com/eduardoklein/http-honeypot-live), updated every hour.

## Bait chain

1. `/.env` hands out an invented admin password.
2. The login pages accept only that password and show a static dashboard.
3. The report counts the networks that read the file and the ones that used the password.

A login with that password means the client read `/.env` and tried what it found. A client may read it from one network and use it from another.

## Run locally

```bash
python3 honeypot.py
```

It listens on port 8080 and writes `requests.jsonl`. Run the tests with `python3 -m unittest`.

## Deploy

Use a dedicated VM with nothing else on it. Restrict SSH to your own IP in the provider's firewall and use key login only.

Copy the project to the VM, then run as root:

```bash
sh deploy/setup.sh
```

Then check from the VM that the block works. This command must fail:

```bash
sudo -u honeypot python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"
```

## Report

On the VM:

```bash
python3 report.py /var/log/honeypot/requests.jsonl* > report.md
```

The report keeps only the /24 (IPv4) or /48 (IPv6) network of each source and hides IPv4 addresses and passwords found in paths and user agents. Read it before you publish it. Never publish the raw log, which holds full IP addresses and submitted passwords.

## Live report

A timer on the VM builds the report every hour and pushes it to a second repository. To set it up:

1. Create the repository and an SSH key in `/var/lib/honeypot-live/key` on the VM.
2. Add the public key to that repository as a deploy key with write access.
3. Put the repository SSH URL in `/var/lib/honeypot-live/remote` and GitHub's host keys in `known_hosts` next to it.
4. Run `systemctl enable --now honeypot-publish.timer`.

The key can write to the data repository only. The report leaves out every IPv4 or IPv6 address that logged in over SSH with a key.

## Design decisions

| Decision | Reason |
|---|---|
| Fake responses only | Nothing an attacker sends reaches a shell, a database or the file system. |
| nftables rule for the `honeypot` user | The process cannot open new connections, so it cannot attack others. An attacker who gets root can remove the rule. |
| Body, header and log size limits | Requests cannot fill the disk. The log stays under about 550 MB. |
| 100 connections at most | Memory stays bounded. One client can fill all 100. |
| Generic login page | It does not copy any real brand. |

## Limits

The honeypot speaks plain HTTP only. It does not read chunked request bodies. Categories come from regular expressions, so check samples before you draw conclusions.
