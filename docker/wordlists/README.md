# Wordlists (host volume)

This directory is mounted read-only into `kratos-tools` at `/opt/wordlists`.

Contents are **not committed** (see `.gitignore`); run:

```
.\scripts\fetch-wordlists.ps1     # Windows
./scripts/fetch-wordlists.sh      # Linux/macOS
```

`kratos.ps1 up` runs the fetch automatically when `common.txt` is missing.

Curated set (deliberately small):

| File | Use |
|---|---|
| `common.txt` | baseline content discovery (required) |
| `passwords-500.txt` | lockout-safe spraying / small brute force (required) |
| `raft-medium-directories.txt` | deeper content discovery |
| `raft-large-directories.txt` | aggressive content discovery |
| `subdomains-5000.txt` | subdomain brute force (M5 recon-aggressive) |
| `usernames-shortlist.txt` | username generation seed |

To add lists, add them here and reference `/opt/wordlists/<name>` in a playbook.
