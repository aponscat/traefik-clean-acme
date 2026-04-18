# ACME Certificate Cleanup Script

`clean_acme.sh` is a small maintenance utility for Traefik-style ACME stores.
It compares the certificate entries in `acme.json` with the host rules found in a TOML configuration file and removes stale certificates that are no longer referenced.

The script is designed to be cautious:

- It prints every domain extracted from the TOML file.
- It explains every keep/remove decision on standard output.
- It supports `--dry-run` so you can inspect the result before changing anything.
- It creates a timestamped backup before writing changes.
- It can protect certificates whose domains still resolve to one or more explicit IPs.

## Features

- Extracts domains from `Host:` and `HostSNI:` rules in a TOML file
- Compares those domains against the `Certificates` section of `acme.json`
- Removes only certificates that are not referenced by the TOML file
- Optionally preserves certificates when DNS resolution still points to a protected IP
- Produces second-resolution backups using `YYYYMMDDHHMMSS`

## Requirements

- `bash`
- `python3`
- `host` if you use `--ip`

## Usage

```bash
./clean_acme.sh [--ip IP] [--dry-run] [--acme-file PATH] [--toml-file PATH]
```

## Options

- `--ip IP`
  Protect certificates whose domains resolve to this IP. You can pass the option more than once.
- `--dry-run`
  Show what would happen without modifying `acme.json`.
- `--acme-file PATH`
  Override the default ACME file path.
- `--toml-file PATH`
  Override the default TOML file path.
- `-h`, `--help`
  Show the built-in help text.

## Examples

Dry run with the default paths:

```bash
./clean_acme.sh --dry-run
```

Dry run with a protected IP:

```bash
./clean_acme.sh --ip 203.0.113.10 --dry-run
```

Run against custom files:

```bash
./clean_acme.sh \
  --acme-file /path/to/acme.json \
  --toml-file /path/to/rules.toml \
  --ip 203.0.113.10
```

## Decision Output

The script emits one line per certificate, using messages such as:

- `KEEP: ...`
- `KEEP (protected IP): ...`
- `REMOVE: ...`
- `REMOVE (dry-run): ...`

This makes it easy to understand exactly why each certificate is preserved or deleted.

## Backup Behavior

When not running in dry-run mode, the script creates a backup next to the ACME file before writing changes:

```text
acme.json.YYYYMMDDHHMMSS
```

This allows multiple executions on the same day without overwriting earlier backups.

## License

This project is licensed under the Apache License 2.0. See [LICENSE](./LICENSE) for the full text.
