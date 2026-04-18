#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACME_FILE="${SCRIPT_DIR}/acme/acme.json"
TOML_FILE="${SCRIPT_DIR}/conf/rules.toml"
DRY_RUN=0
PROTECTED_IPS=()

usage() {
  cat <<'EOF'
Usage: clean_acme.sh [--ip IP] [--dry-run] [--acme-file PATH] [--toml-file PATH]

Options:
  --ip IP             Protected IP. Certificates resolving to this IP are never removed.
  --dry-run           Show which certificates would be removed without modifying acme.json.
  --acme-file PATH    Path to the acme.json file.
  --toml-file PATH    Path to the TOML configuration file.
  -h, --help          Show this help.

Notes:
  Backups created in write mode use the pattern acme.json.YYYYMMDDHHMMSS.
EOF
}

trim() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

extract_domains() {
  local toml_file="$1"
  local domains=()
  local rule hosts host trimmed

  while IFS= read -r rule; do
    case "$rule" in
      Host:*)
        hosts="${rule#Host:}"
        ;;
      HostSNI:*)
        hosts="${rule#HostSNI:}"
        ;;
      *)
        continue
        ;;
    esac

    IFS=',' read -r -a split_hosts <<< "$hosts"
    for host in "${split_hosts[@]}"; do
      trimmed="$(trim "$host")"
      trimmed="${trimmed//\`/}"
      trimmed="${trimmed//\"/}"
      if [[ -n "$trimmed" ]]; then
        domains+=("$trimmed")
      fi
    done
  done < <(awk -F'"' '/rule[[:space:]]*=/ { for (i = 2; i <= NF; i += 2) print $i }' "$toml_file")

  if ((${#domains[@]} == 0)); then
    return 1
  fi

  printf '%s\n' "${domains[@]}" | sort -u
}

require_file() {
  local path="$1"
  local label="$2"
  if [[ ! -f "$path" ]]; then
    echo "ERROR: ${label} does not exist: $path" >&2
    exit 1
  fi
}

while (($# > 0)); do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --ip=*)
      PROTECTED_IPS+=("${1#--ip=}")
      shift
      ;;
    --ip)
      [[ $# -ge 2 ]] || { echo "ERROR: missing value for --ip" >&2; exit 1; }
      PROTECTED_IPS+=("$2")
      shift 2
      ;;
    --acme-file)
      [[ $# -ge 2 ]] || { echo "ERROR: missing value for --acme-file" >&2; exit 1; }
      ACME_FILE="$2"
      shift 2
      ;;
    --toml-file)
      [[ $# -ge 2 ]] || { echo "ERROR: missing value for --toml-file" >&2; exit 1; }
      TOML_FILE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown parameter: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

require_file "$ACME_FILE" "acme.json"
require_file "$TOML_FILE" "configuration TOML"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is not available and is required to process ${ACME_FILE}" >&2
  exit 1
fi

if ((${#PROTECTED_IPS[@]} > 0)); then
  if ! command -v host >/dev/null 2>&1; then
    echo "ERROR: host is not available and is required for protected IP checks" >&2
    exit 1
  fi
fi

mapfile -t TOML_DOMAINS < <(extract_domains "$TOML_FILE")

if ((${#TOML_DOMAINS[@]} == 0)); then
  echo "ERROR: no domains could be extracted from $TOML_FILE" >&2
  exit 1
fi

echo "Domains found in $TOML_FILE:"
for domain in "${TOML_DOMAINS[@]}"; do
  echo "$domain"
done

TMP_DOMAINS="$(mktemp)"
TMP_IPS="$(mktemp)"
trap 'rm -f "$TMP_DOMAINS" "$TMP_IPS"' EXIT
printf '%s\n' "${TOML_DOMAINS[@]}" > "$TMP_DOMAINS"
printf '%s\n' "${PROTECTED_IPS[@]}" > "$TMP_IPS"

if ((DRY_RUN)); then
  echo
  echo "Dry-run mode: no backup is created and $ACME_FILE is not modified"
else
  BACKUP_FILE="${ACME_FILE}.$(date +%Y%m%d%H%M%S)"
  cp "$ACME_FILE" "$BACKUP_FILE"
  echo
  echo "Backup created: $BACKUP_FILE"
fi

echo
python3 - "$ACME_FILE" "$TMP_DOMAINS" "$TMP_IPS" "$DRY_RUN" <<'PY'
import json
import pathlib
import re
import subprocess
import sys

acme_path = pathlib.Path(sys.argv[1])
domains_path = pathlib.Path(sys.argv[2])
ips_path = pathlib.Path(sys.argv[3])
dry_run = sys.argv[4] == "1"

allowed = {
    line.strip().lower()
    for line in domains_path.read_text(encoding="utf-8").splitlines()
    if line.strip()
}
protected_ips = {
    line.strip()
    for line in ips_path.read_text(encoding="utf-8").splitlines()
    if line.strip()
}

data = json.loads(acme_path.read_text(encoding="utf-8"))
certificates = data.get("Certificates", [])
kept = []
removed = []
kept_by_ip = []

ipv4_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def resolve_ips(name: str) -> list[str]:
    try:
        result = subprocess.run(
            ["host", name],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        print(f"WARN: host lookup failed for {name}: {exc}")
        return []

    ips = []
    for line in result.stdout.splitlines():
        ips.extend(ipv4_pattern.findall(line))
    return ips

for cert in certificates:
    domain = cert.get("Domain", {})
    main = (domain.get("Main") or "").strip()
    sans = domain.get("SANs") or []
    names = [name.strip() for name in [main, *sans] if name and name.strip()]
    lowered = [name.lower() for name in names]
    matching = [name for name, low in zip(names, lowered) if low in allowed]

    if matching:
        print(f"KEEP: {main or '<no-main>'} -> matches {', '.join(matching)}")
        kept.append(cert)
    else:
        listed = ", ".join(names) if names else "<no-domains>"
        if protected_ips:
            protected_matches = []
            for name in names:
                resolved_ips = resolve_ips(name)
                protected_hit = [ip for ip in resolved_ips if ip in protected_ips]
                if protected_hit:
                    protected_matches.append((name, protected_hit, resolved_ips))

            if protected_matches:
                details = "; ".join(
                    f"{name} resolves to {', '.join(resolved_ips)}"
                    for name, _hits, resolved_ips in protected_matches
                )
                print(
                    f"KEEP (protected IP): {main or '<no-main>'} -> not present in TOML, "
                    f"but {details}"
                )
                kept.append(cert)
                kept_by_ip.append(cert)
                continue

        action = "REMOVE" if not dry_run else "REMOVE (dry-run)"
        print(f"{action}: {main or '<no-main>'} -> not present in TOML ({listed})")
        removed.append(cert)

if dry_run:
    print()
    print(
        f"Dry-run summary: {len(removed)} certificates would be removed, "
        f"{len(kept)} would be kept, including {len(kept_by_ip)} kept by protected IP."
    )
else:
    data["Certificates"] = kept
    acme_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print()
    print(
        f"Summary: {len(removed)} certificates removed, "
        f"{len(kept)} kept, including {len(kept_by_ip)} kept by protected IP."
    )
PY
