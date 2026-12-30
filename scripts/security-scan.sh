#!/usr/bin/env bash
# Looks for secrets, known holes and dangerous code or settings (Docker). The tests show that DNB does what it should; this shows what
# is known to be dangerous in general. One reason next to every exception: .gitleaks.toml, .trivyignore, `nosemgrep: <rule>`.
#   scripts/security-scan.sh [secrets|code|settings|dependencies ...]     without a name: all of them
set -euo pipefail
cd "$(dirname "$0")/.."
GITLEAKS="${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks:v8.28.0@sha256:cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854}"
SEMGREP="${SEMGREP_IMAGE:-semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8}"
OSV="${OSV_IMAGE:-ghcr.io/google/osv-scanner@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612}"
TRIVY="${TRIVY_IMAGE:-aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c}"
for n in "$@"; do [[ " secrets code settings dependencies " == *" $n "* ]] || { echo "There is no check named \"$n\": secrets, code, settings or dependencies." >&2; exit 2; }; done
wanted=" ${*:-secrets code settings dependencies} "; failed=()
work="$(mktemp -d)"; trap 'docker run --rm -v "$work:/w" --entrypoint sh "$TRIVY" -c "rm -rf /w/*" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir "$work/src" "$work/cache"; chmod 755 "$work"
# What git has or would take: nothing that is ignored, and also what isn't committed yet.
git ls-files -z -c -o --exclude-standard | while IFS= read -r -d '' f; do [[ -e "$f" ]] && printf '%s\0' "$f"; done | tar --null -T - -cf - | tar -xf - -C "$work/src"
step() { # name, title, command…
  local name="$1" title="$2"; shift 2
  [[ "$wanted" == *" $name "* ]] || return 0
  echo "==> $title"
  if "$@"; then echo "ok   $title"; else echo "FAILED: $title"; failed+=("$title"); fi
}
step secrets 'Secrets in the files' docker run --rm -v "$work/src:/s:ro" "$GITLEAKS" dir /s -c /s/.gitleaks.toml --redact=100 --no-banner -v
# Every commit that this one contains, also through merged branches, and everything that is on the server. A merge is compared with
# the branch it went into, so what only the merge itself added is read, too.
history_scan() { docker run --rm -v "$1:/s:ro" "$GITLEAKS" git /s -c /s/.gitleaks.toml --redact=100 --no-banner "${@:2}" --log-opts='HEAD --remotes=origin --tags --diff-merges=first-parent'; }
history_is_read() { # a secret that a branch added and removed again before it was merged, and one that only a merge added
  local r="$work/history" where secret; secret="ghp_$(head -c 200 /dev/urandom | sha256sum | cut -c1-36)"
  for where in none branch merge; do
    rm -rf "$r"; git init -q -b main "$r"; cp .gitleaks.toml "$r/"
    ( cd "$r"; g() { git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@"; }
      git add .; g commit -qm first; git checkout -q -b side; echo work > side.txt
      [[ $where != branch ]] || echo "token = \"$secret\"" > leak.txt
      git add .; g commit -qm side; rm -f leak.txt; git add -A; g commit -q --allow-empty -m clean
      git checkout -q main; echo more > main.txt; git add .; g commit -qm main; g merge -q --no-commit --no-ff side
      [[ $where != merge ]] || echo "token = \"$secret\"" > leak.txt
      git add .; g commit -qm merge )
    if history_scan "$r" >/dev/null 2>&1; then [[ $where = none ]] || { echo "a secret in a $where was missed"; return 1; }
    else [[ $where != none ]] || { echo 'found a secret where there is none'; return 1; }; fi
  done
}
step secrets 'The search of the history finds what is merged' history_is_read
step secrets 'Secrets in every commit' history_scan "$PWD" -v
own_rules_work() { # each of our rules finds its example, and none of them finds the right way to do it
  mkdir -p "$work/example/apps/api/src"; cp .semgrep.yml "$work/example/"
  cat > "$work/example/apps/api/src/bad.ts" <<'BAD'
import { exec } from 'node:child_process';
exec('ls ' + name);
new Function(text)();
connect({ host, rejectUnauthorized: false });
const id = Math.random();
await fetch(body.url);
await db.query(`SELECT * FROM users ORDER BY ${body.sort}`, []);
BAD
  cat > "$work/example/apps/api/src/good.ts" <<'GOOD'
import { execFile } from 'node:child_process';
execFile('ls', [name]);
connect({ host, servername: host });
const id = randomBytes(16);
await safeGetJson(body.url, false);
await db.query('SELECT * FROM users WHERE id = $1', [body.id]);
GOOD
  docker run --rm -v "$work/example:/s:ro" -w /s "$SEMGREP" semgrep scan --metrics=off --quiet --json --config .semgrep.yml . > "$work/example.json" || return 1
  local rules found; rules=$(grep -c '^  - id:' .semgrep.yml); found=$(grep -oE '"check_id": ?"[^"]*"' "$work/example.json" | sort -u | wc -l)
  [[ "$rules" = "$found" ]] && ! grep -q 'good\.ts", *"start\|"path": *"[^"]*good\.ts"' "$work/example.json" || { echo "of $rules rules, $found found their example"; return 1; }
}
step code 'Our own rules still find what they are for' own_rules_work
step code 'Dangerous code (Semgrep)' docker run --rm -v "$work/src:/s:ro" -w /s "$SEMGREP" semgrep scan --metrics=off --error --quiet \
  --config p/typescript --config p/nodejs --config p/security-audit --config p/owasp-top-ten --config p/jwt --config p/golang --config p/github-actions --config .semgrep.yml .
step settings 'Settings of Docker, Kubernetes, Helm and Terraform, and secrets (Trivy)' docker run --rm -v "$work/src:/s:ro" -v "$work/cache:/root/.cache" -w /s "$TRIVY" \
  fs -q --scanners misconfig,secret --severity MEDIUM,HIGH,CRITICAL --ignorefile .trivyignore --exit-code 1 .
step dependencies 'Known holes in packages (Trivy)' docker run --rm -v "$work/src:/s:ro" -v "$work/cache:/root/.cache" -w /s "$TRIVY" \
  fs -q --scanners vuln --include-dev-deps --severity MEDIUM,HIGH,CRITICAL --exit-code 1 .
step dependencies 'Known holes in packages (OSV, a second list)' docker run --rm -v "$work/src:/s:ro" "$OSV" scan source -r /s
[[ ${#failed[@]} -eq 0 ]] || { printf 'NOT PASSED: %s\n' "${failed[@]}" >&2; exit 1; }
echo '==> Security scan PASSED'
