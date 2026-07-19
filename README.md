# fake-mfa-auth

> ## 🚨 NOT FOR PRODUCTION USE 🚨
> A **test harness** for exercising MFA-protected flows. It stores known TOTP
> seeds **in plaintext** in a local SQLite file and reveals **all of them at once**
> behind a single password, so you have valid second-factor codes on tap while
> testing or automating against systems that require MFA. Those are deliberate
> conveniences for **throwaway test seeds** — use them, never real accounts, and
> don't deploy this as real infrastructure. The name is "fake" on purpose.

A single-page MFA (TOTP) "vault" server. You add authenticator secrets with no
authentication at all; a master password gates only the *un-hide* and *delete*
actions. When un-hidden it shows every stored secret plus its live 6-digit code,
each with a copy-to-clipboard button. A red **NOT FOR PRODUCTION USE** banner sits
at the top; the rest of the page is plain grey so it's actually usable.

## What it does

- One page, served on both `/` and `/mfa`.
- **Add key** — label + base32 TOTP secret. No auth.
- **Un-hide** — enter the master password to reveal all secrets + live codes.
- **Delete** — per-row, also password-gated.
- **Export state** — download the whole database as a JSON file (password-gated,
  since it dumps every seed in cleartext).
- **Import (override)** — upload such a JSON file to **replace** the entire
  database (password-gated and all-or-nothing; the file must validate fully
  before anything is written).
- Codes are computed live in the browser (RFC 6238, SHA-1, 6 digits, 30s).
- Backed by a local SQLite database (`mfa_vault.db`).

## Run it (uv)

```bash
uv run python fake_mfa_server.py
# or:
make run
```

Then open <http://127.0.0.1:8000/> (or `/mfa`).

### Configuration

Each setting takes a **command-line flag or an environment variable** — the flag
wins when both are given, otherwise the env var, otherwise the default.

| Flag         | Env var        | Default          | Meaning                                          |
| ------------ | -------------- | ---------------- | ------------------------------------------------ |
| `--password` | `MFA_PASSWORD` | `changeme`       | master password (un-hide/delete/export/import)   |
| `--host`     | `MFA_HOST`     | `127.0.0.1`      | bind address                                     |
| `--port`     | `MFA_PORT`     | `8000`           | bind port                                        |
| `--db`       | `MFA_DB`       | `/var/lib/mfa_vault.db` | SQLite database path                      |
| `--base-path`| `MFA_BASE_PATH`| `` (root)        | mount prefix (e.g. `/mfa`) so it can be reverse-proxied under a sub-path; the UI serves its page and API under this prefix |

**Open / no-password mode.** Set the password to empty or the sentinel
`nopassword` (`MFA_PASSWORD=nopassword` or `--password nopassword`) and the master-
password gate is turned **off**: the page loads **un-hidden by default**, and the
reveal/delete/export/import actions no longer prompt for or require a password.
Everything is fully exposed — only ever do this with throwaway test seeds.

The default DB path (`/var/lib/mfa_vault.db`) needs write access, so it suits a
root/service or Docker run. For local dev, `make run` overrides it to
`./data/mfa_vault.db` so it works without root.

```bash
# these two are equivalent:
uv run python fake_mfa_server.py --password hunter2 --port 9000
MFA_PASSWORD='hunter2' MFA_PORT=9000 make run
```

## Test

```bash
make test        # uv run pytest
```

## Docker (compose)

```bash
make docker_build   # docker compose build
make docker_run     # docker compose up -d   (port 8000)
make docker_stop    # docker compose down
```

Set a password for the container run:

```bash
MFA_PASSWORD='hunter2' make docker_run
```

**Persistence:** the DB lives at `/var/lib/mfa_vault.db` inside the container,
backed by the named volume `mfa-data`. It survives `make docker_stop`
(`docker compose down`), rebuilds, and restarts. It is **destroyed** only by an
explicit `docker compose down -v` or `docker volume rm fake-mfa-auth_mfa-data`.
To keep the DB as a plain file on the host instead (survives even `down -v`),
swap the volume line in `docker-compose.yml` for a bind mount, e.g.
`- ./data:/var/lib`.

## Make targets

| Target          | Does                                    |
| --------------- | --------------------------------------- |
| `make test`     | run the test suite with uv + pytest     |
| `make run`      | run the server locally                  |
| `make docker_build` | build the image via docker compose  |
| `make docker_run`   | start the container (detached)      |
| `make docker_stop`  | stop and remove the container       |

## Deliberate tradeoffs (why it's test-only)

These are convenient for a test harness and unacceptable anywhere else — which is
exactly why you keep it to throwaway seeds:

- Seeds are stored and transmitted in cleartext.
- Adding keys requires no authentication.
- One password reveals everything; there's no per-key access control.
- The default password is `changeme`.
- Concentrating TOTP seeds in one place would defeat the point of a second factor
  if those were real accounts.

For your actual accounts, use a real authenticator app or password manager.
**NOT FOR PRODUCTION USE.**
