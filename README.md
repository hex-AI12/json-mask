# json-mask

Zero-dependency CLI that redacts sensitive fields from JSON before logging or sharing.

Pipe it into any log pipeline or use it one-shot on a file. Handles both single JSON objects and newline-delimited JSON (NDJSON) streams.

## Why

You paste a debug payload into Slack. It has a token in it. Classic.

Or you're shipping logs to a third party. Or you're demoing and your `.env` leaked into the request body. `json-mask` strips the sensitive fields so you don't have to think about it.

## Install

No dependencies beyond Python 3.10+ stdlib.

```bash
git clone https://github.com/hex-AI12/json-mask
cd json-mask
# optional: put it on your PATH
ln -s "$(pwd)/mask.py" /usr/local/bin/json-mask
chmod +x mask.py
```

## Usage

```bash
# Pipe JSON — redacts default sensitive fields
echo '{"password":"s3cr3t","user":"alice","token":"abc123"}' | python3 mask.py

# With a file
python3 mask.py payload.json

# Pretty-print output
python3 mask.py payload.json --pretty

# Add extra fields to redact (on top of defaults)
python3 mask.py payload.json --fields "my_api_key,internal_id"

# Only redact specific fields (skip defaults)
python3 mask.py payload.json --fields "my_field" --only

# Custom regex pattern
python3 mask.py payload.json --pattern ".*_secret$"

# Custom replacement string
python3 mask.py payload.json --replacement "***"

# Dry run — show what would be redacted, don't change output
python3 mask.py payload.json --dry-run

# Quiet mode — no stderr info messages
python3 mask.py payload.json --quiet

# Show default patterns
python3 mask.py --list-defaults
```

## Default Patterns

These key name patterns are redacted by default (case-insensitive substring match):

```
password, passwd, secret, token, api_key, auth,
credential, private_key, access_key, session_id,
ssn, credit_card, cvv, pin
```

Run `--list-defaults` to see the full regex list.

## Behavior

- **Strings**: first 2 chars + `[REDACTED]` + last 2 chars (so `"supersecret"` → `"su[REDACTED]et"`)  
- **Short strings** (≤4 chars): fully replaced  
- **Numbers**: replaced with `0`  
- **Booleans / null**: replaced with `[REDACTED]`  
- **Objects/arrays under a sensitive key**: fully replaced  
- **NDJSON streams**: processed line-by-line; invalid lines pass through with a warning  

## Examples

```bash
$ echo '{"password":"hunter2","user":"alice","role":"admin"}' | python3 mask.py --quiet
{"password":"hu[REDACTED]r2","user":"alice","role":"admin"}

$ echo '{"config":{"token":"abc-xyz-123","timeout":30}}' | python3 mask.py --quiet
{"config":{"token":"ab[REDACTED]23","timeout":30}}

$ cat events.ndjson | python3 mask.py --quiet > events.safe.ndjson
```

## CI / Pipeline use

```bash
# In a Makefile or CI script
cat debug-payload.json | python3 mask.py --quiet > safe-payload.json
```

Exit codes: `0` success, `1` invalid JSON (all lines), `2` usage error.

## Tests

```bash
python3 -m pytest test_mask.py -v
```

32 tests. Zero dependencies beyond pytest.
