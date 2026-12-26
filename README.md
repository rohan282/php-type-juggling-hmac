# PHP Type Juggling → HMAC Bypass → Command Injection

A solver for a classic PHP type-juggling vulnerability chained into command
injection, based on the HTB Academy *Whitebox Attacks* module.

## The vulnerability

A `/dir.php` endpoint runs `shell_exec("ls -la {$dir}")`, guarded by a MAC check:

```php
function check_hmac($dir, $nonce, $mac) {
    return $mac == custom_hmac($dir, $nonce);   // loose comparison
}
```

Two flaws make this exploitable:

1. **Loose `==` comparison.** GET parameters are strings. When both sides look
   numeric, PHP compares them *numerically*. A MAC of the form `0e<digits>` is
   read as `0 × 10^digits = 0`, so `"0" == "0e63825234"` evaluates to `true`.
2. **The MAC is truncated to 10 hex characters.** A random 10-char MAC matches
   the `0e` + 8-digit pattern roughly once every ~11,000 values:
   `(1/16)^2 * (10/16)^8 ≈ 1/11000`.

The `nonce` is client-controlled and part of the hashed message, with no
server-side range or reuse check. So we send `mac=0` and brute-force the nonce
until the server happens to compute a `0e...` MAC, passing the check and
executing our injected command via `dir=/tmp; <command>`.

## Usage

```bash
python3 solver.py -u http://TARGET:PORT/dir.php -c <PHPSESSID> "id"
python3 solver.py -u http://TARGET:PORT/dir.php -c <PHPSESSID> "find / -maxdepth 4 -iname '*flag*' 2>/dev/null"
python3 solver.py -u http://TARGET:PORT/dir.php -c <PHPSESSID> "cat /hmackey.txt"
```

Each command requires a fresh nonce brute-force, because `dir` is part of the MAC.

## Fix

```php
function check_hmac($dir, $nonce, $mac) {
    return hash_equals(custom_hmac($dir, $nonce), $mac);   // strict, constant-time
}
```

Also: keep the full HMAC (don't truncate), generate and store nonces server-side,
and use `escapeshellarg($dir)` (or avoid the shell entirely with `scandir()`).
