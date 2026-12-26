# The `.env.ruvrel` file, format 1

This file holds one encrypted `.env`. It needs nothing else: with the password
or the backup code, any program that follows this page can open it.
In development: the format can still change before version 1.0.0.

It is JSON. Byte values are standard base64 with padding.

| Field | Meaning |
|---|---|
| `about` | a note for people, ignored |
| `format` | `1` |
| `key.format` | `1` |
| `key.pbkdf2_sha512_rounds` | R, from 1 to 20,000,000. ruvrel writes 600,000 |
| `key.salt` | 16 bytes |
| `key.public_key` | Ed25519 public key, 32 bytes |
| `key.locked_main_key` | sealed box, opens with the password |
| `key.backup_salt` | 16 bytes, may be missing |
| `key.backup_locked_main_key` | sealed box, opens with the backup code, may be missing |
| `locked_env` | sealed box, opens with the file key |

## Sealed box

AES-256-GCM. The bytes are: nonce (12), encrypted data, tag (16). Every box has
a label, used as additional data. A box opens only with its own label.

In the labels below, numbers are decimal and `hex()` is lower case.

## Opening

1. Get the main key (32 bytes), in one of two ways:
   - Password, as UTF-8:
     lock = PBKDF2-HMAC-SHA512(password, `salt`, R, 32 bytes).
     Open `locked_main_key` with the label
     `ruvrel main key 1 R hex(salt) hex(public_key)`.
   - Backup code: make letters upper case, drop spaces and `-`, read `O` as `0`
     and `I` or `L` as `1`. 25 signs of `0123456789ABCDEFGHJKMNPQRSTVWXYZ` are left.
     lock = PBKDF2-HMAC-SHA512(code, `backup_salt`, R, 32 bytes).
     Open `backup_locked_main_key` with the label
     `ruvrel backup code 1 R hex(backup_salt) hex(public_key)`.
2. File key = HKDF-SHA256(main key, no salt, info `ruvrel file key 1`, 32 bytes).
3. Signing seed = HKDF-SHA256(main key, no salt, info `ruvrel signing key 1`, 32
   bytes). Its Ed25519 public key must be equal to `public_key`. If not, stop.
4. Open `locked_env` with the file key and the label `ruvrel project copy 1`.

The result is JSON: `real` is the original `.env` in base64, `mode` its Unix
permissions as a decimal number, `decoy_sha256` the hash of the decoy.

When any step fails, stop and change nothing.
