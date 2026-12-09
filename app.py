#!/usr/bin/env python3
"""
SEFS GUI — Simulated Encrypted File System  (Full Spec Implementation)

Spec gaps now addressed vs. the original GUI:
  Gap 1  – delete_user       → "Delete Account" button in header
  Gap 2  – change_password   → "Change Password" button in header
  Gap 3  – read_from_file(pos, len)  → Read dialog asks for position + length
  Gap 4  – decrypt uses stored key   → no Key/IV input required
  Gap 5  – random chunk names        → secrets.token_hex(10)
  Gap 6  – pad to 1024 bytes         → ASCII '0' fill before encryption
  Gap 7  – multi-chunk splitting     → files >1024 bytes split into chain
  Gap 8  – Master File List          → SHA-256 of each entry in master_list.json
"""

import os, sys, json, secrets, hashlib, hmac as _hmac, base64
import tkinter as tk
from tkinter import scrolledtext, messagebox
from typing import Optional, List
from Crypto.Cipher import AES
from Crypto.Util import Counter

try:
    from ctypes import windll
    windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

# ── Storage paths ─────────────────────────────────────────────────────────────
_HERE         = os.path.dirname(os.path.abspath(__file__))
DB_DIR        = os.path.join(_HERE, "database")
PASSWD_FILE   = os.path.join(DB_DIR, "passwd")
STORAGE_DIR   = os.path.join(_HERE, "storage")
CHUNKS_DIR    = os.path.join(STORAGE_DIR, "chunks")
DECRYPTED_DIR = os.path.join(STORAGE_DIR, "decrypted")
METADATA_DIR  = os.path.join(STORAGE_DIR, "metadata")
FILES_JSON    = os.path.join(METADATA_DIR, "files.json")
MASTER_LIST   = os.path.join(METADATA_DIR, "master_list.json")  # Gap 8

# ── Colour palette ────────────────────────────────────────────────────────────
C = {
    "bg":      "#0d1117",
    "panel":   "#161b22",
    "header":  "#1c2433",
    "border":  "#30363d",
    "text":    "#e6edf3",
    "muted":   "#8b949e",
    "input":   "#21262d",
    "accent":  "#58a6ff",
    "green":   "#3fb950",
    "red":     "#f85149",
    "amber":   "#d29922",
    "purple":  "#a371f7",
    "sky":     "#0ea5e9",
    "slate":   "#475569",
    "out_bg":  "#010409",
    "out_ok":  "#3fb950",
    "out_err": "#f85149",
    "out_inf": "#58a6ff",
    "out_key": "#d29922",
    "out_hd":  "#e6edf3",
}

# ── Crypto / validation constants ─────────────────────────────────────────────
KEY_LEN      = IV_LEN = 16
SALT_LEN     = HASH_LEN = 32
PBKDF2_ITERS = 20_000
CHUNK_SIZE   = 1024          # Gap 6 / 7: Full SEFS chunk size
UN_MIN, UN_MAX = 6, 31
PW_MIN, PW_MAX = 9, 31
FN_MAX = 20
PW_EXTRA = set("@#$%&*()-+=")


# ═════════════════════════════════════════════════════════════════════════════
# Bootstrap
# ═════════════════════════════════════════════════════════════════════════════

def ensure_dirs() -> None:
    for d in [DB_DIR, STORAGE_DIR, CHUNKS_DIR, DECRYPTED_DIR, METADATA_DIR]:
        os.makedirs(d, exist_ok=True)
    if not os.path.exists(PASSWD_FILE):
        open(PASSWD_FILE, "w").close()
    if not os.path.exists(FILES_JSON):
        with open(FILES_JSON, "w") as fh:
            json.dump({}, fh)
    if not os.path.exists(MASTER_LIST):          # Gap 8
        with open(MASTER_LIST, "w") as fh:
            json.dump({}, fh)


# ═════════════════════════════════════════════════════════════════════════════
# Crypto helpers
# ═════════════════════════════════════════════════════════════════════════════

def _crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    ctr = Counter.new(128, initial_value=int.from_bytes(iv, "big"))
    return AES.new(key, AES.MODE_CTR, counter=ctr).encrypt(data)

def _sign(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()

def _verify(key: bytes, data: bytes, exp: bytes) -> bool:
    return _hmac.compare_digest(_sign(key, data), exp)

def _hash_pw(pw: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", pw.encode(), salt, PBKDF2_ITERS, HASH_LEN)


# ═════════════════════════════════════════════════════════════════════════════
# Validation
# ═════════════════════════════════════════════════════════════════════════════

def _vu(u: str) -> bool:
    return UN_MIN <= len(u) <= UN_MAX and u.isalnum()

def _vp(p: str) -> bool:
    return PW_MIN <= len(p) <= PW_MAX and all(c.isalnum() or c in PW_EXTRA for c in p)

def _vf(n: str) -> bool:
    return 1 <= len(n) <= FN_MAX and n.isalnum()


# ═════════════════════════════════════════════════════════════════════════════
# Metadata helpers
# ═════════════════════════════════════════════════════════════════════════════

def _ld() -> dict:
    with open(FILES_JSON) as fh:
        return json.load(fh)

def _sv(d: dict) -> None:
    with open(FILES_JSON, "w") as fh:
        json.dump(d, fh, indent=2)


# ═════════════════════════════════════════════════════════════════════════════
# Master File List  (Gap 8)
# SHA-256 of each file's metadata entry stored in master_list.json
# ═════════════════════════════════════════════════════════════════════════════

def _ml_load() -> dict:
    if os.path.exists(MASTER_LIST):
        with open(MASTER_LIST) as fh:
            return json.load(fh)
    return {}

def _ml_save(ml: dict) -> None:
    with open(MASTER_LIST, "w") as fh:
        json.dump(ml, fh, indent=2)

def _meta_digest(entry: dict) -> str:
    """SHA-256 hex of a metadata entry (keys sorted for determinism)."""
    raw = json.dumps(entry, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def _ml_update(name: str, entry: dict) -> None:
    ml = _ml_load()
    ml[name] = _meta_digest(entry)
    _ml_save(ml)

def _ml_remove(name: str) -> None:
    ml = _ml_load()
    ml.pop(name, None)
    _ml_save(ml)


# ═════════════════════════════════════════════════════════════════════════════
# Chunk helpers  (Gaps 5, 6, 7)
# ═════════════════════════════════════════════════════════════════════════════

def _gen_chunk_name() -> str:
    """Random 20-char alphanumeric chunk name (hex), no spaces. (Gap 5)"""
    return secrets.token_hex(10)

def _encrypt_plaintext(user: str, plain: str) -> dict:
    """
    Encrypt a plaintext string into one or more 1024-byte chunk files.
    Each chunk is padded to CHUNK_SIZE with ASCII '0' (0x30).  (Gaps 5,6,7)
    Returns a complete locked file-registry entry.
    """
    data = plain.encode("utf-8")
    file_size = len(data)

    # Split into CHUNK_SIZE blocks; always at least one block (even for empty files)
    if data:
        blocks = [data[i:i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]
    else:
        blocks = [b""]

    chunk_list = []
    for block in blocks:
        padded = block + b"0" * (CHUNK_SIZE - len(block))   # ASCII '0' = 0x30
        key  = secrets.token_bytes(KEY_LEN)
        iv   = secrets.token_bytes(IV_LEN)
        ct   = _crypt(key, iv, padded)
        mac  = _sign(key, ct)
        cname = _gen_chunk_name()
        with open(os.path.join(CHUNKS_DIR, cname), "wb") as fh:
            fh.write(ct)
        chunk_list.append({
            "name":         cname,
            "key":          key.hex(),
            "iv":           iv.hex(),
            "hmac":         mac.hex(),
            "content_size": len(block),
            "next":         None,
        })

    # Link chunk chain
    for i in range(len(chunk_list) - 1):
        chunk_list[i]["next"] = chunk_list[i + 1]["name"]

    return {
        "owner":       user,
        "locked":      True,
        "file_size":   file_size,
        "num_chunks":  len(chunk_list),
        "start_chunk": chunk_list[0]["name"],
        "end_chunk":   chunk_list[-1]["name"],
        "chunks":      chunk_list,
    }

def _decrypt_entry(entry: dict) -> str:
    """
    Follow the chunk chain, verify HMAC on each, decrypt, strip padding.
    Returns full plaintext string.  Raises ValueError on any integrity failure.
    (Gap 4: key read from stored metadata — no user input needed)
    """
    chunk_map = {c["name"]: c for c in entry.get("chunks", [])}
    cname     = entry.get("start_chunk")
    plain     = b""

    while cname:
        chunk = chunk_map.get(cname)
        if chunk is None:
            raise ValueError(f"Chunk '{cname}' missing from metadata")
        cp = os.path.join(CHUNKS_DIR, cname)
        if not os.path.exists(cp):
            raise ValueError(f"Chunk file '{cname}' not found on disk")
        with open(cp, "rb") as fh:
            ct = fh.read()
        key = bytes.fromhex(chunk["key"])
        iv  = bytes.fromhex(chunk["iv"])
        if not _verify(key, ct, bytes.fromhex(chunk["hmac"])):
            raise ValueError(f"HMAC mismatch in chunk '{cname}'")
        pt   = _crypt(key, iv, ct)
        plain += pt[:chunk["content_size"]]   # strip per-chunk padding
        cname = chunk.get("next")

    return plain[:entry["file_size"]].decode("utf-8", errors="replace")

def _delete_chunk_files(entry: dict) -> None:
    """Remove all chunk files that belong to a file entry."""
    for chunk in entry.get("chunks", []):
        # new format: list of dicts
        if isinstance(chunk, dict):
            p = os.path.join(CHUNKS_DIR, chunk["name"])
        else:
            # legacy format: list of strings (filename.bin)
            p = os.path.join(CHUNKS_DIR, chunk)
        if os.path.exists(p):
            os.remove(p)


# ═════════════════════════════════════════════════════════════════════════════
# Core auth  (Gaps 1 & 2 add delete_user and change_password)
# ═════════════════════════════════════════════════════════════════════════════

def core_signup(u: str, p: str):
    if not _vu(u): return False, "Username: 6-31 alphanumeric characters"
    if not _vp(p): return False, "Password: 9-31 chars (alphanumeric + @#$%&*()-+=)"
    with open(PASSWD_FILE) as fh:
        for ln in fh:
            if ln.strip().split(":")[0] == u:
                return False, "Username already taken"
    salt = secrets.token_bytes(SALT_LEN)
    h    = _hash_pw(p, salt)
    with open(PASSWD_FILE, "a") as fh:
        fh.write(f"{u}:{salt.hex()}:{h.hex()}\n")
    return True, f"Account '{u}' created"

def core_login(u: str, p: str) -> bool:
    if not _vu(u) or not _vp(p): return False
    with open(PASSWD_FILE) as fh:
        for ln in fh:
            pts = ln.strip().split(":")
            if len(pts) != 3: continue
            su, sh, hh = pts
            if su == u:
                try:
                    return _hmac.compare_digest(
                        _hash_pw(p, bytes.fromhex(sh)), bytes.fromhex(hh))
                except ValueError:
                    return False
    return False

def core_delete_user(u: str, p: str):
    """Gap 1 — delete_user(u, p, pFile): remove user record from passwd file."""
    if not core_login(u, p):
        return False, "Incorrect password"
    lines = []
    with open(PASSWD_FILE) as fh:
        lines = fh.readlines()
    kept = [ln for ln in lines if ln.strip().split(":")[0] != u]
    if len(kept) == len(lines):
        return False, "User not found"
    tmp = PASSWD_FILE + ".tmp"
    with open(tmp, "w") as fh:
        fh.writelines(kept)
    os.replace(tmp, PASSWD_FILE)
    return True, f"Account '{u}' deleted"

def core_change_password(u: str, old_p: str, new_p: str):
    """Gap 2 — change_user_password(u, p, pn, pFile)."""
    if not core_login(u, old_p):
        return False, "Current password is incorrect"
    if not _vp(new_p):
        return False, "New password: 9-31 chars (alphanumeric + @#$%&*()-+=)"
    if old_p == new_p:
        return False, "New password must differ from the current password"
    new_salt = secrets.token_bytes(SALT_LEN)
    new_hash = _hash_pw(new_p, new_salt)
    lines = []
    with open(PASSWD_FILE) as fh:
        lines = fh.readlines()
    new_lines = []
    for ln in lines:
        pts = ln.strip().split(":")
        if len(pts) == 3 and pts[0] == u:
            new_lines.append(f"{u}:{new_salt.hex()}:{new_hash.hex()}\n")
        else:
            new_lines.append(ln)
    tmp = PASSWD_FILE + ".tmp"
    with open(tmp, "w") as fh:
        fh.writelines(new_lines)
    os.replace(tmp, PASSWD_FILE)
    return True, "Password changed successfully"


# ═════════════════════════════════════════════════════════════════════════════
# Core file operations
# ═════════════════════════════════════════════════════════════════════════════

def core_create(user, name, content):
    if not _vf(name): return False, "Filename must be 1-20 alphanumeric characters"
    files = _ld()
    if name in files: return False, f"'{name}' already exists"
    files[name] = {"owner": user, "plaintext": content, "locked": False}
    _sv(files)
    return True, f"File '{name}' created"

def core_encrypt(user, name):
    """
    Gaps 5+6+7+8: random chunk names, 1024-byte padding, multi-chunk, master list.
    Key stored in metadata — no key returned to caller.
    """
    files = _ld()
    if name not in files: return False, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return False, "Access denied"
    plain = e.get("plaintext", "")
    if not plain and not e.get("locked"):
        return False, "File is empty – add content first"
    if e.get("locked"):
        return False, f"'{name}' is already encrypted"

    entry = _encrypt_plaintext(user, plain)
    files[name] = entry
    _sv(files)
    _ml_update(name, entry)        # Gap 8
    return True, f"'{name}' encrypted into {entry['num_chunks']} chunk(s)"

def core_decrypt(user, name):
    """Gap 4: no Key/IV input — key read from stored metadata."""
    files = _ld()
    if name not in files: return None, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return None, "Access denied"
    if not e.get("locked"):    return None, "File not encrypted yet"

    # Legacy single-chunk format (old files.json entries with "security" sub-object)
    if "security" in e and "chunks" in e and isinstance(e["chunks"][0], str):
        return None, ("This file was encrypted with the old format (Key+IV required). "
                      "Please delete and re-create it.")
    try:
        plain = _decrypt_entry(e)
    except ValueError as exc:
        return None, str(exc)

    out = os.path.join(DECRYPTED_DIR, name)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(plain)
    return plain, None

def core_read(user, name, position: int = 0, length: int = 0):
    """
    Gap 3: read_from_file(u, p, filename, position, len).
    Returns `length` bytes of plaintext starting at `position`.
    length=0 means return all content from position onward.
    """
    files = _ld()
    if name not in files: return None, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return None, "Access denied"
    if not e.get("locked"):    return None, "File not encrypted yet"

    # Legacy format guard
    if "security" in e and "chunks" in e and isinstance(e["chunks"][0], str):
        return None, "Old-format file: delete and re-create to use positional read."

    try:
        plain = _decrypt_entry(e)
    except ValueError as exc:
        return None, str(exc)

    total = len(plain)
    if position > total:
        return "", f"Position {position} exceeds file size {total}"
    excerpt = plain[position:] if length <= 0 else plain[position:position + length]
    return excerpt, None

def core_write(user, name, pos: int, content: str):
    """
    Gaps 5+6+7+8: decrypt all chunks, patch, re-encrypt into new chunk chain
    with fresh random names and keys.  Master list updated.
    """
    files = _ld()
    if name not in files: return False, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return False, "Access denied"
    if not e.get("locked"):    return False, "Encrypt the file first"

    if "security" in e and "chunks" in e and isinstance(e["chunks"][0], str):
        return False, "Old-format file: delete and re-create before writing."

    try:
        plain = _decrypt_entry(e)
    except ValueError as exc:
        return False, str(exc)

    # Delete old chunk files before creating new ones
    _delete_chunk_files(e)

    # Patch
    buf   = bytearray(plain.encode("utf-8"))
    patch = content.encode("utf-8")
    end   = pos + len(patch)
    if end > len(buf):
        buf.extend(b"\x00" * (end - len(buf)))
    buf[pos:end] = patch
    new_plain = buf.decode("utf-8", errors="replace")

    new_entry = _encrypt_plaintext(user, new_plain)
    files[name] = new_entry
    _sv(files)
    _ml_update(name, new_entry)    # Gap 8
    return True, (f"Written {len(content)} byte(s) at offset {pos}; "
                  f"re-encrypted into {new_entry['num_chunks']} chunk(s)")

def core_list(user) -> List[str]:
    return [n for n, e in _ld().items() if e.get("owner") == user]

def core_delete(user, name):
    files = _ld()
    if name not in files: return False, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return False, "Access denied"
    _delete_chunk_files(e)
    dp = os.path.join(DECRYPTED_DIR, name)
    if os.path.exists(dp):
        os.remove(dp)
    del files[name]
    _sv(files)
    _ml_remove(name)               # Gap 8
    return True, f"File '{name}' deleted"

def core_size(user, name):
    files = _ld()
    if name not in files: return None, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return None, "Access denied"
    if not e.get("locked"):
        return len(e.get("plaintext", "").encode()), "bytes (unencrypted)"
    # New format: file_size stored directly
    if "file_size" in e:
        return e["file_size"], f"bytes  ({e.get('num_chunks',1)} chunk(s))"
    # Legacy format fallback
    chunks = e.get("chunks", [])
    if chunks and isinstance(chunks[0], str):
        p = os.path.join(CHUNKS_DIR, chunks[0])
        return (os.path.getsize(p) if os.path.exists(p) else 0), "bytes (legacy)"
    return 0, "bytes"

def core_integrity(user, name):
    """Checks HMAC of every chunk AND master file list digest. (Gap 8)"""
    files = _ld()
    if name not in files: return False, f"'{name}' not found"
    e = files[name]
    if e.get("owner") != user: return False, "Access denied"
    if not e.get("locked"):    return False, "File not encrypted yet"

    # Legacy format
    if "security" in e and "chunks" in e and isinstance(e["chunks"][0], str):
        sec = e["security"]
        try:
            key = bytes.fromhex(sec["key"])
            mac = bytes.fromhex(sec["hmac"])
        except (KeyError, ValueError):
            return False, "Corrupt legacy metadata"
        p = os.path.join(CHUNKS_DIR, e["chunks"][0])
        if not os.path.exists(p): return False, "Chunk file missing"
        with open(p, "rb") as fh:
            ct = fh.read()
        ok = _verify(key, ct, mac)
        return ok, ("✓ Integrity OK" if ok else "✗ HMAC mismatch – possible tampering!")

    # New multi-chunk format
    chunk_map = {c["name"]: c for c in e.get("chunks", [])}
    cname = e.get("start_chunk")
    while cname:
        chunk = chunk_map.get(cname)
        if chunk is None:
            return False, f"Chunk '{cname}' missing from metadata"
        cp = os.path.join(CHUNKS_DIR, cname)
        if not os.path.exists(cp):
            return False, f"Chunk file '{cname}' not on disk"
        with open(cp, "rb") as fh:
            ct = fh.read()
        key = bytes.fromhex(chunk["key"])
        if not _verify(key, ct, bytes.fromhex(chunk["hmac"])):
            return False, f"✗ HMAC mismatch in chunk '{cname}'"
        cname = chunk.get("next")

    # Verify master file list digest (Gap 8)
    ml = _ml_load()
    if name in ml:
        if ml[name] != _meta_digest(e):
            return False, "✗ Master file list digest mismatch – metadata tampered!"

    return True, "✓ Integrity OK (all chunks + master list verified)"

def core_health():
    """System-wide HMAC + master list integrity scan. (Gap 8)"""
    files = _ld()
    ml    = _ml_load()
    rows  = []
    all_ok = True

    for fname, e in files.items():
        if not e.get("locked"):
            rows.append((fname, None, "not encrypted – skipped")); continue

        # HMAC check per chunk
        hmac_ok = True
        hmac_msg = "OK"
        chunk_map = {c["name"]: c for c in e.get("chunks", [])} \
            if isinstance(e.get("chunks", [None])[0], dict) else {}
        cname = e.get("start_chunk")

        if cname:   # new format
            while cname and hmac_ok:
                chunk = chunk_map.get(cname)
                if chunk is None:
                    hmac_ok = False; hmac_msg = f"chunk '{cname}' missing in metadata"; break
                cp = os.path.join(CHUNKS_DIR, cname)
                if not os.path.exists(cp):
                    hmac_ok = False; hmac_msg = f"chunk file '{cname}' missing"; break
                with open(cp, "rb") as fh:
                    ct = fh.read()
                key = bytes.fromhex(chunk["key"])
                if not _verify(key, ct, bytes.fromhex(chunk["hmac"])):
                    hmac_ok = False; hmac_msg = f"HMAC mismatch in chunk '{cname}'"; break
                cname = chunk.get("next")
        else:       # legacy format
            sec = e.get("security", {})
            try:
                key = bytes.fromhex(sec["key"])
                mac = bytes.fromhex(sec["hmac"])
            except (KeyError, ValueError):
                hmac_ok = False; hmac_msg = "corrupt legacy metadata"
            if hmac_ok:
                chunks = e.get("chunks", [])
                if chunks:
                    p = os.path.join(CHUNKS_DIR, chunks[0])
                    if not os.path.exists(p):
                        hmac_ok = False; hmac_msg = "chunk file missing"
                    else:
                        with open(p, "rb") as fh:
                            ct = fh.read()
                        if not _verify(key, ct, mac):
                            hmac_ok = False; hmac_msg = "HMAC mismatch"

        # Master list digest check (Gap 8)
        ml_ok  = True
        ml_msg = ""
        if fname in ml:
            if ml[fname] != _meta_digest(e):
                ml_ok = False; ml_msg = " | master list digest MISMATCH"
        else:
            ml_msg = " | not in master list"

        ok  = hmac_ok and ml_ok
        msg = (hmac_msg if hmac_ok else f"FAIL: {hmac_msg}") + ml_msg
        rows.append((fname, ok, msg))
        if not ok: all_ok = False

    return rows, all_ok


# ═════════════════════════════════════════════════════════════════════════════
# GUI widgets
# ═════════════════════════════════════════════════════════════════════════════

def _dk(color: str, factor: float = 0.72) -> str:
    h = color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"#{int(r*factor):02x}{int(g*factor):02x}{int(b*factor):02x}"


class FlatBtn(tk.Button):
    def __init__(self, parent, text, color, command,
                 font=("Segoe UI", 10, "bold"), **kw):
        super().__init__(
            parent, text=text, bg=color, fg="white",
            activebackground=_dk(color), activeforeground="white",
            relief="flat", bd=0, font=font, cursor="hand2",
            command=command, **kw)
        self._c = color
        self.bind("<Enter>", lambda _: self.config(bg=_dk(self._c)))
        self.bind("<Leave>", lambda _: self.config(bg=self._c))


def _sep(parent, orient="h") -> tk.Frame:
    kw = {"bg": C["border"]}
    if orient == "h":
        kw.update(height=1); f = tk.Frame(parent, **kw); f.pack(fill=tk.X)
    else:
        kw.update(width=1);  f = tk.Frame(parent, **kw); f.pack(fill=tk.Y, side=tk.LEFT)
    return f


class InputDialog(tk.Toplevel):
    def __init__(self, parent: tk.Tk, title: str, fields: list):
        super().__init__(parent)
        self.result  = None
        self._fields = fields
        self._vars   = {}

        self.title(title)
        self.configure(bg=C["panel"])
        self.resizable(False, False)
        self.grab_set()
        self.transient(parent)

        hdr = tk.Frame(self, bg=C["header"], pady=12, padx=20)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text=title, bg=C["header"], fg=C["text"],
                 font=("Segoe UI", 12, "bold")).pack(anchor="w")
        tk.Frame(self, bg=C["border"], height=1).pack(fill=tk.X)

        body = tk.Frame(self, bg=C["panel"], padx=22, pady=14)
        body.pack(fill=tk.BOTH, expand=True)
        body.columnconfigure(0, weight=1)

        for i, (label, kind) in enumerate(fields):
            tk.Label(body, text=label, bg=C["panel"], fg=C["muted"],
                     font=("Segoe UI", 9)).grid(
                         row=i * 2, column=0, sticky="w", pady=(10, 2))
            if kind == "textarea":
                w = tk.Text(
                    body, height=4, bg=C["input"], fg=C["text"],
                    insertbackground=C["text"], font=("Consolas", 10),
                    relief="flat", bd=0, padx=6, pady=5, wrap="word",
                    highlightthickness=1, highlightcolor=C["accent"],
                    highlightbackground=C["border"])
                w.grid(row=i * 2 + 1, column=0, sticky="ew")
                self._vars[label] = (w, None, kind)
            else:
                v = tk.StringVar()
                w = tk.Entry(
                    body, textvariable=v, bg=C["input"], fg=C["text"],
                    insertbackground=C["text"],
                    show="*" if kind == "password" else "",
                    font=("Consolas", 11), relief="flat", bd=0,
                    highlightthickness=1, highlightcolor=C["accent"],
                    highlightbackground=C["border"])
                w.grid(row=i * 2 + 1, column=0, sticky="ew", ipady=6)
                self._vars[label] = (w, v, kind)

        tk.Frame(self, bg=C["border"], height=1).pack(fill=tk.X)
        foot = tk.Frame(self, bg=C["panel"], padx=20, pady=12)
        foot.pack(fill=tk.X)
        FlatBtn(foot, "Cancel", "#374151", self.destroy,
                padx=18, pady=6).pack(side=tk.RIGHT, padx=(8, 0))
        FlatBtn(foot, "  OK  ", C["accent"], self._submit,
                padx=18, pady=6).pack(side=tk.RIGHT)

        if self._vars:
            list(self._vars.values())[0][0].focus_set()
        self.bind("<Escape>", lambda _: self.destroy())

        self.update_idletasks()
        w_px = max(440, self.winfo_reqwidth())
        h_px = self.winfo_reqheight()
        px = parent.winfo_rootx() + (parent.winfo_width()  - w_px) // 2
        py = parent.winfo_rooty() + (parent.winfo_height() - h_px) // 2
        self.geometry(f"{w_px}x{h_px}+{max(0,px)}+{max(0,py)}")
        self.wait_window()

    def _submit(self):
        self.result = {}
        for label, (w, v, kind) in self._vars.items():
            self.result[label] = w.get("1.0", "end-1c") if kind == "textarea" else v.get()
        self.destroy()


# ═════════════════════════════════════════════════════════════════════════════
# Main application window
# ═════════════════════════════════════════════════════════════════════════════

class SEFSApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("SEFS — Secure File System")
        self.geometry("1080x700")
        self.minsize(920, 580)
        self.configure(bg=C["bg"])
        self._user: Optional[str] = None
        ensure_dirs()
        self._show_auth()

    # ─────────────────────────────────────────────────────────────────────────
    # Auth screen
    # ─────────────────────────────────────────────────────────────────────────

    def _show_auth(self):
        self._user = None
        for w in self.winfo_children():
            w.destroy()
        self.title("SEFS — Sign In")

        outer = tk.Frame(self, bg=C["bg"])
        outer.place(relx=0.5, rely=0.5, anchor="center")

        card = tk.Frame(outer, bg=C["panel"],
                        highlightthickness=1, highlightbackground=C["border"])
        card.pack()

        hdr = tk.Frame(card, bg=C["header"], pady=24, padx=48)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text="🔐", bg=C["header"], fg=C["accent"],
                 font=("Segoe UI Emoji", 30)).pack()
        tk.Label(hdr, text="Secure File System", bg=C["header"], fg=C["text"],
                 font=("Segoe UI", 16, "bold")).pack()
        tk.Label(hdr, text="Simulated Encrypted File System  ·  AES-128-CTR",
                 bg=C["header"], fg=C["muted"], font=("Segoe UI", 8)).pack(pady=(2, 0))

        tab_row = tk.Frame(card, bg=C["border"])
        tab_row.pack(fill=tk.X)
        self._tab_login_btn = tk.Button(
            tab_row, text="Login", relief="flat", bd=0, cursor="hand2",
            font=("Segoe UI", 10, "bold"), pady=10,
            command=lambda: self._auth_tab("login"))
        self._tab_login_btn.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._tab_signup_btn = tk.Button(
            tab_row, text="Sign Up", relief="flat", bd=0, cursor="hand2",
            font=("Segoe UI", 10, "bold"), pady=10,
            command=lambda: self._auth_tab("signup"))
        self._tab_signup_btn.pack(side=tk.LEFT, fill=tk.X, expand=True)

        form_outer = tk.Frame(card, bg=C["panel"])
        form_outer.pack(fill=tk.X)

        self._form_canvas = tk.Canvas(
            form_outer, bg=C["panel"], bd=0,
            highlightthickness=0, height=290)
        _form_sb = tk.Scrollbar(
            form_outer, orient="vertical",
            command=self._form_canvas.yview,
            width=10, troughcolor=C["panel"])
        self._form_canvas.configure(yscrollcommand=_form_sb.set)
        _form_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self._form_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self._form    = tk.Frame(self._form_canvas, bg=C["panel"], padx=40, pady=20)
        self._form_id = self._form_canvas.create_window(
            (0, 0), window=self._form, anchor="nw")

        def _update_scroll(*_):
            self._form_canvas.configure(scrollregion=self._form_canvas.bbox("all"))
        def _fit_width(e):
            self._form_canvas.itemconfigure(self._form_id, width=e.width)
        self._form.bind("<Configure>", _update_scroll)
        self._form_canvas.bind("<Configure>", _fit_width)

        def _auth_wheel(e):
            self._form_canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")
        self.bind_all("<MouseWheel>", _auth_wheel)

        self._auth_msg = tk.StringVar()
        self._auth_lbl = tk.Label(card, textvariable=self._auth_msg,
                                   bg=C["panel"], fg=C["red"],
                                   font=("Segoe UI", 9), wraplength=360)
        self._auth_lbl.pack(pady=(0, 16))

        self._auth_tab("login")

    def _auth_tab(self, which: str):
        active = C["accent"]; inactive = C["panel"]
        if which == "login":
            self._tab_login_btn.config(bg=active,    fg="white")
            self._tab_signup_btn.config(bg=inactive, fg=C["muted"])
        else:
            self._tab_login_btn.config(bg=inactive,  fg=C["muted"])
            self._tab_signup_btn.config(bg=active,   fg="white")
        for w in self._form.winfo_children():
            w.destroy()
        self._auth_msg.set("")
        (self._build_login if which == "login" else self._build_signup)(self._form)
        self._form_canvas.yview_moveto(0)

    def _entry(self, parent, label: str, show: str = "") -> tk.StringVar:
        tk.Label(parent, text=label, bg=C["panel"], fg=C["muted"],
                 font=("Segoe UI", 9), anchor="w").pack(fill=tk.X, pady=(8, 2))
        v = tk.StringVar()
        tk.Entry(parent, textvariable=v, bg=C["input"], fg=C["text"],
                 insertbackground=C["text"], show=show,
                 font=("Segoe UI", 11), relief="flat", bd=0,
                 highlightthickness=1, highlightcolor=C["accent"],
                 highlightbackground=C["border"]).pack(fill=tk.X, ipady=7)
        return v

    def _build_login(self, f):
        u = self._entry(f, "Username")
        p = self._entry(f, "Password", show="*")
        tk.Frame(f, bg=C["panel"], height=14).pack()
        FlatBtn(f, "Login  →", C["accent"],
                lambda: self._do_login(u.get(), p.get()),
                font=("Segoe UI", 11, "bold"), pady=10).pack(fill=tk.X)

    def _build_signup(self, f):
        u  = self._entry(f, "Username  (6-31 alphanumeric)")
        p  = self._entry(f, "Password  (9-31 chars, letters/digits/@#$%&*()-+=)", show="*")
        p2 = self._entry(f, "Confirm Password", show="*")
        tk.Frame(f, bg=C["panel"], height=6).pack()
        FlatBtn(f, "Create Account", C["green"],
                lambda: self._do_signup(u.get(), p.get(), p2.get()),
                font=("Segoe UI", 11, "bold"), pady=10).pack(fill=tk.X)

    def _do_login(self, u, p):
        if not u or not p:
            self._set_auth_err("Please enter your username and password"); return
        if core_login(u, p):
            self._user = u
            self._show_main()
        else:
            self._set_auth_err("Incorrect username or password")

    def _do_signup(self, u, p, p2):
        if not u or not p:
            self._set_auth_err("All fields are required"); return
        if p != p2:
            self._set_auth_err("Passwords do not match"); return
        ok, msg = core_signup(u, p)
        if ok:
            self._auth_lbl.configure(fg=C["green"])
            self._auth_msg.set(f"✓ {msg}  –  you can now log in")
            self._auth_tab("login")
        else:
            self._set_auth_err(msg)

    def _set_auth_err(self, msg: str):
        self._auth_lbl.configure(fg=C["red"])
        self._auth_msg.set(msg)

    # ─────────────────────────────────────────────────────────────────────────
    # Main screen
    # ─────────────────────────────────────────────────────────────────────────

    def _show_main(self):
        self.unbind_all("<MouseWheel>")
        for w in self.winfo_children():
            w.destroy()
        self.title(f"SEFS  ·  {self._user}")

        # ── top header ────────────────────────────────────────────────────────
        top = tk.Frame(self, bg=C["header"], pady=9, padx=16)
        top.pack(fill=tk.X, side=tk.TOP)
        tk.Label(top, text="🔐  SEFS", bg=C["header"], fg=C["text"],
                 font=("Segoe UI", 12, "bold")).pack(side=tk.LEFT)
        tk.Label(top, text=f"  ·  logged in as  {self._user}",
                 bg=C["header"], fg=C["muted"], font=("Segoe UI", 10)).pack(side=tk.LEFT)

        # Gap 1 & 2: account management buttons in header
        FlatBtn(top, "Logout", "#374151", self._logout,
                font=("Segoe UI", 9), padx=14, pady=4).pack(side=tk.RIGHT, padx=(6, 0))
        FlatBtn(top, "Delete Account", C["red"], self._op_delete_account,
                font=("Segoe UI", 9), padx=14, pady=4).pack(side=tk.RIGHT, padx=(6, 0))
        FlatBtn(top, "Change Password", C["accent"], self._op_change_password,
                font=("Segoe UI", 9), padx=14, pady=4).pack(side=tk.RIGHT, padx=(6, 0))

        tk.Frame(self, bg=C["border"], height=1).pack(fill=tk.X)

        # ── body ──────────────────────────────────────────────────────────────
        body = tk.Frame(self, bg=C["bg"])
        body.pack(fill=tk.BOTH, expand=True)

        sidebar = tk.Frame(body, bg=C["panel"], width=230)
        sidebar.pack(fill=tk.Y, side=tk.LEFT)
        sidebar.pack_propagate(False)
        self._build_sidebar(sidebar)

        tk.Frame(body, bg=C["border"], width=1).pack(fill=tk.Y, side=tk.LEFT)

        right = tk.Frame(body, bg=C["bg"])
        right.pack(fill=tk.BOTH, expand=True)
        self._build_ops(right)
        tk.Frame(right, bg=C["border"], height=1).pack(fill=tk.X)
        self._build_output(right)

        tk.Frame(self, bg=C["border"], height=1).pack(fill=tk.X)
        sbar = tk.Frame(self, bg=C["header"], pady=4, padx=12)
        sbar.pack(fill=tk.X)
        self._status = tk.StringVar(value="Ready")
        tk.Label(sbar, textvariable=self._status, bg=C["header"],
                 fg=C["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT)

        self._refresh_list()

    # ── Sidebar ───────────────────────────────────────────────────────────────

    def _build_sidebar(self, parent):
        hdr = tk.Frame(parent, bg=C["panel"], pady=10, padx=12)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text="My Files", bg=C["panel"], fg=C["text"],
                 font=("Segoe UI", 11, "bold")).pack(side=tk.LEFT)
        FlatBtn(hdr, "⟳", C["header"], self._refresh_list,
                font=("Segoe UI", 12), padx=7, pady=1).pack(side=tk.RIGHT)
        tk.Frame(parent, bg=C["border"], height=1).pack(fill=tk.X)

        lb_wrap = tk.Frame(parent, bg=C["panel"])
        lb_wrap.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        sb = tk.Scrollbar(lb_wrap, orient="vertical", width=8,
                          troughcolor=C["panel"], bg=C["border"])
        self._lb = tk.Listbox(
            lb_wrap, bg=C["input"], fg=C["text"],
            selectbackground=C["accent"], selectforeground="white",
            font=("Consolas", 10), relief="flat", bd=0,
            activestyle="none", highlightthickness=0,
            yscrollcommand=sb.set)
        sb.config(command=self._lb.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self._lb.pack(fill=tk.BOTH, expand=True)
        self._lb.bind("<<ListboxSelect>>", self._on_select)
        self._lb.bind("<MouseWheel>",
                      lambda e: self._lb.yview_scroll(int(-1*(e.delta/120)), "units"))

        tk.Frame(parent, bg=C["border"], height=1).pack(fill=tk.X)
        info = tk.Frame(parent, bg=C["panel"], padx=12, pady=10)
        info.pack(fill=tk.X)
        self._inf_name    = tk.StringVar(value="–")
        self._inf_size    = tk.StringVar(value="–")
        self._inf_status  = tk.StringVar(value="–")
        self._inf_chunks  = tk.StringVar(value="–")
        for lbl, var in [("Name",   self._inf_name),
                          ("Size",   self._inf_size),
                          ("Status", self._inf_status),
                          ("Chunks", self._inf_chunks)]:
            row = tk.Frame(info, bg=C["panel"])
            row.pack(fill=tk.X, pady=1)
            tk.Label(row, text=f"{lbl}:", bg=C["panel"], fg=C["muted"],
                     font=("Segoe UI", 8), width=7, anchor="w").pack(side=tk.LEFT)
            tk.Label(row, textvariable=var, bg=C["panel"], fg=C["text"],
                     font=("Consolas", 8), anchor="w").pack(side=tk.LEFT)

    def _refresh_list(self):
        self._lb.delete(0, "end")
        files = core_list(self._user)
        for name in files:
            self._lb.insert("end", f"  {name}")
        if not files:
            self._lb.insert("end", "  (no files yet)")
        self._inf_name.set("–"); self._inf_size.set("–")
        self._inf_status.set("–"); self._inf_chunks.set("–")
        self._status.set(f"{len(files)} file(s) belonging to {self._user}")

    def _on_select(self, _event=None):
        sel = self._lb.curselection()
        if not sel: return
        name = self._lb.get(sel[0]).strip()
        if not name or name.startswith("("): return
        all_files = _ld()
        if name not in all_files: return
        e = all_files[name]
        self._inf_name.set(name)
        sz, unit = core_size(self._user, name)
        self._inf_size.set(f"{sz} {unit}" if sz is not None else "–")
        locked = e.get("locked", False)
        self._inf_status.set("🔒 Encrypted" if locked else "🔓 Plaintext")
        self._inf_chunks.set(str(e.get("num_chunks", "–")) if locked else "–")

    def _selected(self) -> Optional[str]:
        sel = self._lb.curselection()
        if not sel: return None
        raw = self._lb.get(sel[0]).strip()
        return None if (not raw or raw.startswith("(")) else raw

    # ── Operation buttons ──────────────────────────────────────────────────────

    def _build_ops(self, parent):
        frame = tk.Frame(parent, bg=C["bg"], padx=18, pady=14)
        frame.pack(fill=tk.X)
        tk.Label(frame, text="File Operations", bg=C["bg"], fg=C["muted"],
                 font=("Segoe UI", 9, "bold")).grid(
                     row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))

        ops = [
            ("Create File",     C["green"],  self._op_create),
            ("Encrypt File",    C["amber"],  self._op_encrypt),
            ("Decrypt File",    C["accent"], self._op_decrypt),
            ("Read File",       C["sky"],    self._op_read),
            ("Write File",      C["purple"], self._op_write),
            ("Delete File",     C["red"],    self._op_delete),
            ("File Size",       C["slate"],  self._op_size),
            ("Integrity Check", C["amber"],  self._op_integrity),
            ("System Health",   C["green"],  self._op_health),
        ]
        for idx, (label, color, cmd) in enumerate(ops):
            r, c = divmod(idx, 3)
            FlatBtn(frame, label, color, cmd,
                    font=("Segoe UI", 9, "bold"),
                    padx=6, pady=10, width=15).grid(
                        row=r + 1, column=c, padx=5, pady=4, sticky="ew")
        for col in range(3):
            frame.columnconfigure(col, weight=1)

    # ── Output log ─────────────────────────────────────────────────────────────

    def _build_output(self, parent):
        hdr = tk.Frame(parent, bg=C["panel"], pady=6, padx=14)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text="Output Log", bg=C["panel"], fg=C["text"],
                 font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)
        FlatBtn(hdr, "Clear", "#374151", self._clear_log,
                font=("Segoe UI", 8), padx=10, pady=2).pack(side=tk.RIGHT)

        self._log_box = scrolledtext.ScrolledText(
            parent, bg=C["out_bg"], fg=C["out_inf"],
            insertbackground=C["out_inf"],
            font=("Consolas", 10), relief="flat", bd=0,
            state="disabled", padx=12, pady=10,
            wrap="word", highlightthickness=0)
        self._log_box.pack(fill=tk.BOTH, expand=True)
        self._log_box.bind("<MouseWheel>",
                           lambda e: self._log_box.yview_scroll(
                               int(-1*(e.delta/120)), "units"))
        self._log_box.tag_configure("ok",   foreground=C["out_ok"])
        self._log_box.tag_configure("err",  foreground=C["out_err"])
        self._log_box.tag_configure("info", foreground=C["out_inf"])
        self._log_box.tag_configure("key",  foreground=C["out_key"])
        self._log_box.tag_configure("head", foreground=C["out_hd"],
                                    font=("Consolas", 10, "bold"))
        self._log_box.tag_configure("warn", foreground=C["out_key"])

    def _log(self, text: str, tag: str = "info"):
        self._log_box.configure(state="normal")
        self._log_box.insert("end", text + "\n", tag)
        self._log_box.see("end")
        self._log_box.configure(state="disabled")

    def _log_sep(self):
        self._log("─" * 58, "info")

    def _clear_log(self):
        self._log_box.configure(state="normal")
        self._log_box.delete("1.0", "end")
        self._log_box.configure(state="disabled")

    def _set_status(self, msg: str):
        self._status.set(msg)

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _logout(self):
        if messagebox.askyesno("Logout", f"Log out as  {self._user}?", parent=self):
            self._show_auth()

    def _ask_name(self, title: str) -> Optional[str]:
        dlg = InputDialog(self, title, [("File name", "text")])
        if not dlg.result: return None
        return dlg.result["File name"].strip() or None

    def _get_name(self, title: str) -> Optional[str]:
        return self._selected() or self._ask_name(title)

    # ─────────────────────────────────────────────────────────────────────────
    # Account operations  (Gaps 1 & 2)
    # ─────────────────────────────────────────────────────────────────────────

    def _op_change_password(self):
        """Gap 2 — change_user_password."""
        dlg = InputDialog(self, "Change Password", [
            ("Current password",              "password"),
            ("New password  (9-31 chars)",    "password"),
            ("Confirm new password",          "password"),
        ])
        if not dlg.result: return
        old_p  = dlg.result["Current password"]
        new_p  = dlg.result["New password  (9-31 chars)"]
        conf_p = dlg.result["Confirm new password"]
        self._log_sep()
        self._log("▶  Change Password", "head")
        if new_p != conf_p:
            self._log("✗  New passwords do not match", "err"); return
        ok, msg = core_change_password(self._user, old_p, new_p)
        self._log(("✓  " if ok else "✗  ") + msg, "ok" if ok else "err")
        if ok:
            self._set_status("Password changed – please log in again")
            messagebox.showinfo("Password Changed",
                                "Password updated.\nPlease log in with your new password.",
                                parent=self)
            self._show_auth()

    def _op_delete_account(self):
        """Gap 1 — delete_user."""
        if not messagebox.askyesno(
                "Delete Account",
                f"Permanently delete account  '{self._user}'?\n\n"
                "All your files will remain on disk but your login will be removed.\n"
                "This cannot be undone.",
                parent=self):
            return
        dlg = InputDialog(self, "Confirm: Delete Account", [
            ("Enter your password to confirm", "password"),
        ])
        if not dlg.result: return
        pwd = dlg.result["Enter your password to confirm"]
        self._log_sep()
        self._log(f"▶  Delete Account: {self._user}", "head")
        ok, msg = core_delete_user(self._user, pwd)
        self._log(("✓  " if ok else "✗  ") + msg, "ok" if ok else "err")
        if ok:
            self._set_status("Account deleted")
            messagebox.showinfo("Account Deleted",
                                f"Account '{self._user}' has been removed.",
                                parent=self)
            self._show_auth()

    # ─────────────────────────────────────────────────────────────────────────
    # File operations
    # ─────────────────────────────────────────────────────────────────────────

    def _op_create(self):
        dlg = InputDialog(self, "Create File", [
            ("File name  (1-20 alphanumeric chars)", "text"),
            ("Content", "textarea"),
        ])
        if not dlg.result: return
        name    = dlg.result["File name  (1-20 alphanumeric chars)"].strip()
        content = dlg.result["Content"]
        self._log_sep()
        self._log(f"▶  Create File: {name!r}", "head")
        ok, msg = core_create(self._user, name, content)
        self._log(("✓  " if ok else "✗  ") + msg, "ok" if ok else "err")
        if ok:
            self._refresh_list()
            self._set_status(f"Created '{name}'")

    def _op_encrypt(self):
        """Gaps 5+6+7+8: random chunks, 1024-byte padding, multi-chunk, master list."""
        name = self._get_name("Encrypt File")
        if not name: return
        self._log_sep()
        self._log(f"▶  Encrypt File: {name!r}", "head")
        ok, msg = core_encrypt(self._user, name)
        if not ok:
            self._log(f"✗  {msg}", "err"); return
        self._log(f"✓  {msg}", "ok")
        files = _ld()
        if name in files:
            e = files[name]
            self._log(f"   chunks   : {e.get('num_chunks',1)}", "info")
            self._log(f"   file_size: {e.get('file_size',0)} bytes", "info")
            for i, c in enumerate(e.get("chunks", []), 1):
                self._log(f"   chunk {i:02d} : name={c['name']}  size={c['content_size']}B", "key")
        self._log("   Keys stored in metadata – no manual save needed", "warn")
        self._refresh_list()
        self._set_status(f"Encrypted '{name}'")

    def _op_decrypt(self):
        """Gap 4: decrypt uses stored key — no Key/IV input required."""
        name = self._get_name("Decrypt File")
        if not name: return
        self._log_sep()
        self._log(f"▶  Decrypt File: {name!r}", "head")
        plain, err = core_decrypt(self._user, name)
        if err:
            self._log(f"✗  {err}", "err"); return
        self._log("✓  Decrypted successfully", "ok")
        saved = os.path.join(DECRYPTED_DIR, name)
        self._log(f"   Saved to : {saved}", "info")
        preview = plain if len(plain) <= 200 else plain[:200] + "…"
        self._log(f"   Content  : {preview!r}", "info")
        self._set_status(f"Decrypted '{name}'")

    def _op_read(self):
        """Gap 3: read_from_file(position, length) — returns plaintext at offset."""
        name = self._get_name("Read File")
        if not name: return
        files = _ld()
        file_size = files.get(name, {}).get("file_size", 0) if name in files else 0
        dlg = InputDialog(self, f"Read File: {name}", [
            (f"Start position  (0 – {file_size}  bytes)", "text"),
            ("Length  (bytes to read,  0 = rest of file)", "text"),
        ])
        if not dlg.result: return
        pos_key = f"Start position  (0 – {file_size}  bytes)"
        len_key = "Length  (bytes to read,  0 = rest of file)"
        try:
            pos = int(dlg.result[pos_key].strip() or "0")
            length = int(dlg.result[len_key].strip() or "0")
        except ValueError:
            messagebox.showerror("Error", "Position and length must be integers", parent=self)
            return
        if pos < 0 or length < 0:
            messagebox.showerror("Error", "Position and length must be ≥ 0", parent=self)
            return
        self._log_sep()
        self._log(f"▶  Read File: {name!r}  pos={pos}  len={length if length > 0 else 'all'}", "head")
        data, err = core_read(self._user, name, pos, length)
        if err:
            self._log(f"✗  {err}", "err"); return
        self._log(f"✓  Read {len(data)} byte(s) from position {pos}", "ok")
        display = data if len(data) <= 300 else data[:300] + "…"
        self._log(f"   {display!r}", "info")
        self._set_status(f"Read '{name}' pos={pos} len={len(data)}")

    def _op_write(self):
        """Gaps 5+6+7+8: re-encrypts all chunks; no key returned to user."""
        name = self._get_name("Write File")
        if not name: return
        files = _ld()
        file_size = files.get(name, {}).get("file_size", 0) if name in files else 0
        hint = f"0 = start  |  {file_size} = append"
        dlg  = InputDialog(self, f"Write to: {name}", [
            (f"Byte offset  ({hint})", "text"),
            ("New content", "textarea"),
        ])
        if not dlg.result: return
        pos_str = dlg.result[f"Byte offset  ({hint})"].strip() or "0"
        try:
            pos = int(pos_str)
        except ValueError:
            messagebox.showerror("Error", "Position must be an integer", parent=self)
            return
        if pos < 0:
            messagebox.showerror("Error", "Position must be ≥ 0", parent=self)
            return
        content = dlg.result["New content"]
        self._log_sep()
        self._log(f"▶  Write File: {name!r}  offset={pos}  patch={len(content)} byte(s)", "head")
        ok, msg = core_write(self._user, name, pos, content)
        if not ok:
            self._log(f"✗  {msg}", "err"); return
        self._log(f"✓  {msg}", "ok")
        self._log("   Keys rotated automatically – stored in metadata", "warn")
        self._refresh_list()
        self._set_status(f"Wrote to '{name}' at offset {pos}")

    def _op_delete(self):
        name = self._get_name("Delete File")
        if not name: return
        if not messagebox.askyesno(
                "Confirm Delete",
                f"Permanently delete  '{name}' ?\n\nThis cannot be undone.",
                parent=self):
            return
        self._log_sep()
        self._log(f"▶  Delete File: {name!r}", "head")
        ok, msg = core_delete(self._user, name)
        self._log(("✓  " if ok else "✗  ") + msg, "ok" if ok else "err")
        if ok:
            self._refresh_list()
            self._set_status(f"Deleted '{name}'")

    def _op_size(self):
        name = self._get_name("File Size")
        if not name: return
        self._log_sep()
        self._log(f"▶  File Size: {name!r}", "head")
        sz, unit = core_size(self._user, name)
        if sz is None:
            self._log(f"✗  {unit}", "err"); return
        self._log(f"✓  {sz} {unit}", "ok")
        self._set_status(f"'{name}': {sz} {unit}")

    def _op_integrity(self):
        name = self._get_name("Integrity Check")
        if not name: return
        self._log_sep()
        self._log(f"▶  Integrity Check: {name!r}", "head")
        ok, msg = core_integrity(self._user, name)
        self._log(msg, "ok" if ok else "err")
        self._set_status(f"Integrity: {'OK' if ok else 'FAILED'} for '{name}'")

    def _op_health(self):
        self._log_sep()
        self._log("▶  System Health Check", "head")
        rows, all_ok = core_health()
        if not rows:
            self._log("   (no files in registry)", "info")
        else:
            for fname, ok, msg in rows:
                if ok is None:
                    self._log(f"   [SKIP]  {fname}: {msg}", "info")
                elif ok:
                    self._log(f"   [OK]    {fname}: {msg}", "ok")
                else:
                    self._log(f"   [FAIL]  {fname}: {msg}", "err")
        self._log(
            "✓  All files healthy" if all_ok else "✗  One or more files FAILED!",
            "ok" if all_ok else "err")
        self._set_status("System Health: OK" if all_ok else "System Health: ISSUES FOUND")


# ═════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = SEFSApp()
    app.mainloop()
