#!/usr/bin/env python3
"""게임 HTML을 잠가서 data/ 에 넣는 도구. 비밀번호는 SITE_PW 환경변수로만 받는다(저장소에 적지 않는다).

  SITE_PW=... python3 tools/pack.py add ID 게임.html 표지.jpg "제목" "DSC Lesson 7" DSC1,DSC2
  SITE_PW=... python3 tools/pack.py levels ID DSC1        # 레벨만 바꾸기
  SITE_PW=... python3 tools/pack.py remove ID
  SITE_PW=... python3 tools/pack.py list
  SITE_PW=... python3 tools/pack.py export ID 나올파일.html # 잠긴 게임을 다시 꺼내기
  SITE_PW=... NEW_PW=... python3 tools/pack.py password   # 비밀번호 바꾸기
"""
import base64, hashlib, json, os, sys
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

D = Path(__file__).resolve().parent.parent / "data"
ITER = 600_000
LEVELS = [a + n for a in ("DSC", "DSD", "LSA", "LSB", "LSC", "LSD") for n in "12"]
b64, ub64 = lambda b: base64.b64encode(b).decode(), base64.b64decode
enc = lambda k, b: (iv := os.urandom(12)) + AESGCM(k).encrypt(iv, b, None)
dec = lambda k, b: AESGCM(k).decrypt(b[:12], b[12:], None)
derive = lambda pw, salt, it: hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, it, 32)

def save_key(pw, key):
    salt = os.urandom(16)
    (D / "lock.json").write_text(json.dumps({"salt": b64(salt), "iter": ITER, "key": b64(enc(derive(pw, salt, ITER), key))}))

def main():
    if len(sys.argv) < 2: sys.exit(__doc__)
    pw = os.environ.get("SITE_PW") or sys.exit("SITE_PW 환경변수에 비밀번호를 넣어 주세요.")
    (D / "books").mkdir(parents=True, exist_ok=True); (D / "covers").mkdir(exist_ok=True)
    if (D / "lock.json").exists():
        L = json.loads((D / "lock.json").read_text())
        try: key = dec(derive(pw, ub64(L["salt"]), L["iter"]), ub64(L["key"]))
        except InvalidTag: sys.exit("비밀번호가 맞지 않아요.")
        cat = json.loads(dec(key, (D / "catalog.bin").read_bytes()))
    else:
        key, cat = os.urandom(32), {"books": []}; save_key(pw, key)
    cmd, a = sys.argv[1], sys.argv[2:]
    find = lambda i: next((b for b in cat["books"] if b["id"] == i), None) or sys.exit(f"{i} 책이 없어요.")
    def levels(s):
        v = s.split(","); bad = [x for x in v if x not in LEVELS]
        if bad: sys.exit(f"없는 레벨: {bad}. 가능한 레벨: {LEVELS}")
        return v
    if cmd == "add":
        i, html, cover, title, lesson, lv = a; lv = levels(lv)
        h, c = Path(html).read_bytes(), Path(cover).read_bytes()
        (D / "books" / f"{i}.bin").write_bytes(enc(key, h)); (D / "covers" / f"{i}.bin").write_bytes(enc(key, c))
        new = {"id": i, "title": title, "lesson": lesson, "levels": lv, "v": hashlib.sha256(key + h + c).hexdigest()[:10]}
        old = [k for k, b in enumerate(cat["books"]) if b["id"] == i]
        if old: cat["books"][old[0]] = new
        else: cat["books"].append(new)
    elif cmd == "levels": find(a[0])["levels"] = levels(a[1])
    elif cmd == "remove":
        cat["books"].remove(find(a[0])); (D / "books" / f"{a[0]}.bin").unlink(); (D / "covers" / f"{a[0]}.bin").unlink()
    elif cmd == "export": find(a[0]); Path(a[1]).write_bytes(dec(key, (D / "books" / f"{a[0]}.bin").read_bytes())); return
    elif cmd == "password": save_key(os.environ.get("NEW_PW") or sys.exit("NEW_PW 환경변수에 새 비밀번호를 넣어 주세요."), key); return print("비밀번호를 바꿨어요.")
    elif cmd != "list": sys.exit(__doc__)
    if cmd != "list": (D / "catalog.bin").write_bytes(enc(key, json.dumps(cat, ensure_ascii=False).encode()))
    for b in cat["books"]: print(b["id"], "|", b["title"], "|", b["lesson"], "|", ",".join(b["levels"]))
main()
