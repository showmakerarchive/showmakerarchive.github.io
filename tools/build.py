#!/usr/bin/env python3
"""b.stage player archive builder (posts + reactions + star comments).

Same encryption scheme as the Lucid archive:
  password --PBKDF2-SHA256--> KEK --AES-GCM--> wraps random master key MK (vault/meta.json)
  site data JSON and every media file are AES-GCM encrypted with MK.
IVs are derived from MK + content, so rebuilding unchanged content gives identical files.

usage: build.py DATA_JSON SRC_DIR OUT_DIR --name NAME --self-id STAR_ID [--limit N]
  SRC_DIR holds media/<postId>_NN.<ext> and avatars/<starId>.<ext>
password comes from env ARCHIVE_PASSWORD.
"""
import argparse, base64, hashlib, hmac, json, os, shutil, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 600_000
AAD = b"lucid-archive"  # fixed tag the page checks when unwrapping the key
HERE = os.path.dirname(os.path.abspath(__file__))


def b64(b): return base64.b64encode(b).decode()
def kek_from(pw, salt, it=ITER): return PBKDF2HMAC(hashes.SHA256(), 32, salt, it).derive(pw.encode())


def enc(mk, tag, data):
    iv = hmac.new(mk, tag.encode() + hashlib.sha256(data).digest(), hashlib.sha256).digest()[:12]
    return iv + AESGCM(mk).encrypt(iv, data, None)


def opaque(mk, name): return hmac.new(mk, b"name:" + name.encode(), hashlib.sha256).hexdigest()[:24]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data"); ap.add_argument("src"); ap.add_argument("out")
    ap.add_argument("--name", required=True); ap.add_argument("--self-id", required=True)
    ap.add_argument("--limit", type=int); ap.add_argument("--nick")
    a = ap.parse_args()
    pw = os.environ.get("ARCHIVE_PASSWORD") or sys.exit("ARCHIVE_PASSWORD not set")

    vault = os.path.join(a.out, "vault"); os.makedirs(vault, exist_ok=True)
    meta_path = os.path.join(vault, "meta.json")
    if os.path.exists(meta_path):
        meta = json.load(open(meta_path))
        w = base64.b64decode(meta["wrapped"])
        try:
            mk = AESGCM(kek_from(pw, base64.b64decode(meta["salt"]), meta["iter"])).decrypt(w[:12], w[12:], AAD)
        except Exception:
            sys.exit("existing vault uses a different password")
    else:
        mk, salt, iv = os.urandom(32), os.urandom(16), os.urandom(12)
        meta = {"v": 1, "iter": ITER, "salt": b64(salt),
                "wrapped": b64(iv + AESGCM(kek_from(pw, salt)).encrypt(iv, mk, AAD))}

    D = json.load(open(a.data))
    media_dir = os.path.join(a.src, "media"); av_dir = os.path.join(a.src, "avatars")
    mfiles = {f.rsplit(".", 1)[0]: f for f in os.listdir(media_dir)}
    afiles = {f.rsplit(".", 1)[0]: f for f in os.listdir(av_dir)} if os.path.isdir(av_dir) else {}

    mdir = os.path.join(vault, "m")
    if os.path.exists(mdir): shutil.rmtree(mdir)
    os.makedirs(mdir)
    count = {"media": 0}

    def put(fname, mime="image/jpeg"):
        data = open(os.path.join(media_dir, fname), "rb").read()
        name = opaque(mk, fname)
        open(os.path.join(mdir, name + ".bin"), "wb").write(enc(mk, fname, data))
        count["media"] += 1
        return {"f": name, "t": mime}

    def imgs_of(pid, n): return [put(mfiles[f"{pid}_{i + 1:02d}"]) for i in range(n)]

    def cm(c):
        return {"id": c.get("id"), "at": c["at"], "by": c.get("by") or "", "byId": c.get("byId") or a.self_id, "body": c.get("body") or "",
                "parentBody": c.get("parentBody"), "parentBy": c.get("parentBy")}

    posts = sorted(D["posts"], key=lambda p: p["publishedAt"], reverse=True)
    if a.limit: posts = posts[:a.limit]
    out_posts = [{"id": p["id"], "at": p["publishedAt"], "body": (p.get("body") or "").rstrip(),
                  "images": imgs_of(p["id"], len(p.get("images") or [])), "video": None,
                  "reactions": p.get("reactions") or {}, "commentCount": p.get("commentCount"),
                  "comments": [cm(c) for c in p.get("starComments") or []]} for p in posts]

    other = []
    for o in sorted(D.get("otherComments") or [], key=lambda o: o["postAt"], reverse=True):
        other.append({"postId": o["postId"], "postAuthor": o["postAuthor"], "postAuthorId": o["postAuthorId"],
                      "postAt": o["postAt"], "postBody": (o.get("postBody") or "").rstrip(),
                      "images": imgs_of(o["postId"], len(o.get("postImages") or [])),
                      "mine": [cm({**c, "by": a.nick or a.name, "byId": a.self_id}) for c in o["mine"]]})

    avatars = {k: b64(open(os.path.join(av_dir, f), "rb").read()) for k, f in afiles.items()}
    self_avatar = avatars.get(a.self_id) or ""
    payload = {"name": a.name, "nick": a.nick or a.name, "selfId": a.self_id, "avatar": self_avatar, "avatars": avatars,
               "posts": out_posts, "other": other}
    open(os.path.join(vault, "data.bin"), "wb").write(
        enc(mk, "data", json.dumps(payload, ensure_ascii=False).encode()))
    json.dump(meta, open(meta_path, "w"), indent=1)
    shutil.copy(os.path.join(HERE, "index.html"), os.path.join(a.out, "index.html"))
    open(os.path.join(a.out, ".nojekyll"), "w").close()
    print(f"posts={len(out_posts)} other={len(other)} media={count['media']} avatars={len(avatars)}")


if __name__ == "__main__":
    main()
