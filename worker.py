#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PagePoster cloud worker: รันบน GitHub Actions ทุก ~5 นาที
อ่านคิว Instagram ที่เข้ารหัสไว้ (queue.enc) แล้วโพสต์โพสต์ที่ถึงเวลา
ผลลัพธ์เขียนกลับใน status.enc (เข้ารหัสเช่นกัน)

ข้อความ, โทเคน และ ID ต่าง ๆ ถูกเข้ารหัสด้วยกุญแจใน GitHub Secret ชื่อ PAGEPOSTER_KEY
log ของ GitHub Actions ในรีโพสาธารณะ ใครก็เห็นได้ จึงห้าม print ข้อมูลจริงออกมา
"""
import base64
import glob
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

GRAPH = "https://graph.facebook.com/v26.0"
HERE = os.path.dirname(os.path.abspath(__file__))
QUEUE_GLOB = os.path.join(HERE, "queue*.enc")  # หนึ่งไฟล์ต่อหนึ่งเครื่อง Mac
STATUS = os.path.join(HERE, "status.enc")


# ---------------------------------------------------------------- crypto (เหมือนใน app.py)
def _keys(secret):
    k = hashlib.sha256(secret.strip().encode("utf-8")).digest()
    return hmac.new(k, b"enc", hashlib.sha256).digest(), hmac.new(k, b"mac", hashlib.sha256).digest()


def _stream(key, nonce, n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def seal(secret, obj):
    ek, mk = _keys(secret)
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(data, _stream(ek, nonce, len(data))))
    tag = hmac.new(mk, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(b"PP1" + nonce + tag + ct).decode("ascii")


def unseal(secret, text):
    raw = base64.b64decode(text.strip())
    if raw[:3] != b"PP1":
        raise ValueError("bad format")
    nonce, tag, ct = raw[3:19], raw[19:51], raw[51:]
    ek, mk = _keys(secret)
    if not hmac.compare_digest(tag, hmac.new(mk, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("wrong key or corrupted data")
    return json.loads(bytes(a ^ b for a, b in zip(ct, _stream(ek, nonce, len(ct)))).decode("utf-8"))


# ---------------------------------------------------------------- graph
class GraphError(Exception):
    pass


def graph(method, path, token, params=None):
    url = GRAPH + path
    data = None
    if method == "GET":
        if params:
            url += "?" + urllib.parse.urlencode(params)
    else:
        data = urllib.parse.urlencode(params or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read().decode("utf-8")).get("error", {})
        except Exception:
            err = {}
        raise GraphError("[%s/%s] %s" % (err.get("code"), err.get("error_subcode"),
                                         err.get("error_user_msg") or err.get("message") or e.reason))


def wait_container(cid, tok):
    for _ in range(60):
        st = graph("GET", "/%s" % cid, tok, {"fields": "status_code,status"})
        if st.get("status_code") in ("FINISHED", "PUBLISHED"):
            return
        if st.get("status_code") in ("ERROR", "EXPIRED"):
            raise GraphError("Instagram ประมวลผลรูปไม่สำเร็จ: %s" % st.get("status"))
        time.sleep(3)
    raise GraphError("Instagram ประมวลผลรูปนานเกินไป")


def already_posted(page, post, exclude=()):
    """กันโพสต์ซ้ำ: ถ้า IG มีโพสต์ข้อความเดียวกันขึ้นไปแล้วตั้งแต่เวลาที่ตั้งไว้ ไม่ต้องโพสต์อีก"""
    import datetime
    key = " ".join((post.get("caption") or "").split())[:300]
    if not key:
        return None
    try:
        r = graph("GET", "/%s/media" % page["ig_id"], page["token"], {"fields": "id,caption,timestamp", "limit": "15"})
    except GraphError:
        return None
    for m in r.get("data", []):
        try:
            ts = datetime.datetime.strptime(m.get("timestamp", ""), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except ValueError:
            continue
        if m["id"] in exclude:  # เป็นผลของโพสต์อื่น (ข้อความซ้ำแต่คนละโพสต์)
            continue
        if ts >= post.get("time", 0) - 120 and " ".join((m.get("caption") or "").split())[:300] == key:
            return m["id"]
    return None


CLAIMED = set()  # รหัสโพสต์ IG ที่โพสต์อื่นใช้ไปแล้ว (ตั้งค่าใน main)


def publish(page, post):
    tok, ig = page["token"], page["ig_id"]
    dup = already_posted(page, post, CLAIMED)
    if dup:
        return dup
    urls = []
    for pid in post["photo_ids"]:
        imgs = graph("GET", "/%s" % pid, tok, {"fields": "images"}).get("images", [])
        if not imgs:
            raise GraphError("ไม่พบรูปที่อัปโหลดไว้ (อาจถูกลบ)")
        urls.append(max(imgs, key=lambda x: int(x.get("width", 0)))["source"])
    if len(urls) == 1:
        cid = graph("POST", "/%s/media" % ig, tok, {"image_url": urls[0], "caption": post["caption"]})["id"]
    else:
        kids = []
        for u in urls:
            c = graph("POST", "/%s/media" % ig, tok, {"image_url": u, "is_carousel_item": "true"})["id"]
            wait_container(c, tok)
            kids.append(c)
        cid = graph("POST", "/%s/media" % ig, tok, {"media_type": "CAROUSEL", "children": ",".join(kids),
                                                    "caption": post["caption"]})["id"]
    wait_container(cid, tok)
    rid = graph("POST", "/%s/media_publish" % ig, tok, {"creation_id": cid})["id"]
    for pid in post["photo_ids"]:  # ลบรูปชั่วคราวบนเพจ
        try:
            graph("DELETE", "/%s" % pid, tok)
        except GraphError:
            pass
    return rid


def _photo_url(pid, tok):
    imgs = graph("GET", "/%s" % pid, tok, {"fields": "images"}).get("images", [])
    if not imgs:
        raise GraphError("ไม่พบรูปที่อัปโหลดไว้ (อาจถูกลบ)")
    return max(imgs, key=lambda x: int(x.get("width", 0)))["source"]


def publish_ig_story(page, post):
    tok, ig = page["token"], page["ig_id"]
    rid = ""
    done = post.setdefault("_done", [])
    for pid in post["photo_ids"]:
        if pid in done:
            continue
        cid = graph("POST", "/%s/media" % ig, tok, {"image_url": _photo_url(pid, tok), "media_type": "STORIES"})["id"]
        wait_container(cid, tok)
        rid = graph("POST", "/%s/media_publish" % ig, tok, {"creation_id": cid})["id"]
        done.append(pid)
    for pid in post["photo_ids"]:
        try:
            graph("DELETE", "/%s" % pid, tok)
        except GraphError:
            pass
    return rid


def publish_fb_story(page, page_id, post):
    tok = page["token"]
    rid = ""
    for pid in post["photo_ids"]:
        r = graph("POST", "/%s/photo_stories" % page_id, tok, {"photo_id": pid})
        rid = r.get("post_id") or r.get("id") or pid
    return rid


def run_item(pages, post):
    page = pages[post["page_id"]]
    kind = post.get("kind", "ig")
    if kind == "igs":
        return publish_ig_story(page, post)
    if kind == "fbs":
        return publish_fb_story(page, post["page_id"], post)
    return publish(page, post)


def main():
    key = os.environ.get("PAGEPOSTER_KEY", "")
    if not key:
        print("ยังไม่ได้ตั้ง Secret PAGEPOSTER_KEY")
        return 1
    q = {"pages": {}, "posts": []}
    files = sorted(glob.glob(QUEUE_GLOB))
    for path in files:
        try:
            part = unseal(key, open(path).read())
        except ValueError:
            print("ถอดรหัสคิวไม่ได้: กุญแจใน Secret ไม่ตรงกับในโปรแกรม")
            return 1
        q["pages"].update(part.get("pages", {}))
        q.setdefault("claimed", []).extend(part.get("claimed", []))
        seen = {p["id"] for p in q["posts"]}
        q["posts"] += [p for p in part.get("posts", []) if p["id"] not in seen]
    if not files:
        print("ยังไม่มีคิว")
        return 0
    status = unseal(key, open(STATUS).read()) if os.path.exists(STATUS) else {}
    now = time.time()
    due = [p for p in q.get("posts", []) if p["time"] <= now and status.get(p["id"], {}).get("state") != "done"
           and status.get(p["id"], {}).get("tries", 0) < 3]
    CLAIMED.update(v.get("result") for v in status.values() if v.get("state") == "done" and v.get("result"))
    for m in q.get("claimed", []):
        CLAIMED.add(m)
    print("ถึงเวลา %d โพสต์ (จากทั้งหมด %d)" % (len(due), len(q.get("posts", []))))
    changed = False
    for n, post in enumerate(due, 1):
        st = status.setdefault(post["id"], {"tries": 0})
        st["tries"] = st.get("tries", 0) + 1
        try:
            st.update(state="done", result=run_item(q["pages"], post), msg="")
            CLAIMED.add(st["result"])
            print("โพสต์ที่ %d: สำเร็จ" % n)
        except Exception as e:
            st.update(state="error", msg=str(e))
            print("โพสต์ที่ %d: ผิดพลาด (ดูรายละเอียดในโปรแกรมบน Mac)" % n)
        st["at"] = int(time.time())
        changed = True
    if changed:
        with open(STATUS, "w") as f:
            f.write(seal(key, status))
    return 0


if __name__ == "__main__":
    sys.exit(main())
