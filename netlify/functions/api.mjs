// Backend for the novel library, running as a Netlify Function.
// Data and files are kept in Netlify Blobs (built in, no database to set up).
//
// Environment variables (Site settings -> Environment variables):
//   ADMIN_PASSWORD  required, the password used to add / edit / delete novels
//   SESSION_SECRET  optional, extra secret used to sign login tokens
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const CLASSES = ["5-1", "5-2", "5-3", "5-4", "5-5"];
const FILE_TYPES = new Set(["application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp"]);
const MAX_FILE = 20 * 1024 * 1024;
const MAX_CHUNK = 4 * 1024 * 1024;
const MAX_CHUNKS = 10;
const ID = /^[a-f0-9]{32}$/;
const TOKEN_DAYS = 30;

const library = () => getStore({ name: "library", consistency: "strong" });
const files = () => getStore({ name: "files", consistency: "strong" });

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
const fail = (status, error) => json({ error }, status);

/* ---------- auth ---------- */
const secret = () => (process.env.SESSION_SECRET || "") + "|" + (process.env.ADMIN_PASSWORD || "");
const sign = (payload) => crypto.createHmac("sha256", secret()).update(payload).digest("base64url");
function makeToken() {
  const exp = String(Date.now() + TOKEN_DAYS * 86400000);
  return exp + "." + sign(exp);
}
function validToken(token) {
  if (!process.env.ADMIN_PASSWORD || !token) return false;
  const [exp, sig] = token.split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const a = Buffer.from(sig), b = Buffer.from(sign(exp));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function isAdmin(req) {
  const h = req.headers.get("authorization") || "";
  return validToken(h.startsWith("Bearer ") ? h.slice(7) : "");
}
function samePassword(input) {
  const a = crypto.createHash("sha256").update(String(input)).digest();
  const b = crypto.createHash("sha256").update(String(process.env.ADMIN_PASSWORD)).digest();
  return crypto.timingSafeEqual(a, b);
}

/* ---------- novels ---------- */
async function readNovels() {
  return (await library().get("novels", { type: "json" })) || [];
}
const str = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");
function cleanNovel(body) {
  if (!CLASSES.includes(body.cls)) return null;
  const title = str(body.title, 200);
  if (!title) return null;
  const images = Array.isArray(body.images) ? body.images.filter((x) => ID.test(x)).slice(0, 20) : [];
  const pdfs = Array.isArray(body.pdfs)
    ? body.pdfs
        .filter((p) => p && ID.test(p.id))
        .map((p) => ({ id: p.id, name: str(p.name, 200) || "นิยาย.pdf", size: Number(p.size) || 0 }))
        .slice(0, 20)
    : [];
  return { cls: body.cls, title, author: str(body.author, 120), synopsis: str(body.synopsis, 4000), images, pdfs };
}

async function removeFile(id) {
  const st = files();
  const meta = await st.get(id + "/meta", { type: "json" });
  const n = meta ? meta.chunks : MAX_CHUNKS;
  for (let i = 0; i < n; i++) await st.delete(id + "/c" + i);
  await st.delete(id + "/meta");
}

/* ---------- handler ---------- */
export default async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api/, "").replace(/\/+$/, "") || "/";
  const method = req.method;

  try {
    if (path === "/login" && method === "POST") {
      if (!process.env.ADMIN_PASSWORD) return fail(500, "ยังไม่ได้ตั้งค่า ADMIN_PASSWORD บน Netlify");
      const body = await req.json().catch(() => ({}));
      if (!samePassword(body.password ?? "")) {
        await new Promise((r) => setTimeout(r, 700));
        return fail(401, "รหัสผ่านไม่ถูกต้อง");
      }
      return json({ token: makeToken() });
    }

    if (path === "/me" && method === "GET") return isAdmin(req) ? json({ ok: true }) : fail(401, "unauthorized");

    if (path === "/novels" && method === "GET") {
      const list = await readNovels();
      return json(list.sort((a, b) => (a.order || 0) - (b.order || 0)));
    }

    let m = path.match(/^\/file\/([a-f0-9]{32})$/);
    if (m && method === "GET") {
      const id = m[1];
      const st = files();
      const meta = await st.get(id + "/meta", { type: "json" });
      if (!meta) return fail(404, "not found");
      let i = 0;
      const body = new ReadableStream({
        async pull(controller) {
          if (i >= meta.chunks) return controller.close();
          const buf = await st.get(id + "/c" + i, { type: "arrayBuffer" });
          if (!buf) return controller.error(new Error("missing chunk"));
          i++;
          controller.enqueue(new Uint8Array(buf));
        },
      });
      return new Response(body, {
        headers: {
          "content-type": meta.type,
          "content-length": String(meta.size),
          "content-disposition": "inline; filename*=UTF-8''" + encodeURIComponent(meta.name || "file"),
          "cache-control": "public, max-age=31536000, immutable",
          "x-content-type-options": "nosniff",
        },
      });
    }

    // Everything below changes data: admin only.
    if (!isAdmin(req)) return fail(401, "ต้องเข้าสู่ระบบแอดมินก่อน");

    if (path === "/chunk" && method === "POST") {
      const id = url.searchParams.get("id") || "";
      const i = Number(url.searchParams.get("i"));
      if (!ID.test(id) || !Number.isInteger(i) || i < 0 || i >= MAX_CHUNKS) return fail(400, "bad request");
      const buf = await req.arrayBuffer();
      if (!buf.byteLength || buf.byteLength > MAX_CHUNK) return fail(400, "ส่วนของไฟล์ใหญ่เกินกำหนด");
      await files().set(id + "/c" + i, buf);
      return json({ ok: true });
    }

    if (path === "/finish" && method === "POST") {
      const b = await req.json().catch(() => ({}));
      const size = Number(b.size), chunks = Number(b.chunks);
      if (!ID.test(b.id) || !FILE_TYPES.has(b.type)) return fail(400, "ชนิดไฟล์ไม่รองรับ");
      if (!(size > 0 && size <= MAX_FILE)) return fail(400, "ไฟล์ใหญ่เกิน 20 MB");
      if (!Number.isInteger(chunks) || chunks < 1 || chunks > MAX_CHUNKS) return fail(400, "bad request");
      const st = files();
      const listed = await st.list({ prefix: b.id + "/c" });
      if (listed.blobs.length !== chunks) return fail(400, "อัปโหลดไม่ครบ ลองใหม่อีกครั้ง");
      await st.setJSON(b.id + "/meta", { type: b.type, size, chunks, name: str(b.name, 200) });
      return json({ id: b.id });
    }

    if (path === "/novel" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      const data = cleanNovel(body);
      if (!data) return fail(400, "ข้อมูลไม่ครบ ต้องมีห้องและชื่อเรื่อง");
      const list = await readNovels();
      const idx = ID.test(body.id || "") ? list.findIndex((n) => n.id === body.id) : -1;
      let novel;
      if (idx >= 0) {
        novel = { ...list[idx], ...data, updatedAt: Date.now() };
        list[idx] = novel;
      } else {
        novel = { id: crypto.randomBytes(16).toString("hex"), order: Date.now(), ...data, updatedAt: Date.now() };
        list.push(novel);
      }
      await library().setJSON("novels", list);
      return json(novel);
    }

    m = path.match(/^\/novel\/([a-f0-9]{32})$/);
    if (m && method === "DELETE") {
      const list = await readNovels();
      const novel = list.find((n) => n.id === m[1]);
      if (!novel) return json({ deleted: false });
      await library().setJSON("novels", list.filter((n) => n.id !== m[1]));
      const ids = [...novel.images, ...novel.pdfs.map((p) => p.id)];
      for (const id of ids) await removeFile(id);
      return json({ deleted: true });
    }

    m = path.match(/^\/file\/([a-f0-9]{32})$/);
    if (m && method === "DELETE") {
      await removeFile(m[1]);
      return json({ deleted: true });
    }

    return fail(404, "not found");
  } catch (e) {
    console.error(e);
    return fail(500, "เซิร์ฟเวอร์ขัดข้อง ลองอีกครั้ง");
  }
};

export const config = { path: "/api/*" };
