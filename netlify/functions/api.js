import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const J = (d, s = 200) =>
  new Response(JSON.stringify(d), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

const secret = () => process.env.ADMIN_PASSWORD || "";
const sign = (exp) => crypto.createHmac("sha256", secret()).update(String(exp)).digest("hex");
const mkToken = () => {
  const exp = Date.now() + 12 * 3600e3;
  return exp + "." + sign(exp);
};
const same = (x, y) => {
  const a = Buffer.from(String(x)), b = Buffer.from(String(y));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
const authed = (req) => {
  const [exp, sig] = (req.headers.get("authorization") || "").replace("Bearer ", "").split(".");
  return !!(exp && sig && secret() && Date.now() <= +exp && same(sig, sign(exp)));
};

const DEFAULT = {
  config: {
    name: "Mi Restaurante",
    tagline: "Cocina de mercado",
    logo: "",
    bg: "#14110f",
    tx: "#f3ece0",
    ac: "#c9a15b",
    font: "elegante",
    currency: "€",
    footer: "",
    cover: { on: false, type: "image", url: "", poster: "", height: "full", overlay: 50, cta: "Ver la carta" },
    search: { mode: "auto" },
    allergens: { on: false, note: "Si tienes alguna alergia o intolerancia, avisa al personal antes de pedir." },
    labels: { p1: "Ración", p2: "Media" },
  },
  categories: [
    {
      id: "c1",
      name: "Entrantes",
      description: "Para compartir",
      media: { type: "", url: "" },
      items: [
        { id: "i1", name: "Croquetas caseras", price: "9,50", description: "Jamón ibérico, bechamel de la casa", image: "", hidden: false },
        { id: "i2", name: "Ensalada de temporada", price: "8,00", description: "Brotes, queso fresco y vinagreta de miel", image: "", hidden: false },
      ],
    },
    {
      id: "c2",
      name: "Postres",
      description: "",
      media: { type: "", url: "" },
      items: [{ id: "i3", name: "Tarta de queso", price: "5,50", description: "Horneada, con coulis de frutos rojos", image: "", hidden: false }],
    },
  ],
};

export default async (req) => {
  const path = new URL(req.url).pathname.replace(/^\/api\/?/, "");
  const data = getStore("carta");
  const media = getStore("media");

  if (path === "menu" && req.method === "GET") {
    return J((await data.get("menu", { type: "json" })) || DEFAULT);
  }

  if (path === "login" && req.method === "POST") {
    if (!secret()) return J({ error: "Falta la variable ADMIN_PASSWORD en Netlify" }, 500);
    const { password } = await req.json().catch(() => ({}));
    return same(password ?? "", secret()) ? J({ token: mkToken() }) : J({ error: "Contraseña incorrecta" }, 401);
  }

  if (path === "menu" && req.method === "PUT") {
    if (!authed(req)) return J({ error: "No autorizado" }, 401);
    const body = await req.json().catch(() => null);
    if (!body || !body.config || !Array.isArray(body.categories)) return J({ error: "Datos no válidos" }, 400);
    await data.setJSON("menu", body);
    return J({ ok: true });
  }

  if (path === "media" && req.method === "POST") {
    if (!authed(req)) return J({ error: "No autorizado" }, 401);
    const type = req.headers.get("content-type") || "";
    if (!/^(image|video)\//.test(type)) return J({ error: "Solo imágenes o vídeos" }, 415);
    const buf = await req.arrayBuffer();
    if (buf.byteLength > 5.5e6) return J({ error: "Archivo demasiado grande (máx. 5 MB)" }, 413);
    const id = crypto.randomUUID();
    await media.set(id, buf, { metadata: { type } });
    return J({ url: "/api/media/" + id });
  }

  if (path.startsWith("media/") && req.method === "GET") {
    const r = await media.getWithMetadata(path.slice(6), { type: "arrayBuffer" });
    if (!r) return new Response("No encontrado", { status: 404 });
    const total = r.data.byteLength;
    const h = { "content-type": r.metadata.type, "cache-control": "public, max-age=31536000, immutable", "accept-ranges": "bytes" };
    const m = /bytes=(\d*)-(\d*)/.exec(req.headers.get("range") || "");
    if (m) {
      const s = m[1] ? +m[1] : 0;
      const e = m[2] ? Math.min(+m[2], total - 1) : total - 1;
      return new Response(r.data.slice(s, e + 1), {
        status: 206,
        headers: { ...h, "content-range": `bytes ${s}-${e}/${total}`, "content-length": String(e - s + 1) },
      });
    }
    return new Response(r.data, { headers: h });
  }

  return J({ error: "No encontrado" }, 404);
};

export const config = { path: "/api/*" };
