import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { newApiNote, NotFoundError } from "../src/index";

const secret = "test-secret-that-is-at-least-32-characters";
const env = process.env.NODE_ENV;
const servers: any[] = [];

function start(rateLimit?: any) {
  const api = newApiNote({ title: "t", description: "d", version: "1", basePath: "/api", rateLimit } as any, secret);
  const route = (path: string, handler: () => any) =>
    api.documentedRoute({ method: "GET", path, description: path, handler, responses: { 200: "ok" } } as any);
  route("/ok", () => "ok");
  route("/boom", () => { throw new Error("db password is hunter2"); });
  route("/missing", () => { throw new NotFoundError("No such item"); });
  api.getApp().get("/raw", () => { throw new Error("db password is hunter2"); });
  const app = api.getApp().listen(0);
  servers.push(app);
  return `http://localhost:${app.server!.port}`;
}

async function countBlocked(base: string, header: (i: number) => string) {
  let blocked = 0;
  for (let i = 0; i < 10; i++) {
    const res = await fetch(`${base}/api/ok`, { headers: { "x-forwarded-for": header(i) } });
    if (res.status === 429) blocked++;
  }
  return blocked;
}

afterAll(() => { servers.forEach((s) => s.stop(true)); process.env.NODE_ENV = env; });

describe("rate limiting", () => {
  it("ignores a faked X-Forwarded-For by default", async () => {
    expect(await countBlocked(start({ max: 5 }), (i) => `10.0.0.${i}`)).toBe(5);
  });
  it("separates clients behind a trusted proxy", async () => {
    expect(await countBlocked(start({ max: 5, trustProxy: 1 }), (i) => `10.0.0.${i}`)).toBe(0);
  });
  it("ignores entries the client added in front of the trusted one", async () => {
    expect(await countBlocked(start({ max: 5, trustProxy: 1 }), (i) => `10.0.0.${i}, 203.0.113.7`)).toBe(5);
  });
});

describe("error responses", () => {
  let base: string;
  beforeAll(() => { delete process.env.NODE_ENV; base = start(); });

  for (const path of ["/api/boom", "/raw"]) {
    it(`hides details of unexpected errors (${path})`, async () => {
      const res = await fetch(base + path);
      const body = await res.text();
      expect(res.status).toBe(500);
      expect(body).not.toContain("hunter2");
      expect(body).not.toContain("stack");
    });
  }
  it("keeps the status and message of intentional client errors", async () => {
    const res = await fetch(`${base}/api/missing`);
    expect(res.status).toBe(404);
    expect(await res.json()).toMatchObject({ message: "No such item" });
  });
});
