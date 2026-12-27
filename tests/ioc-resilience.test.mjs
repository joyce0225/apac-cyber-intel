import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { fetchText } from "../scripts/extract-iocs-patterns.mjs";

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

test("fetchText retries transient HTTP 503 and succeeds on subsequent 200", async () => {
  let attempts = 0;
  const { server, url } = await startMockServer((req, res) => {
    attempts++;
    if (attempts <= 2) {
      res.writeHead(503, { "Content-Type": "text/plain" });
      res.end("Service Unavailable");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok-after-retry");
  });

  try {
    const body = await fetchText(`${url}/iocs.yaml`, { maxAttempts: 4, baseDelayMs: 5 });
    assert.equal(body, "ok-after-retry");
    assert.equal(attempts, 3);
  } finally {
    server.close();
  }
});

test("fetchText does not retry non-retryable HTTP 404", async () => {
  let attempts = 0;
  const { server, url } = await startMockServer((req, res) => {
    attempts++;
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not Found");
  });

  try {
    await assert.rejects(
      () => fetchText(`${url}/missing.yaml`, { maxAttempts: 4, baseDelayMs: 5 }),
      /HTTP 404/
    );
    assert.equal(attempts, 1);
  } finally {
    server.close();
  }
});

test("fetchText exhausts retries and throws on persistent HTTP 503", async () => {
  let attempts = 0;
  const { server, url } = await startMockServer((req, res) => {
    attempts++;
    res.writeHead(503, { "Content-Type": "text/plain" });
    res.end("Service Unavailable");
  });

  try {
    await assert.rejects(
      () => fetchText(`${url}/down.yaml`, { maxAttempts: 3, baseDelayMs: 5 }),
      /HTTP 503/
    );
    assert.equal(attempts, 3);
  } finally {
    server.close();
  }
});
