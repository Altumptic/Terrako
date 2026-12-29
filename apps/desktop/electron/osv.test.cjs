const test = require("node:test");
const assert = require("node:assert/strict");
const { checkCves, OSV_BATCH_URL } = require("./osv.cjs");

test("osv.checkCves batches packages and parses vulnerabilities", async () => {
  let calledUrl = null;
  let calledBody = null;
  const fakeFetch = async (url, init) => {
    calledUrl = url;
    calledBody = JSON.parse(init.body);
    return {
      ok: true,
      status: 200,
      json: async () => ({
        results: [
          { vulns: [{ id: "GHSA-1234-5678", summary: "Buffer overflow in example" }] },
          { vulns: [] },
        ],
      }),
    };
  };

  const out = await checkCves(fakeFetch, [
    { name: "openssl", version: "1.1.1k", ecosystem: "OSS-Fuzz" },
    { name: "zlib", version: "1.3.1", ecosystem: "OSS-Fuzz" },
    { name: "KERNEL32.dll" },
  ]);

  assert.equal(calledUrl, OSV_BATCH_URL);
  assert.equal(calledBody.queries.length, 2);
  assert.equal(out.skipped, 1);
  assert.equal(out.ok, true);
  assert.equal(out.results[0].vulns[0].id, "GHSA-1234-5678");
  assert.equal(out.results[1].vulns.length, 0);
});

test("osv.checkCves skips bare OS DLLs without calling network", async () => {
  let called = false;
  const out = await checkCves(async () => {
    called = true;
    throw new Error("should not call fetch");
  }, [{ name: "KERNEL32.dll" }, { name: "USER32.dll" }]);
  assert.equal(called, false);
  assert.equal(out.ok, true);
  assert.equal(out.skipped, 2);
  assert.deepEqual(out.results, []);
});

test("osv.checkCves handles HTTP errors without throwing", async () => {
  const out = await checkCves(async () => ({ ok: false, status: 503 }), [{ name: "curl", version: "8.0.0", ecosystem: "OSS-Fuzz" }]);
  assert.equal(out.ok, false);
  assert.match(out.error, /503/);
  assert.deepEqual(out.results, []);
});
