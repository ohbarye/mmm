// Simple smoke test script runnable with `node test.mjs`
import assert from "node:assert/strict";
import fs from "node:fs";

const core = fs.readFileSync(new URL("./invoice_core.ts", import.meta.url), "utf8");
assert.ok(core.includes("calculateInvoiceTotal"), "calculateInvoiceTotal must exist");
console.log("sample_ai_repo smoke tests passed");
