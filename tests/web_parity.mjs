// Runs the browser engine under Node on a case file written by test_web_parity.py.
//   node web_parity.mjs <engine.js> <cases.json>   -> prints JSON results on stdout
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const [enginePath, casesPath] = process.argv.slice(2);
const E = require(enginePath);
const { model, flows } = JSON.parse(readFileSync(casesPath, "utf8"));

const out = flows.map((x) => {
  const z = E.transform(model, x);
  const a = E.assignZ(model, z);
  const strict = E.disguise(model, x, { maxChanges: 3 });
  const real = E.disguise(model, x, { maxChanges: 3, realistic: true });
  return { cluster: a.cluster, distance: a.distance, pc: E.project(model, z), strict, real };
});
process.stdout.write(JSON.stringify(out));
