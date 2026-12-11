// Differential check: every K5 example must get the same verdict from ajv (2020-12, formats asserted) as the
// manifest records. Usage: node check.js <repo root>. Exit 1 on any disagreement.
const fs = require("fs"), path = require("path");
const Ajv2020 = require("ajv/dist/2020").default, addFormats = require("ajv-formats");
const root = process.argv[2];
const k5 = path.join(root, "asmh/schemas/k5"), ex = path.join(root, "asmh/schemas/examples");
const ajv = new Ajv2020({strict: false, allErrors: false, validateFormats: true});
addFormats(ajv, ["date-time", "uri"]);
const walk = d => fs.readdirSync(d, {withFileTypes: true}).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
const schemas = {};
for (const f of walk(k5).filter(f => f.endsWith(".schema.json"))) {
  const s = JSON.parse(fs.readFileSync(f)); schemas[path.relative(k5, f)] = s; ajv.addSchema(s);
}
const man = JSON.parse(fs.readFileSync(path.join(ex, "manifest.json")));
let n = 0, bad = [];
for (const [key, e] of Object.entries(man.schemas)) {
  const v = ajv.getSchema(schemas[key]["$id"]); const stem = key.replace(/\.schema\.json$/, "");
  const check = (file, expect) => { n++; const inst = JSON.parse(fs.readFileSync(path.join(ex, stem, file)));
    const ok = v(inst); if (ok !== expect) bad.push(`${stem}/${file}: ajv ${ok} expected ${expect}`); };
  e.valid.forEach(f => check(f, true));
  e.invalid.forEach(x => check(x.file, false));
  (e.conditional || []).forEach(x => check(x.file, x.expect_valid));
}
console.log(`ajv differential: ${n} examples, ${bad.length} disagreements`);
bad.forEach(b => console.log("DISAGREE", b));
process.exit(bad.length ? 1 : 0);
