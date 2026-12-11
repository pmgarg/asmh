// Differential oracle for the schema checker (structural, 9 Dec 2026). Reads a JSON array of tasks from stdin and prints a JSON array:
//   {kind: "re", pattern, subjects: [..]}  -> {u: [bool|null], nu: [bool|null]}  (null: the pattern does not compile in that mode)
//   {kind: "valid", schema, instances: [..]} -> {ok: [bool|null]}                  (ajv, JSON Schema 2020-12; null: schema not compilable)
const Ajv2020 = require("ajv/dist/2020").default;
let buf = "";
process.stdin.on("data", d => buf += d).on("end", () => {
  const tasks = JSON.parse(buf), out = [];
  for (const t of tasks) {
    if (t.kind === "re") {
      const run = flags => { let r; try { r = new RegExp(t.pattern, flags); } catch (e) { return t.subjects.map(() => null); } return t.subjects.map(s => r.test(s)); };
      out.push({u: run("u"), nu: run("")});
    } else {
      let v;
      try { const ajv = new Ajv2020({strict: false, allErrors: false}); v = ajv.compile(t.schema); } catch (e) { out.push({ok: t.instances.map(() => null)}); continue; }
      out.push({ok: t.instances.map(i => v(i))});
    }
  }
  process.stdout.write(JSON.stringify(out));
});
