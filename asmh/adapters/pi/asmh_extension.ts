// ASMH extension for Pi (S1.6.2; FR-RT-12). Registers the five harness tools and nothing else. Each tool call is
// sent to the shim over the private socket named by ASMH_TOOL_SOCK; the shim applies the policy decision, loop
// detector, timeouts, output cap and secret scan before and after running it (asmh/adapters/pi/runtime.py). This
// file holds no policy of its own: if the shim is unreachable the call fails, it never runs locally.
import type { ExtensionAPI } from "@mariozechner/pi-coding-agent";
import { Type } from "typebox";
import * as http from "node:http";

function call(tool: string, args: Record<string, unknown>): Promise<{ text: string; isError: boolean }> {
  const body = JSON.stringify({ tool, args });
  return new Promise((resolve) => {
    const req = http.request(
      { socketPath: process.env.ASMH_TOOL_SOCK, path: "/tool", method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          try { const r = JSON.parse(data); resolve({ text: String(r.text), isError: Boolean(r.isError) }); }
          catch { resolve({ text: "[asmh: invalid answer from the shim]", isError: true }); }
        });
      });
    req.on("error", (e) => resolve({ text: `[asmh: shim unreachable: ${e.message}]`, isError: true }));
    req.end(body);
  });
}

const TOOLS = [
  { name: "view", description: "Show 100 lines of a file starting at line `first` (default 1), with line numbers, " +
      "the total line count and how many lines are above and below the window.",
    parameters: Type.Object({ path: Type.String(), first: Type.Optional(Type.Integer({ minimum: 1 })) }) },
  { name: "search", description: "Count the lines containing `term` per file under `path` (default the workspace). " +
      "More than 50 matches gives no results: narrow the term.",
    parameters: Type.Object({ term: Type.String(), path: Type.Optional(Type.String()) }) },
  { name: "edit", description: "Edit a file: replace `old` (must occur exactly once) with `new`, or apply `edits`, " +
      "a list of [start_line, end_line, replacement] applied in order as one batch. An edit that introduces a syntax " +
      "or lint error is refused and the file is left unchanged.",
    parameters: Type.Object({ path: Type.String(), old: Type.Optional(Type.String()), new: Type.Optional(Type.String()),
      // Not Type.Tuple: TypeBox emits the draft-07 array form of `items`, which the provider's JSON Schema
      // draft 2020-12 check rejects (HTTP 400 on every request). Entry shapes are checked by the harness tool.
      edits: Type.Optional(Type.Array(Type.Array(Type.Union([Type.Integer(), Type.String()]),
                                                 { minItems: 3, maxItems: 3 }))) }) },
  { name: "write", description: "Create or overwrite a file with `content`. Content that introduces a syntax or lint " +
      "error is refused.",
    parameters: Type.Object({ path: Type.String(), content: Type.String() }) },
  { name: "shell", description: "Run a bash command in the workspace. Idle and absolute timeouts apply; long output " +
      "is cut and the full text saved under .asmh/outputs/.",
    parameters: Type.Object({ command: Type.String() }) },
];

export default function (pi: ExtensionAPI) {
  for (const t of TOOLS) {
    pi.registerTool({
      name: t.name, label: t.name, description: t.description, parameters: t.parameters,
      async execute(_id: string, params: Record<string, unknown>) {
        const r = await call(t.name, params);
        return { content: [{ type: "text", text: r.text }], details: {}, isError: r.isError };
      },
    });
  }
}
