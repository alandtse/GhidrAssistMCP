// Runs the hook-environment Prettier with prettier-plugin-java passed by absolute path,
// because Prettier otherwise resolves plugins from the repository checkout.
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const modulesDir = (process.env.NODE_PATH || "").split(path.delimiter).find(
  (dir) => dir && fs.existsSync(path.join(dir, "prettier-plugin-java", "package.json")));
if (!modulesDir) {
  console.error("prettier-plugin-java not found in NODE_PATH=" + process.env.NODE_PATH);
  process.exit(2);
}
const pluginDir = path.join(modulesDir, "prettier-plugin-java");
const pkg = JSON.parse(fs.readFileSync(path.join(pluginDir, "package.json"), "utf8"));
const root = pkg.exports && (pkg.exports["."] || pkg.exports);
const entry = (typeof root === "string" ? root : root && (root.import || root.default)) || pkg.main;
const plugin = path.join(pluginDir, typeof entry === "string" ? entry : entry.default);
const cli = path.join(modulesDir, "prettier", "bin", "prettier.cjs");

const result = spawnSync(process.execPath,
  [cli, "--plugin=" + plugin, ...process.argv.slice(2)], { stdio: "inherit" });
process.exit(result.status === null ? 2 : result.status);
