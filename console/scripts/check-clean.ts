// Fails when generated files differ from what is committed, so a spec or route
// change cannot land without regenerating. Usage: node scripts/check-clean.ts <path>...
import { execFileSync } from "node:child_process";

const paths = process.argv.slice(2);
const status = execFileSync("git", ["status", "--porcelain", "--", ...paths], { encoding: "utf8" });
if (status.trim() !== "") {
  process.stderr.write(`Generated files are stale. Run \`npm run gen:api\` and commit:\n${status}`);
  process.exit(1);
}
