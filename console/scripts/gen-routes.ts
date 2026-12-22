import { fileURLToPath } from "node:url";
import { Generator, getConfig } from "@tanstack/router-generator";

const root = fileURLToPath(new URL("..", import.meta.url));
const config = getConfig({ target: "react", autoCodeSplitting: true }, root);
await new Generator({ config, root, writeRouteFiles: false }).run();
