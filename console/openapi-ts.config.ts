import { defineConfig } from "@hey-api/openapi-ts";

export default defineConfig({
  input: "../api/api/openapi.yaml",
  output: { path: "src/api/gen", postProcess: [] },
  plugins: [
    { name: "@hey-api/client-fetch", baseUrl: false, runtimeConfigPath: "./src/api/client-config.ts" },
    "@hey-api/typescript",
    { name: "@hey-api/sdk", validator: true },
    "@tanstack/react-query",
    { name: "zod", dates: { offset: true } },
  ],
});
