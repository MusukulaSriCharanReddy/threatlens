import js from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: ["**/dist/**", "**/node_modules/**", "coverage/**", "playwright-report/**", "test-results/**", "data/**"]
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,mjs}"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "module",
      globals: { ...globals.node, ...globals.browser, chrome: "readonly" }
    },
    rules: {
      // Keep functions small and readable.
      complexity: ["error", 10],
      "max-depth": ["error", 3],
      "max-params": ["error", 4],
      "max-lines-per-function": ["error", { max: 80, skipBlankLines: true, skipComments: true }],
      "no-nested-ternary": "error",
      eqeqeq: ["error", "always"],
      "no-console": ["error", { allow: ["warn", "error", "log"] }],
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_" }],
      "@typescript-eslint/consistent-type-imports": "error"
    }
  },
  {
    // Tests describe scenarios inline; size limits don't help there.
    files: ["tests/**", "e2e/**"],
    rules: { "max-lines-per-function": "off", complexity: "off", "max-params": "off" }
  }
);
