import security from "eslint-plugin-security";
import tseslint from "typescript-eslint";
import { createRequire } from "node:module";

const requireUi = createRequire(new URL("./ui/package.json", import.meta.url));
const angular = requireUi("angular-eslint");
const uiTseslint = requireUi("typescript-eslint");

export default tseslint.config(
  {
    ignores: ["**/node_modules/**", "**/dist/**"],
  },
  ...tseslint.configs.recommendedTypeChecked.map((config) => ({ ...config, files: ["**/*.ts"], ignores: ["ui/**"] })),
  { ...security.configs.recommended, files: ["**/*.ts"] },
  {
    files: ["**/*.ts"],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/switch-exhaustiveness-check": "error",
      "@typescript-eslint/no-explicit-any": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    files: ["ui/**/*.ts"],
    extends: [...uiTseslint.configs.recommendedTypeChecked, ...angular.configs.tsRecommended],
    processor: angular.processInlineTemplates,
  },
  {
    files: ["ui/**/*.html"],
    extends: [...angular.configs.templateRecommended, ...angular.configs.templateAccessibility],
  },
);
