import { so1ve } from "@so1ve/eslint-config";

export default so1ve({
  ignores: [
    "**/.cloudflare/**",
    "**/.devenv/**",
    "**/.direnv/**",
    "action/dist/**",
    "dist/**",
  ],
  typescript: {
    overrides: {
      "ts/prefer-nullish-coalescing": [
        "error",
        { ignorePrimitives: { string: true } },
      ],
    },
  },
  rules: {
    "no-console": "off",
  },
});
