import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: './wrangler.jsonc',
      },
      miniflare: {
        bindings: {
          GOOGLE_CLIENT_ID: 'test-google-client-id.apps.googleusercontent.com',
          GOOGLE_CLIENT_SECRET: 'test-google-client-secret-do-not-leak',
        },
      },
    }),
  ],
});
