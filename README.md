# polar-cf-gate (MIT)

Zero-dependency **Cloudflare Workers** middleware for **Polar.sh** Standard Webhooks verification and signed 7-day offline Pro license tokens (used by VS Code & Chrome extensions).

- **Web Diff Studio (Zero Upload):** https://specforge.dev
- **VS Code Marketplace:** https://marketplace.visualstudio.com/items?itemName=specforge.specforge-openapi-diff
- **Open VSX (Cursor / Windsurf / VSCodium):** https://open-vsx.org/extension/specforge/specforge-openapi-diff
- **SpecForge EdgeKit (Full D1 + Polar SaaS Boilerplate):** https://specforge.dev/#pricing

## Install

```bash
npm install polar-cf-gate
```

## 10-Line Worker Drop-In

```ts
import { createLicenseGate } from 'polar-cf-gate';

export default {
  async fetch(request: Request, env: Env) {
    const gate = createLicenseGate({
      organizationId: env.POLAR_ORG_ID,
      tokenSecret: env.LICENSE_TOKEN_SECRET,
      accessToken: env.POLAR_ACCESS_TOKEN
    });
    return gate.handleVerifyRequest(request);
  }
};
```

## Local Development

```bash
npm test
```

## License

MIT © 2026 SpecForge
