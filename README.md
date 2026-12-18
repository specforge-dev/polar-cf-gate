# polar-cf-gate (MIT)

Zero-dependency **Cloudflare Workers** middleware for **Polar.sh** Standard Webhooks verification and signed 7-day offline Pro license tokens (used by VS Code & Chrome extensions).

Need the full D1 SaaS boilerplate (users, sessions, subscriptions, landing page, CI)? Check out **SpecForge EdgeKit** at https://specforge.dev/#pricing.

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
