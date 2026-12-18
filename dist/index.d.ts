export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
export interface OfflineTokenPayload {
    sub: string;
    tier: string;
    iat: number;
    exp: number;
}
export interface LicenseGateOptions {
    organizationId: string;
    tokenSecret: string;
    accessToken?: string;
    graceDays?: number;
    fetchFn?: FetchLike;
    now?: () => number;
}
export declare function signStandardWebhook(webhookId: string, timestampSeconds: number, rawBody: string, secret: string): Promise<string>;
export declare function verifyStandardWebhook(rawBody: string, headers: Headers, secret: string, options?: {
    toleranceSeconds?: number;
    nowMs?: number;
}): Promise<{
    ok: boolean;
    webhookId?: string;
    reason?: string;
}>;
export declare function signOfflineLicenseToken(payload: OfflineTokenPayload, secret: string): Promise<string>;
export declare function verifyOfflineLicenseToken(token: string, secret: string, nowMs?: number): Promise<OfflineTokenPayload | null>;
export declare function createLicenseGate(options: LicenseGateOptions): {
    verifyKey: (key: string) => Promise<{
        valid: boolean;
        tier: string;
        error: string;
        offlineToken?: undefined;
        expiresAt?: undefined;
    } | {
        valid: boolean;
        tier: string;
        offlineToken: string;
        expiresAt: string;
        error?: undefined;
    }>;
    verifyOfflineToken: (token: string, nowMs?: number) => Promise<OfflineTokenPayload>;
    handleVerifyRequest: (request: Request) => Promise<Response>;
};
