import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  buildQuery,
  buildStringToSign,
  buildWebhookSignatureHeader,
  detectKeyInfo,
  encodePathSegment,
  formatUnixTimestamp,
  formatUnixTimestampIso,
  isAcceptedCryptoAsset,
  isCancellableInvoiceStatus,
  isValidDecimalAmount,
  sha256BodyHash,
  signRequest,
  signWebhookPayload,
  verifyWebhookSignature,
} from "../src/api/paymos";

const PACKAGE_ROOT = join(__dirname, "..");

describe("Paymos canonical conformance vectors (contract.json)", () => {
  it("pins vector 1: post_signing", () => {
    const body = '{"amount":"10.00"}';
    expect(sha256BodyHash(body)).toBe("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53");

    const signed = signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body,
    });

    expect(signed.bodyHash).toBe("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53");
    expect(signed.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(signed.authorization).toBe("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
  });

  it("pins vector 2: post_empty_body_signing (empty body hash is empty string, not sha256 empty)", () => {
    expect(sha256BodyHash("")).toBe("");
    expect(sha256BodyHash(new Uint8Array(0))).toBe("");

    const stringToSign = buildStringToSign({
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });
    expect(stringToSign).toBe("1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n");

    const signed = signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(signed.authorization).toBe("HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
  });

  it("pins vector 3: get_query_signing (RFC 3986 sorted keys and sorted repeated values)", () => {
    const query = buildQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(query).toBe("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

    const signed = signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query,
      body: "",
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
    expect(signed.authorization).toBe("HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("pins vector 4: webhook dual-v1 verification and signing", () => {
    const secret = "whsec_test_secret";
    const timestamp = 1700000000;
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const header =
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

    expect(signWebhookPayload(secret, timestamp, rawBody)).toBe(expectedSig);

    const verified = verifyWebhookSignature({
      secret,
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });

    expect(verified).toEqual({
      valid: true,
      timestamp: 1700000000,
      matchedSignature: expectedSig,
      matchedIndex: 1,
      signatureCount: 2,
      skewSeconds: 0,
    });
  });
});

describe("Webhook verification, secret rotation, and replay protection", () => {
  const now = 1_750_000_000;
  const currentSecret = "whsec_current_secret_abc";
  const previousSecret = "whsec_previous_secret_xyz";
  const rawBody =
    '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1750000000,"data":{"invoice_id":"inv_rot_1"}}';

  it("signs and verifies dual-v1 rotation headers for both active and rotated secrets", () => {
    const header = buildWebhookSignatureHeader({
      secret: currentSecret,
      secondarySecret: previousSecret,
      timestamp: now,
      rawBody,
    });

    const primaryCheck = verifyWebhookSignature({
      secret: currentSecret,
      signatureHeader: header,
      rawBody,
      nowSeconds: now,
    });
    expect(primaryCheck.valid).toBe(true);
    if (primaryCheck.valid) {
      expect(primaryCheck.matchedIndex).toBe(0);
      expect(primaryCheck.signatureCount).toBe(2);
    }

    const rotatedCheck = verifyWebhookSignature({
      secret: previousSecret,
      signatureHeader: header,
      rawBody,
      nowSeconds: now,
    });
    expect(rotatedCheck.valid).toBe(true);
    if (rotatedCheck.valid) {
      expect(rotatedCheck.matchedIndex).toBe(1);
      expect(rotatedCheck.signatureCount).toBe(2);
    }
  });

  it("enforces exact 300-second replay window boundaries and UTF-8 bytes", () => {
    const utf8Body = Buffer.from('{"note":"Оплата €99.50"}', "utf8");
    const sigPastBoundary = signWebhookPayload(currentSecret, now - 300, utf8Body);
    const pastOk = verifyWebhookSignature({
      secret: currentSecret,
      signatureHeader: `t=${now - 300},v1=${sigPastBoundary.toUpperCase()}`,
      rawBody: utf8Body,
      nowSeconds: now,
    });
    expect(pastOk.valid).toBe(true);

    const sigPastTooOld = signWebhookPayload(currentSecret, now - 301, utf8Body);
    const pastRejected = verifyWebhookSignature({
      secret: currentSecret,
      signatureHeader: `t=${now - 301},v1=${sigPastTooOld}`,
      rawBody: utf8Body,
      nowSeconds: now,
    });
    expect(pastRejected.valid).toBe(false);
    if (!pastRejected.valid) {
      expect(pastRejected.reason).toBe("timestamp_skew");
      expect(pastRejected.skewSeconds).toBe(301);
      expect(pastRejected.message).not.toContain(currentSecret);
    }

    const sigFutureTooFar = signWebhookPayload(currentSecret, now + 301, utf8Body);
    const futureRejected = verifyWebhookSignature({
      secret: currentSecret,
      signatureHeader: `t=${now + 301},v1=${sigFutureTooFar}`,
      rawBody: utf8Body,
      nowSeconds: now,
    });
    expect(futureRejected.valid).toBe(false);
    if (!futureRejected.valid) {
      expect(futureRejected.reason).toBe("timestamp_skew");
    }
  });

  it("rejects duplicate t=, malformed headers, empty secrets, and tampered bodies without leaking secrets", () => {
    const sig = signWebhookPayload(currentSecret, now, rawBody);

    const emptySecret = verifyWebhookSignature({
      secret: "   ",
      signatureHeader: `t=${now},v1=${sig}`,
      rawBody,
      nowSeconds: now,
    });
    expect(emptySecret.valid).toBe(false);
    if (!emptySecret.valid) expect(emptySecret.reason).toBe("empty_secret");

    for (const malformed of [
      "",
      `t=${now}`,
      `v1=${sig}`,
      `t=${now},t=${now},v1=${sig}`,
      `t=${now},t=bogus,v1=${sig}`,
      `t=${now},t=,v1=${sig}`,
      `t=notanumber,v1=${sig}`,
    ]) {
      const result = verifyWebhookSignature({
        secret: currentSecret,
        signatureHeader: malformed,
        rawBody,
        nowSeconds: now,
      });
      expect(result.valid).toBe(false);
      if (!result.valid) {
        expect(result.reason).toBe("malformed_header");
        expect(result.message).not.toContain(currentSecret);
      }
    }

    for (const badNow of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY]) {
      const invalidNow = verifyWebhookSignature({
        secret: currentSecret,
        signatureHeader: `t=${now},v1=${sig}`,
        rawBody,
        nowSeconds: badNow,
      });
      expect(invalidNow.valid).toBe(false);
      if (!invalidNow.valid) {
        expect(invalidNow.reason).toBe("invalid_timestamp");
        expect(invalidNow.message).not.toContain(currentSecret);
      }
    }

    const tampered = verifyWebhookSignature({
      secret: currentSecret,
      signatureHeader: `t=${now},v1=${sig}`,
      rawBody: rawBody.replace("inv_rot_1", "inv_tampered"),
      nowSeconds: now,
    });
    expect(tampered.valid).toBe(false);
    if (!tampered.valid) {
      expect(tampered.reason).toBe("signature_mismatch");
      expect(tampered.message).not.toContain(currentSecret);
    }
  });

  it("handles huge safe-integer timestamps without throwing during Date formatting", () => {
    const hugeTs = Number.MAX_SAFE_INTEGER; // 9007199254740991
    const result = verifyWebhookSignature({
      secret: currentSecret,
      signatureHeader: `t=${hugeTs},v1=aa`,
      rawBody,
      nowSeconds: now,
    });
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.reason).toBe("timestamp_skew");
      expect(result.timestamp).toBe(hugeTs);
      expect(formatUnixTimestampIso(result.timestamp!)).toBeNull();
      expect(formatUnixTimestamp(result.timestamp!)).toBe(String(hugeTs));
    }

    expect(formatUnixTimestampIso(0)).toBe("1970-01-01T00:00:00.000Z");
    expect(formatUnixTimestampIso(1_700_000_000)).toBe("2023-11-14T22:13:20.000Z");
    expect(formatUnixTimestamp(1_700_000_000)).toBe("1700000000 (2023-11-14T22:13:20.000Z)");
    expect(formatUnixTimestampIso(253_402_300_799)).toBe("9999-12-31T23:59:59.000Z");
    expect(formatUnixTimestampIso(253_402_300_800)).toBeNull();
    expect(formatUnixTimestampIso(1_700_000_000_000)).toBeNull();
    expect(formatUnixTimestampIso(-1)).toBeNull();
    expect(formatUnixTimestampIso(-Number.MAX_SAFE_INTEGER)).toBeNull();
    expect(formatUnixTimestampIso(Number.NaN)).toBeNull();
    expect(formatUnixTimestampIso(Number.POSITIVE_INFINITY)).toBeNull();
  });
});

describe("PaymosClient HTTP requests", () => {
  it("uses canonical https://api.paymos.io for createInvoice, listInvoices, getInvoice, cancelInvoice, and getBalances", async () => {
    const recorded: Array<{ url: string; method: string; headers: Headers; body: string }> = [];

    const fakeFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === "string" ? init.body : "";
      recorded.push({ url, method, headers, body });

      if (method === "POST" && url.endsWith("/v1/invoices")) {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: {
              external_id: "order-1",
              amount: "47.00",
              currency: "USD",
            },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }

      if (method === "GET" && url.includes("/v1/invoices?")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                invoice_id: "inv_created_1",
                project_id: "prj_1",
                external_order_id: "order-1",
                status: "awaiting_client",
                is_final: false,
                is_test: true,
                amount: "47.00",
                currency: "USD",
                created_at: 1700000000,
              },
            ],
            next_cursor: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (method === "GET" && url.endsWith("/v1/invoices/inv_created_1")) {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "order-1", amount: "47.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (method === "POST" && url.endsWith("/v1/invoices/inv_created_1/cancel")) {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_created_1",
            project_id: "prj_1",
            status: "cancelled",
            is_final: true,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_created_1",
            order: { external_id: "order-1", amount: "47.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000010,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (method === "GET" && url.endsWith("/v1/balances")) {
        return new Response(JSON.stringify([{ currency: "USDT", available: "1250.50" }]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response("Not Found", { status: 404 });
    };

    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fakeFetch,
      clock: () => 1_700_000_000_000,
      retry: false,
    });

    const created = await client.createInvoice({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      external_order_id: "order-1",
    });
    expect(created.invoice_id).toBe("inv_created_1");
    expect(created.payment_url).toBe("https://pay.paymos.io/i/inv_created_1");

    const listed = await client.listInvoices({ project_id: "prj_1", limit: 25 });
    expect(listed.items).toHaveLength(1);
    expect(listed.items[0]?.invoice_id).toBe("inv_created_1");

    const fetched = await client.getInvoice("inv_created_1");
    expect(fetched.payment_url).toBe("https://pay.paymos.io/i/inv_created_1");

    const cancelled = await client.cancelInvoice("inv_created_1", "Customer changed mind");
    expect(cancelled.status).toBe("cancelled");

    const payoutClient = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fakeFetch,
      clock: () => 1_700_000_000_000,
      retry: false,
    });
    const balances = await payoutClient.getBalances();
    expect(balances).toEqual([{ currency: "USDT", available: "1250.50" }]);

    // Verify exact URLs, headers, and signatures on every call
    expect(recorded[0]?.url).toBe(`${PAYMOS_API_BASE_URL}/v1/invoices`);
    expect(recorded[0]?.headers.get(PAYMOS_TIMESTAMP_HEADER)).toBe("1700000000");
    expect(recorded[0]?.headers.get("Authorization")).toBe(
      signRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "1700000000",
        method: "POST",
        path: "/v1/invoices",
        body: recorded[0]?.body,
      }).authorization,
    );

    expect(recorded[1]?.url).toBe(`${PAYMOS_API_BASE_URL}/v1/invoices?limit=25&project_id=prj_1`);
    expect(recorded[1]?.body).toBe("");
    expect(recorded[1]?.headers.get("Authorization")).toBe(
      signRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "1700000000",
        method: "GET",
        path: "/v1/invoices",
        query: "?limit=25&project_id=prj_1",
        body: "",
      }).authorization,
    );

    expect(recorded[3]?.url).toBe(`${PAYMOS_API_BASE_URL}/v1/invoices/inv_created_1/cancel`);
    expect(JSON.parse(recorded[3]?.body ?? "{}")).toEqual({ reason: "Customer changed mind" });

    expect(recorded[4]?.url).toBe(`${PAYMOS_API_BASE_URL}/v1/balances`);
    expect(recorded[4]?.headers.get("Authorization")).toMatch(/^HMAC-SHA256 rk_test_key:/);
  });

  it("parses ProblemDetails flat and multi errors and enforces HTTPS base URLs", async () => {
    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          baseUrl: "http://api.paymos.io",
        }),
    ).toThrow(PaymosConfigurationError);

    // Loopback HTTP is permitted for local tests
    const localClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      baseUrl: "http://127.0.0.1:8080/",
      retry: false,
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Bad Request",
            status: 400,
            detail: "Validation failed.",
            code: "validation_failed",
            errors: [{ code: "field_required", field: "project_id", message: "Required." }],
          }),
          { status: 400, headers: { "Content-Type": "application/problem+json" } },
        ),
    });

    await expect(localClient.listInvoices()).rejects.toMatchObject({
      name: "PaymosApiError",
      status: 400,
      code: "validation_failed",
      message: "Validation failed. (project_id: Required.)",
    } satisfies Partial<PaymosApiError>);
  });

  it("enforces canonical rust-sdk baseUrl origin validation (R10-A5-06)", async () => {
    const validUrls: Array<[string, string]> = [
      ["https://api.paymos.io", "https://api.paymos.io"],
      ["https://api.paymos.io/", "https://api.paymos.io"],
      ["https://sandbox.paymos.io:8443/", "https://sandbox.paymos.io:8443"],
      ["http://localhost:8080", "http://localhost:8080"],
      ["http://localhost:8080/", "http://localhost:8080"],
      ["http://127.0.0.1:8080", "http://127.0.0.1:8080"],
      ["http://127.0.0.1:8080/", "http://127.0.0.1:8080"],
      ["http://[::1]:8080", "http://[::1]:8080"],
      ["http://[::1]:8080/", "http://[::1]:8080"],
    ];

    for (const [input, expectedBase] of validUrls) {
      let requestedUrl = "";
      const client = new PaymosClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        baseUrl: input,
        retry: false,
        fetch: async (target) => {
          requestedUrl = typeof target === "string" ? target : target.toString();
          return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
        },
      });
      await client.listInvoices();
      expect(requestedUrl).toBe(`${expectedBase}/v1/invoices`);
    }

    const invalidUrls = [
      "",
      "   ",
      "http://api.paymos.io",
      "http://example.com:8080",
      "ftp://api.paymos.io",
      "https://",
      "https://:443",
      "https://api.paymos.io:",
      "https:api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io/proxy",
      "https://api.paymos.io//",
      "https://api.paymos.io///",
      "http://127.0.0.1:8080/v1",
      "http://127.0.0.1:8080///",
      "https://api.paymos.io/.",
      "https://api.paymos.io/a/..",
      "https://api.paymos.io?foo=bar",
      "https://api.paymos.io/?foo=bar",
      "https://api.paymos.io?",
      "https://api.paymos.io#frag",
      "https://api.paymos.io/#frag",
      "https://api.paymos.io#",
      "https://user:pass@api.paymos.io",
      "https://user@api.paymos.io",
      "https://:pass@api.paymos.io",
      "https://@api.paymos.io",
      "http://user:pass@127.0.0.1:8080",
      "https://%6c%6f%63%61%6c%68%6f%73%74",
      "http://%6c%6f%63%61%6c%68%6f%73%74:8080",
      "https://api.paymos.io%2e",
      "http://[::1%25eth0]:8080",
      "https://api.paymos.io\\v1",
      "https://api.paymos.io\r\n",
    ];

    for (const badUrl of invalidUrls) {
      expect(
        () =>
          new PaymosClient({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_secret",
            baseUrl: badUrl,
          }),
        `Expected rejection for ${JSON.stringify(badUrl)}`,
      ).toThrow(PaymosConfigurationError);
    }
  });

  it("retries idempotent GET on 503 and POST on 429, but never retries POST on 500", async () => {
    let getAttempts = 0;
    const getClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 1 },
      fetch: async () => {
        getAttempts += 1;
        if (getAttempts === 1) {
          return new Response("Unavailable", { status: 503 });
        }
        return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
      },
    });
    const page = await getClient.listInvoices();
    expect(page.items).toEqual([]);
    expect(getAttempts).toBe(2);

    let post429Attempts = 0;
    const post429Client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 1 },
      fetch: async () => {
        post429Attempts += 1;
        if (post429Attempts === 1) {
          return new Response(
            JSON.stringify({
              title: "Too Many Requests",
              status: 429,
              detail: "Rate limit exceeded",
              code: "rate_limit",
            }),
            { status: 429, headers: { "Retry-After": "0" } },
          );
        }
        return new Response(
          JSON.stringify({
            invoice_id: "inv_retry_429",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_retry_429",
            order: { external_id: "ord-429", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      },
    });
    const retriedInvoice = await post429Client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord-429",
    });
    expect(retriedInvoice.invoice_id).toBe("inv_retry_429");
    expect(post429Attempts).toBe(2);

    let postAttempts = 0;
    const postClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 1 },
      fetch: async () => {
        postAttempts += 1;
        return new Response(
          JSON.stringify({ title: "Server Error", status: 500, detail: "Internal error", code: "internal" }),
          { status: 500 },
        );
      },
    });
    await expect(
      postClient.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-1",
      }),
    ).rejects.toBeInstanceOf(PaymosApiError);
    expect(postAttempts).toBe(1);
  });

  it("propagates external AbortSignal as AbortError without retrying", async () => {
    let attempts = 0;
    const controller = new AbortController();
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 50 },
      fetch: async (_input, init) => {
        attempts += 1;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const abortErr = new Error("Aborted");
            abortErr.name = "AbortError";
            reject(abortErr);
          });
        });
      },
    });

    const pending = client.listInvoices({ limit: 25 }, { signal: controller.signal });
    controller.abort();

    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(attempts).toBe(1);

    // Pre-aborted signal rejects immediately without calling fetch
    const preAborted = new AbortController();
    preAborted.abort();
    await expect(client.getInvoice("inv_1", { signal: preAborted.signal })).rejects.toMatchObject({
      name: "AbortError",
    });
    expect(attempts).toBe(1);
  });

  it('sets redirect:"manual" and fails closed on 3xx and opaqueredirect without retrying or reading body (R9-A4-04)', async () => {
    for (const status of [301, 302, 307, 308]) {
      let attempts = 0;
      let bodyRead = false;
      const client = new PaymosClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        retry: { maxRetries: 2, baseDelayMs: 1 },
        fetch: async (_input, init) => {
          attempts += 1;
          expect(init?.redirect).toBe("manual");
          return {
            type: "basic",
            status,
            ok: false,
            headers: new Headers({ location: "https://evil.example/steal" }),
            body: { cancel: async () => undefined },
            text: async () => {
              bodyRead = true;
              return "";
            },
          } as unknown as Response;
        },
      });
      await expect(client.getInvoice("inv_redir")).rejects.toThrow(PaymosError);
      expect(attempts).toBe(1);
      expect(bodyRead).toBe(false);
    }

    let opaqueAttempts = 0;
    let opaqueBodyRead = false;
    const opaqueClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 1 },
      fetch: async (_input, init) => {
        opaqueAttempts += 1;
        expect(init?.redirect).toBe("manual");
        return {
          type: "opaqueredirect",
          status: 0,
          ok: false,
          headers: new Headers(),
          body: { cancel: async () => undefined },
          text: async () => {
            opaqueBodyRead = true;
            return "";
          },
        } as unknown as Response;
      },
    });
    await expect(opaqueClient.getInvoice("inv_opaque")).rejects.toThrow(PaymosError);
    expect(opaqueAttempts).toBe(1);
    expect(opaqueBodyRead).toBe(false);
  });

  it('rejects "." and ".." dot-segments in resource IDs and paths while preserving encodePathSegment("a/b") === "a%2Fb" (R9-A4-05)', async () => {
    expect(encodePathSegment("a/b")).toBe("a%2Fb");

    let fetchCalls = 0;
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: async () => {
        fetchCalls += 1;
        return new Response("{}", { status: 200 });
      },
    });

    for (const dotId of [".", "..", " . ", " .. "]) {
      expect(() => client.getInvoice(dotId)).toThrow(PaymosConfigurationError);
      expect(() => client.cancelInvoice(dotId, "reason")).toThrow(PaymosConfigurationError);
    }
    await expect(client.request("GET", "/v1/invoices/..")).rejects.toThrow(PaymosConfigurationError);
    await expect(client.request("GET", "/v1/./invoices")).rejects.toThrow(PaymosConfigurationError);
    expect(fetchCalls).toBe(0);
  });
});

describe("Product facts, helpers, and Raycast Store manifest validation", () => {
  it("matches Paymos asset, network, key, and invoice-state facts", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_ACCEPTED_ASSETS).toHaveLength(5);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain("NEAR");
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain("SUI");

    expect(detectKeyInfo("pk_test_123")).toEqual({ keyType: "payment", environment: "sandbox" });
    expect(detectKeyInfo("pk_live_123")).toEqual({ keyType: "payment", environment: "production" });
    expect(detectKeyInfo("rk_test_123")).toEqual({ keyType: "payout", environment: "sandbox" });
    expect(detectKeyInfo("rk_live_123")).toEqual({ keyType: "payout", environment: "production" });

    expect(isValidDecimalAmount("10.00")).toBe(true);
    expect(isValidDecimalAmount("0.01")).toBe(true);
    expect(isValidDecimalAmount("0")).toBe(false);
    expect(isValidDecimalAmount("0.00")).toBe(false);
    expect(isValidDecimalAmount("-5")).toBe(false);
    expect(isValidDecimalAmount("abc")).toBe(false);

    expect(isAcceptedCryptoAsset("USDT")).toBe(true);
    expect(isAcceptedCryptoAsset("xaut")).toBe(true);
    expect(isAcceptedCryptoAsset("USD")).toBe(false);
    expect(isAcceptedCryptoAsset("EUR")).toBe(false);

    expect(isCancellableInvoiceStatus("awaiting_client")).toBe(true);
    expect(isCancellableInvoiceStatus("awaiting_payment")).toBe(false);
    expect(isCancellableInvoiceStatus("paid")).toBe(false);
    expect(PAYMOS_WEBHOOK_SIGNATURE_HEADER).toBe("X-Webhook-Signature");
  });

  it("validates Raycast Store package.json, 512x512 icon, and CHANGELOG.md", () => {
    const pkg = JSON.parse(readFileSync(join(PACKAGE_ROOT, "package.json"), "utf8")) as {
      name: string;
      title: string;
      description: string;
      icon: string;
      author: string;
      categories: string[];
      license: string;
      dependencies: Record<string, string>;
      commands: Array<{ name: string; subtitle?: string; mode: string }>;
      preferences: Array<{ name: string; type: string; required: boolean }>;
    };

    expect(pkg.name).toBe("paymos");
    expect(pkg.title).toBe("Paymos");
    expect(pkg.description).toBe(
      "Create and inspect crypto invoices with a Paymos account and API key, or verify webhook signatures offline.",
    );
    expect(pkg.icon).toBe("command-icon.png");
    expect(pkg.author).toBe("paymos");
    expect(pkg.categories).toEqual(["Finance", "Developer Tools"]);
    expect(pkg.license).toBe("MIT");
    expect(pkg.dependencies["@raycast/utils"]).toBeTruthy();
    expect(pkg.commands.map((c) => ({ name: c.name, subtitle: c.subtitle }))).toEqual([
      { name: "create-invoice", subtitle: "Paymos" },
      { name: "list-invoices", subtitle: "Paymos" },
      { name: "verify-webhook", subtitle: "Paymos" },
    ]);
    expect(pkg.preferences.map((p) => ({ name: p.name, type: p.type, required: p.required }))).toEqual([
      { name: "apiKey", type: "password", required: false },
      { name: "apiSecret", type: "password", required: false },
      { name: "projectId", type: "textfield", required: false },
      { name: "webhookSecret", type: "password", required: false },
    ]);

    const tsconfig = JSON.parse(readFileSync(join(PACKAGE_ROOT, "tsconfig.json"), "utf8")) as {
      include: string[];
    };
    expect(tsconfig.include).toEqual(["src/**/*", "raycast-env.d.ts"]);

    // Raycast Store requires exact 512x512 PNG in assets/command-icon.png
    const iconBytes = readFileSync(join(PACKAGE_ROOT, "assets", pkg.icon));
    expect(iconBytes.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
    expect(iconBytes.readUInt32BE(16)).toBe(512);
    expect(iconBytes.readUInt32BE(20)).toBe(512);

    // Raycast Store requires CHANGELOG.md with {PR_MERGE_DATE}
    const changelog = readFileSync(join(PACKAGE_ROOT, "CHANGELOG.md"), "utf8");
    expect(changelog).toContain("## [Initial Version] - {PR_MERGE_DATE}");
  });
});
