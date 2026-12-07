import {
  Action,
  ActionPanel,
  Clipboard,
  Color,
  Detail,
  Form,
  Icon,
  Toast,
  getPreferenceValues,
  openExtensionPreferences,
  showToast,
  useNavigation,
} from "@raycast/api";
import { useState } from "react";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  buildWebhookSignatureHeader,
  verifyWebhookSignature,
  type WebhookVerificationResult,
} from "./api/paymos";

interface ExtensionPreferences {
  apiKey?: string;
  apiSecret?: string;
  projectId?: string;
  webhookSecret?: string;
}

type WebhookToolMode = "verify" | "sign";

interface WebhookFormValues {
  mode: WebhookToolMode;
  secret: string;
  secondarySecret?: string;
  signatureHeader?: string;
  timestamp?: string;
  toleranceSeconds?: string;
  nowSeconds?: string;
  rawBody: string;
}

function tryFormatEventPreview(rawBody: string): {
  summaryLines: string[];
  prettyJson?: string;
} {
  try {
    const parsed = JSON.parse(rawBody) as Record<string, unknown>;
    const summaryLines: string[] = [];
    if (typeof parsed.event_id === "string") summaryLines.push(`- **Event ID:** \`${parsed.event_id}\``);
    if (typeof parsed.event_type === "string") summaryLines.push(`- **Event Type:** \`${parsed.event_type}\``);
    if (typeof parsed.version === "number") summaryLines.push(`- **Schema Version:** \`${parsed.version}\``);
    if (typeof parsed.occurred_at === "number") {
      summaryLines.push(
        `- **Occurred At:** \`${parsed.occurred_at}\` (${new Date(parsed.occurred_at * 1000).toISOString()})`,
      );
    }
    return { summaryLines, prettyJson: JSON.stringify(parsed, null, 2) };
  } catch {
    return { summaryLines: [] };
  }
}

function VerifyResultDetail({
  result,
  signatureHeader,
  rawBody,
  toleranceSeconds,
}: {
  result: WebhookVerificationResult;
  signatureHeader: string;
  rawBody: string;
  toleranceSeconds: number;
}) {
  const { pop } = useNavigation();
  const preview = tryFormatEventPreview(rawBody);
  const lines: string[] = [];

  if (result.valid) {
    lines.push(
      "# Signature Valid",
      "",
      `Verified offline using constant-time \`HMAC-SHA256(secret, "\${t}.\${rawBody}")\`.`,
      "",
      `- **Header:** \`${PAYMOS_WEBHOOK_SIGNATURE_HEADER}\``,
      `- **Matched Signature:** \`v1[${result.matchedIndex + 1}/${result.signatureCount}]\` (\`${result.matchedSignature}\`)`,
      `- **Timestamp:** \`${result.timestamp}\` (${new Date(result.timestamp * 1000).toISOString()})`,
      `- **Clock Skew:** \`${result.skewSeconds}s\` (within \`${toleranceSeconds}s\` replay window)`,
    );
  } else {
    lines.push("# Signature Invalid", "", `**Reason:** \`${result.reason}\``, "", result.message);
    if (result.timestamp !== undefined) {
      lines.push(
        "",
        `- **Header Timestamp:** \`${result.timestamp}\` (${new Date(result.timestamp * 1000).toISOString()})`,
      );
    }
    if (result.skewSeconds !== undefined) {
      lines.push(`- **Clock Skew:** \`${result.skewSeconds}s\` (replay window: \`${toleranceSeconds}s\`)`);
    }
  }

  if (preview.summaryLines.length > 0) {
    lines.push("", "## Parsed Event Envelope", ...preview.summaryLines);
  }
  if (preview.prettyJson) {
    lines.push("", "## Payload Preview", "```json", preview.prettyJson, "```");
  }

  return (
    <Detail
      markdown={lines.join("\n")}
      metadata={
        <Detail.Metadata>
          <Detail.Metadata.TagList title="Verification">
            <Detail.Metadata.TagList.Item
              text={result.valid ? "Valid" : "Invalid"}
              color={result.valid ? Color.Green : Color.Red}
            />
            {!result.valid && <Detail.Metadata.TagList.Item text={result.reason} color={Color.Orange} />}
          </Detail.Metadata.TagList>
          <Detail.Metadata.Label title="Header Name" text={PAYMOS_WEBHOOK_SIGNATURE_HEADER} />
          <Detail.Metadata.Label title="Replay Window" text={`${toleranceSeconds}s`} />
          {result.valid && (
            <>
              <Detail.Metadata.Label
                title="Matched v1 Entry"
                text={`${result.matchedIndex + 1} of ${result.signatureCount}`}
              />
              <Detail.Metadata.Label title="Skew" text={`${result.skewSeconds}s`} />
            </>
          )}
          <Detail.Metadata.Label title="Execution" text="100% Local Offline (node:crypto)" />
        </Detail.Metadata>
      }
      actions={
        <ActionPanel>
          <Action title="Verify Another Webhook" icon={Icon.ArrowLeft} onAction={() => pop()} />
          <Action.CopyToClipboard title="Copy Signature Header" content={signatureHeader} />
          {result.valid && (
            <Action.CopyToClipboard title="Copy Matched Signature Digest" content={result.matchedSignature} />
          )}
          <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
        </ActionPanel>
      }
    />
  );
}

function SignedHeaderDetail({
  headerValue,
  timestamp,
  rawBody,
  isDualRotation,
}: {
  headerValue: string;
  timestamp: number;
  rawBody: string;
  isDualRotation: boolean;
}) {
  const { pop } = useNavigation();
  const escapedBody = rawBody.replace(/'/g, `'\\''`);
  const curlCommand = `curl -X POST http://localhost:3000/webhooks/paymos \\\n  -H "Content-Type: application/json" \\\n  -H "${PAYMOS_WEBHOOK_SIGNATURE_HEADER}: ${headerValue}" \\\n  --data-raw '${escapedBody}'`;

  const markdown = [
    "# Signed Webhook Header",
    "",
    `The generated \`${PAYMOS_WEBHOOK_SIGNATURE_HEADER}\` header has been copied to your clipboard:`,
    "",
    "```text",
    `${PAYMOS_WEBHOOK_SIGNATURE_HEADER}: ${headerValue}`,
    "```",
    "",
    "## Local Test Command",
    "```bash",
    curlCommand,
    "```",
  ].join("\n");

  return (
    <Detail
      markdown={markdown}
      metadata={
        <Detail.Metadata>
          <Detail.Metadata.TagList title="Format">
            <Detail.Metadata.TagList.Item text="HMAC-SHA256" color={Color.Green} />
            {isDualRotation && <Detail.Metadata.TagList.Item text="Dual v1 Rotation" color={Color.Blue} />}
          </Detail.Metadata.TagList>
          <Detail.Metadata.Label title="Header Name" text={PAYMOS_WEBHOOK_SIGNATURE_HEADER} />
          <Detail.Metadata.Label
            title="Timestamp"
            text={`${timestamp} (${new Date(timestamp * 1000).toISOString()})`}
          />
          <Detail.Metadata.Label title="Payload Bytes" text={`${Buffer.byteLength(rawBody, "utf8")} bytes`} />
        </Detail.Metadata>
      }
      actions={
        <ActionPanel>
          <Action.CopyToClipboard title="Copy X-Webhook-Signature Value" content={headerValue} icon={Icon.Clipboard} />
          <Action.CopyToClipboard
            title="Copy Full Header Line"
            content={`${PAYMOS_WEBHOOK_SIGNATURE_HEADER}: ${headerValue}`}
          />
          <Action.CopyToClipboard title="Copy Test Command" content={curlCommand} icon={Icon.Terminal} />
          <Action title="Sign or Verify Another" icon={Icon.ArrowLeft} onAction={() => pop()} />
        </ActionPanel>
      }
    />
  );
}

export default function VerifyWebhookCommand() {
  const preferences = getPreferenceValues<ExtensionPreferences>();
  const { push } = useNavigation();

  const [mode, setMode] = useState<WebhookToolMode>("verify");
  const [secretError, setSecretError] = useState<string | undefined>();
  const [headerError, setHeaderError] = useState<string | undefined>();
  const [bodyError, setBodyError] = useState<string | undefined>();
  const [toleranceError, setToleranceError] = useState<string | undefined>();
  const [timestampError, setTimestampError] = useState<string | undefined>();

  async function handleSubmit(values: WebhookFormValues) {
    const secret = values.secret.trim();
    const rawBody = values.rawBody;

    let hasError = false;
    if (secret === "") {
      setSecretError("Webhook signing secret is required (whsec_...)");
      hasError = true;
    } else {
      setSecretError(undefined);
    }

    if (rawBody === "") {
      setBodyError("Paste the exact raw HTTP request body bytes");
      hasError = true;
    } else {
      setBodyError(undefined);
    }

    if (values.mode === "verify") {
      const header = values.signatureHeader?.trim() ?? "";
      if (!header) {
        setHeaderError(`Paste the ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header value`);
        hasError = true;
      } else {
        setHeaderError(undefined);
      }

      const tolText = values.toleranceSeconds?.trim() || String(DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
      const parsedTolerance = Number(tolText);
      if (!/^\d+$/.test(tolText) || !Number.isSafeInteger(parsedTolerance) || parsedTolerance < 0) {
        setToleranceError("Replay window must be a non-negative integer (seconds)");
        hasError = true;
      } else {
        setToleranceError(undefined);
      }

      const nowText = values.nowSeconds?.trim() ?? "";
      const parsedNow = nowText !== "" ? Number(nowText) : undefined;
      if (
        nowText !== "" &&
        (!/^\d+$/.test(nowText) || parsedNow === undefined || !Number.isSafeInteger(parsedNow) || parsedNow <= 0)
      ) {
        setTimestampError("Reference Unix time must be a positive integer");
        hasError = true;
      } else {
        setTimestampError(undefined);
      }

      if (hasError) return;

      const nowSeconds = parsedNow ?? Math.floor(Date.now() / 1000);

      try {
        const result = verifyWebhookSignature({
          secret,
          signatureHeader: header,
          rawBody,
          nowSeconds,
          toleranceSeconds: parsedTolerance,
        });

        await showToast({
          style: result.valid ? Toast.Style.Success : Toast.Style.Failure,
          title: result.valid ? "Webhook signature valid" : "Webhook signature invalid",
          message: result.valid ? `Matched v1[${result.matchedIndex + 1}/${result.signatureCount}]` : result.reason,
        });

        push(
          <VerifyResultDetail
            result={result}
            signatureHeader={header}
            rawBody={rawBody}
            toleranceSeconds={parsedTolerance}
          />,
        );
      } catch (error) {
        await showToast({
          style: Toast.Style.Failure,
          title: "Failed to verify webhook signature",
          message: error instanceof Error ? error.message : String(error),
        });
      }
      return;
    }

    // Sign mode
    const tsText = values.timestamp?.trim() ?? "";
    const parsedTimestamp = tsText !== "" ? Number(tsText) : undefined;
    if (
      tsText !== "" &&
      (!/^\d+$/.test(tsText) ||
        parsedTimestamp === undefined ||
        !Number.isSafeInteger(parsedTimestamp) ||
        parsedTimestamp <= 0)
    ) {
      setTimestampError("Unix timestamp must be a positive integer");
      hasError = true;
    } else {
      setTimestampError(undefined);
    }

    if (hasError) return;

    const timestamp = parsedTimestamp ?? Math.floor(Date.now() / 1000);
    const secondarySecret = values.secondarySecret?.trim() || undefined;

    try {
      if (!Number.isSafeInteger(timestamp) || timestamp <= 0) {
        throw new RangeError("Unix timestamp must be a positive safe integer.");
      }

      const headerValue = buildWebhookSignatureHeader({
        secret,
        timestamp,
        rawBody,
        secondarySecret,
      });

      await Clipboard.copy(headerValue);
      await showToast({
        style: Toast.Style.Success,
        title: "Signed webhook header copied",
        message: `${PAYMOS_WEBHOOK_SIGNATURE_HEADER} copied to clipboard`,
      });

      push(
        <SignedHeaderDetail
          headerValue={headerValue}
          timestamp={timestamp}
          rawBody={rawBody}
          isDualRotation={Boolean(secondarySecret)}
        />,
      );
    } catch (error) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Failed to sign webhook payload",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }

  return (
    <Form
      actions={
        <ActionPanel>
          <Action.SubmitForm
            title={mode === "verify" ? "Verify Signature Offline" : "Generate Signature Header"}
            icon={mode === "verify" ? Icon.Checkmark : Icon.Key}
            onSubmit={handleSubmit}
          />
          <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
        </ActionPanel>
      }
    >
      <Form.Dropdown id="mode" title="Mode" value={mode} onChange={(value) => setMode(value as WebhookToolMode)}>
        <Form.Dropdown.Item value="verify" title="Verify X-Webhook-Signature Header" icon={Icon.Shield} />
        <Form.Dropdown.Item value="sign" title="Sign Raw Payload (Generate Header)" icon={Icon.Key} />
      </Form.Dropdown>

      <Form.PasswordField
        id="secret"
        title="Webhook Secret"
        defaultValue={preferences.webhookSecret ?? ""}
        placeholder="whsec_..."
        error={secretError}
        onChange={() => {
          if (secretError) setSecretError(undefined);
        }}
        info="Processed strictly in memory with Node.js crypto. Never persisted or sent over the network."
      />

      {mode === "verify" ? (
        <>
          <Form.TextField
            id="signatureHeader"
            title={PAYMOS_WEBHOOK_SIGNATURE_HEADER}
            placeholder="t=1700000000,v1=<64-hex>[,v1=<64-hex>]"
            error={headerError}
            onChange={() => {
              if (headerError) setHeaderError(undefined);
            }}
            info="Supports dual-v1 secret rotation headers and rejects duplicate t= timestamps."
          />
          <Form.TextField
            id="toleranceSeconds"
            title="Replay Window (Seconds)"
            defaultValue={String(DEFAULT_WEBHOOK_TOLERANCE_SECONDS)}
            error={toleranceError}
            onChange={() => {
              if (toleranceError) setToleranceError(undefined);
            }}
          />
          <Form.TextField
            id="nowSeconds"
            title="Reference Unix Time (Optional)"
            placeholder="Leave blank for current UTC time"
            error={timestampError}
            onChange={() => {
              if (timestampError) setTimestampError(undefined);
            }}
            info="Optional override in Unix seconds when replaying archived fixtures."
          />
        </>
      ) : (
        <>
          <Form.TextField
            id="timestamp"
            title="Unix Timestamp (Optional)"
            placeholder="Leave blank for current UTC time"
            error={timestampError}
            onChange={() => {
              if (timestampError) setTimestampError(undefined);
            }}
          />
          <Form.PasswordField
            id="secondarySecret"
            title="Secondary Secret (Optional)"
            placeholder="whsec_... (adds a second v1= for rotation testing)"
          />
        </>
      )}

      <Form.TextArea
        id="rawBody"
        title="Raw Payload Body"
        placeholder='{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
        error={bodyError}
        onChange={() => {
          if (bodyError) setBodyError(undefined);
        }}
        info="Exact UTF-8 payload string. Do not pretty-print or re-serialize before verifying."
      />

      <Form.Description
        title="Offline Verification"
        text="Runs locally with node:crypto timingSafeEqual. Supports dual-v1 secret rotation and Paymos canonical t=<unix>,v1=<hex> headers."
      />
    </Form>
  );
}
