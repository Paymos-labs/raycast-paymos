/// <reference types="@raycast/api">

/* 🚧 🚧 🚧
 * This file is auto-generated from the extension's manifest.
 * Do not modify manually. Instead, update the `package.json` file.
 * 🚧 🚧 🚧 */

/* eslint-disable @typescript-eslint/ban-types */

type ExtensionPreferences = {
  /** Payment API Key - Paymos Payment API key (pk_test_* for Sandbox or pk_live_* for Production). Required for invoice commands; not required for offline webhook verification. */
  "apiKey"?: string,
  /** Payment API Secret - HMAC-SHA256 API secret paired with your Payment API key. Used locally to sign API requests and never logged. */
  "apiSecret"?: string,
  /** Project ID - Default prefixed Paymos project ID (prj_...) used when creating and listing invoices. */
  "projectId"?: string,
  /** Webhook Signing Secret - Optional default Paymos webhook signing secret (whsec_...) for offline X-Webhook-Signature verification and signing. */
  "webhookSecret"?: string
}

/** Preferences accessible in all the extension's commands */
declare type Preferences = ExtensionPreferences

declare namespace Preferences {
  /** Preferences accessible in the `create-invoice` command */
  export type CreateInvoice = ExtensionPreferences & {}
  /** Preferences accessible in the `list-invoices` command */
  export type ListInvoices = ExtensionPreferences & {}
  /** Preferences accessible in the `verify-webhook` command */
  export type VerifyWebhook = ExtensionPreferences & {}
}

declare namespace Arguments {
  /** Arguments passed to the `create-invoice` command */
  export type CreateInvoice = {}
  /** Arguments passed to the `list-invoices` command */
  export type ListInvoices = {}
  /** Arguments passed to the `verify-webhook` command */
  export type VerifyWebhook = {}
}

