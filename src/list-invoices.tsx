import {
  Action,
  ActionPanel,
  Alert,
  Clipboard,
  Color,
  Detail,
  Icon,
  Keyboard,
  List,
  Toast,
  confirmAlert,
  getPreferenceValues,
  open,
  openExtensionPreferences,
  showToast,
} from "@raycast/api";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  PAYMOS_INVOICE_STATUSES,
  PaymosClient,
  detectKeyInfo,
  isCancellableInvoiceStatus,
  type Invoice,
  type InvoiceListItem,
  type InvoiceStatus,
} from "./api/paymos";

interface ExtensionPreferences {
  apiKey?: string;
  apiSecret?: string;
  projectId?: string;
  webhookSecret?: string;
}

const DEFAULT_PAGE_LIMIT = 25;

function statusColor(status: InvoiceStatus): Color {
  switch (status) {
    case "paid":
    case "paid_over":
      return Color.Green;
    case "confirming":
      return Color.Blue;
    case "awaiting_client":
    case "awaiting_payment":
      return Color.Yellow;
    case "underpaid_waiting":
    case "underpaid":
      return Color.Orange;
    case "expired":
    case "cancelled":
      return Color.Red;
    default:
      return Color.SecondaryText;
  }
}

function statusIcon(status: InvoiceStatus): { source: Icon; tintColor: Color } {
  const color = statusColor(status);
  switch (status) {
    case "paid":
    case "paid_over":
      return { source: Icon.CheckCircle, tintColor: color };
    case "confirming":
      return { source: Icon.Clock, tintColor: color };
    case "awaiting_client":
    case "awaiting_payment":
      return { source: Icon.Hourglass, tintColor: color };
    case "underpaid_waiting":
    case "underpaid":
      return { source: Icon.ExclamationMark, tintColor: color };
    case "expired":
    case "cancelled":
      return { source: Icon.XMarkCircle, tintColor: color };
    default:
      return { source: Icon.Document, tintColor: color };
  }
}

function formatStatusLabel(status: InvoiceStatus): string {
  return status
    .split("_")
    .map((part) => (part ? `${part[0].toUpperCase()}${part.slice(1)}` : part))
    .join(" ");
}

function InvoiceDetailScreen({
  invoiceId,
  client,
  onMutated,
}: {
  invoiceId: string;
  client: PaymosClient;
  onMutated: () => void;
}) {
  const [invoice, setInvoice] = useState<Invoice | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [errorText, setErrorText] = useState<string | null>(null);

  const loadInvoice = useCallback(async () => {
    setIsLoading(true);
    setErrorText(null);
    try {
      const detail = await client.getInvoice(invoiceId);
      setInvoice(detail);
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : String(error));
    } finally {
      setIsLoading(false);
    }
  }, [client, invoiceId]);

  useEffect(() => {
    void loadInvoice();
  }, [loadInvoice]);

  async function handleCancel() {
    if (!invoice || !isCancellableInvoiceStatus(invoice.status)) return;
    const confirmed = await confirmAlert({
      title: "Cancel Invoice?",
      message: `Cancel ${invoice.invoice_id} (${invoice.order.amount} ${invoice.order.currency})? Only invoices in awaiting_client can be cancelled.`,
      primaryAction: {
        title: "Cancel Invoice",
        style: Alert.ActionStyle.Destructive,
      },
    });
    if (!confirmed) return;

    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Cancelling invoice...",
    });
    try {
      const updated = await client.cancelInvoice(invoice.invoice_id, "Cancelled from Raycast");
      setInvoice(updated);
      onMutated();
      toast.style = Toast.Style.Success;
      toast.title = "Invoice cancelled";
      toast.message = updated.invoice_id;
    } catch (error) {
      toast.style = Toast.Style.Failure;
      toast.title = "Unable to cancel invoice";
      toast.message = error instanceof Error ? error.message : String(error);
    }
  }

  if (errorText) {
    return (
      <Detail
        markdown={`# Failed to Load Invoice\n\n\`${invoiceId}\`\n\n${errorText}`}
        actions={
          <ActionPanel>
            <Action title="Retry" icon={Icon.ArrowClockwise} onAction={() => void loadInvoice()} />
            <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
          </ActionPanel>
        }
      />
    );
  }

  if (!invoice) {
    return <Detail isLoading={isLoading} markdown={`Loading invoice \`${invoiceId}\`...`} />;
  }

  const lines = [
    `# Invoice \`${invoice.invoice_id}\``,
    "",
    `- **Checkout URL:** [${invoice.payment_url}](${invoice.payment_url})`,
    `- **Order Amount:** \`${invoice.order.amount} ${invoice.order.currency}\``,
    `- **External Order ID:** \`${invoice.order.external_id}\``,
    `- **Project ID:** \`${invoice.project_id}\``,
  ];

  if (invoice.order.client_id) {
    lines.push(`- **Client ID:** \`${invoice.order.client_id}\``);
  }

  if (invoice.payment) {
    lines.push(
      "",
      "## Payment Details",
      `- **Asset / Network:** \`${invoice.payment.currency}\` on \`${invoice.payment.network}\``,
      `- **Expected:** \`${invoice.payment.expected} ${invoice.payment.currency}\``,
    );
    if (invoice.payment.address) {
      lines.push(`- **Deposit Address:** \`${invoice.payment.address}\``);
    }
    if (invoice.payment.paid) {
      lines.push(`- **Paid:** \`${invoice.payment.paid} ${invoice.payment.currency}\``);
    }
    if (invoice.payment.remaining) {
      lines.push(`- **Remaining:** \`${invoice.payment.remaining} ${invoice.payment.currency}\``);
    }
    if (invoice.payment.fee) {
      lines.push(`- **Fee:** \`${invoice.payment.fee} ${invoice.payment.currency}\``);
    }
    if (invoice.payment.net) {
      lines.push(`- **Net Credited:** \`${invoice.payment.net} ${invoice.payment.currency}\``);
    }
    if (invoice.payment.transfers && invoice.payment.transfers.length > 0) {
      lines.push("", "## On-Chain Transfers");
      for (const transfer of invoice.payment.transfers) {
        const hashDisplay = transfer.explorer_url
          ? `[${transfer.tx_hash}](${transfer.explorer_url})`
          : `\`${transfer.tx_hash}\``;
        lines.push(`- \`${transfer.amount}\` (${transfer.status}) — ${hashDisplay}`);
      }
    }
  }

  return (
    <Detail
      isLoading={isLoading}
      markdown={lines.join("\n")}
      metadata={
        <Detail.Metadata>
          <Detail.Metadata.Label title="Invoice ID" text={invoice.invoice_id} />
          <Detail.Metadata.TagList title="Status">
            <Detail.Metadata.TagList.Item
              text={formatStatusLabel(invoice.status)}
              color={statusColor(invoice.status)}
            />
            <Detail.Metadata.TagList.Item
              text={invoice.is_test ? "Sandbox" : "Production"}
              color={invoice.is_test ? Color.Orange : Color.Green}
            />
          </Detail.Metadata.TagList>
          <Detail.Metadata.Label title="Amount" text={`${invoice.order.amount} ${invoice.order.currency}`} />
          <Detail.Metadata.Label
            title="Network"
            text={invoice.payment?.network ?? invoice.order.network ?? "Not selected yet"}
          />
          <Detail.Metadata.Label title="Created (UTC)" text={new Date(invoice.created_at * 1000).toISOString()} />
          {invoice.expires_at && (
            <Detail.Metadata.Label title="Expires (UTC)" text={new Date(invoice.expires_at * 1000).toISOString()} />
          )}
          {invoice.completed_at && (
            <Detail.Metadata.Label title="Completed (UTC)" text={new Date(invoice.completed_at * 1000).toISOString()} />
          )}
          <Detail.Metadata.Separator />
          <Detail.Metadata.Link title="Hosted Checkout" target={invoice.payment_url} text={invoice.payment_url} />
        </Detail.Metadata>
      }
      actions={
        <ActionPanel>
          <Action.CopyToClipboard title="Copy Payment URL" content={invoice.payment_url} icon={Icon.Link} />
          <Action.OpenInBrowser title="Open Checkout Page" url={invoice.payment_url} />
          {invoice.payment?.address && (
            <Action.CopyToClipboard title="Copy Deposit Address" content={invoice.payment.address} />
          )}
          <Action.CopyToClipboard title="Copy Invoice ID" content={invoice.invoice_id} />
          {isCancellableInvoiceStatus(invoice.status) && (
            <Action
              title="Cancel Invoice"
              icon={Icon.XMarkCircle}
              style={Action.Style.Destructive}
              onAction={() => void handleCancel()}
            />
          )}
          <Action
            title="Refresh"
            icon={Icon.ArrowClockwise}
            shortcut={Keyboard.Shortcut.Common.Refresh}
            onAction={() => void loadInvoice()}
          />
        </ActionPanel>
      }
    />
  );
}

export default function ListInvoicesCommand() {
  const preferences = getPreferenceValues<ExtensionPreferences>();
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [invoices, setInvoices] = useState<InvoiceListItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [errorText, setErrorText] = useState<string | null>(null);

  const keyInfo = detectKeyInfo(preferences.apiKey ?? "");

  const client = useMemo(() => {
    const apiKey = preferences.apiKey?.trim() ?? "";
    const apiSecret = preferences.apiSecret?.trim() ?? "";
    if (!apiKey || !apiSecret) return null;
    try {
      return new PaymosClient({ apiKey, apiSecret });
    } catch {
      return null;
    }
  }, [preferences.apiKey, preferences.apiSecret]);

  const fetchPage = useCallback(
    async (cursor?: string) => {
      if (!client) {
        setErrorText("Configure your Payment API key (pk_test_* / pk_live_*) and secret in Extension Preferences.");
        setIsLoading(false);
        return;
      }

      setIsLoading(true);
      setErrorText(null);
      try {
        const page = await client.listInvoices({
          project_id: preferences.projectId?.trim() || undefined,
          limit: DEFAULT_PAGE_LIMIT,
          cursor,
          status: statusFilter === "all" ? undefined : [statusFilter as InvoiceStatus],
        });
        setInvoices((previous) => (cursor ? [...previous, ...page.items] : page.items));
        setNextCursor(page.next_cursor);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        setErrorText(message);
        await showToast({
          style: Toast.Style.Failure,
          title: "Failed to load invoices",
          message,
        });
      } finally {
        setIsLoading(false);
      }
    },
    [client, preferences.projectId, statusFilter],
  );

  useEffect(() => {
    void fetchPage();
  }, [fetchPage]);

  async function handleCopyPaymentUrl(item: InvoiceListItem) {
    if (!client) return;
    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Fetching payment URL...",
    });
    try {
      const detail = await client.getInvoice(item.invoice_id);
      await Clipboard.copy(detail.payment_url);
      toast.style = Toast.Style.Success;
      toast.title = "Payment URL copied";
      toast.message = detail.payment_url;
    } catch (error) {
      toast.style = Toast.Style.Failure;
      toast.title = "Failed to fetch payment URL";
      toast.message = error instanceof Error ? error.message : String(error);
    }
  }

  async function handleOpenCheckout(item: InvoiceListItem) {
    if (!client) return;
    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Opening checkout...",
    });
    try {
      const detail = await client.getInvoice(item.invoice_id);
      await open(detail.payment_url);
      await toast.hide();
    } catch (error) {
      toast.style = Toast.Style.Failure;
      toast.title = "Failed to open checkout";
      toast.message = error instanceof Error ? error.message : String(error);
    }
  }

  async function handleCancelInvoice(item: InvoiceListItem) {
    if (!client || !isCancellableInvoiceStatus(item.status)) return;
    const confirmed = await confirmAlert({
      title: "Cancel Invoice?",
      message: `Cancel ${item.invoice_id} (${item.amount} ${item.currency}, order ${item.external_order_id})?`,
      primaryAction: {
        title: "Cancel Invoice",
        style: Alert.ActionStyle.Destructive,
      },
    });
    if (!confirmed) return;

    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Cancelling invoice...",
    });
    try {
      await client.cancelInvoice(item.invoice_id, "Cancelled from Raycast");
      toast.style = Toast.Style.Success;
      toast.title = "Invoice cancelled";
      toast.message = item.invoice_id;
      await fetchPage();
    } catch (error) {
      toast.style = Toast.Style.Failure;
      toast.title = "Failed to cancel invoice";
      toast.message = error instanceof Error ? error.message : String(error);
    }
  }

  const navigationTitle =
    keyInfo.environment === "sandbox"
      ? "Paymos Invoices (Sandbox)"
      : keyInfo.environment === "production"
        ? "Paymos Invoices (Production)"
        : "Paymos Invoices";

  return (
    <List
      isLoading={isLoading}
      navigationTitle={navigationTitle}
      searchBarPlaceholder="Filter loaded invoices by ID, order ID, asset, or status..."
      searchBarAccessory={
        <List.Dropdown tooltip="Filter by Status" value={statusFilter} onChange={setStatusFilter}>
          <List.Dropdown.Item title="All Statuses" value="all" />
          <List.Dropdown.Section title="Invoice Status">
            {PAYMOS_INVOICE_STATUSES.map((status) => (
              <List.Dropdown.Item key={status} title={formatStatusLabel(status)} value={status} />
            ))}
          </List.Dropdown.Section>
        </List.Dropdown>
      }
    >
      {errorText ? (
        <List.EmptyView
          icon={Icon.ExclamationMark}
          title="Could Not Load Invoices"
          description={errorText}
          actions={
            <ActionPanel>
              <Action title="Retry" icon={Icon.ArrowClockwise} onAction={() => void fetchPage()} />
              <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
            </ActionPanel>
          }
        />
      ) : invoices.length === 0 && !isLoading ? (
        <List.EmptyView
          icon={Icon.Receipt}
          title="No Invoices Found"
          description={`No invoices matched project ${preferences.projectId || "(all projects)"}.`}
          actions={
            <ActionPanel>
              <Action title="Refresh" icon={Icon.ArrowClockwise} onAction={() => void fetchPage()} />
              <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
            </ActionPanel>
          }
        />
      ) : (
        <>
          {invoices.map((item) => {
            const accessories: List.Item.Accessory[] = [];
            if (item.is_test) {
              accessories.push({
                tag: { value: "Sandbox", color: Color.Orange },
              });
            }
            if (item.network) {
              accessories.push({ tag: item.network });
            }
            accessories.push({
              tag: {
                value: formatStatusLabel(item.status),
                color: statusColor(item.status),
              },
            });
            accessories.push({
              date: new Date(item.created_at * 1000),
              tooltip: `Created ${new Date(item.created_at * 1000).toISOString()}`,
            });

            return (
              <List.Item
                key={item.invoice_id}
                icon={statusIcon(item.status)}
                title={`${item.amount} ${item.currency}`}
                subtitle={`${item.external_order_id} · ${item.invoice_id}`}
                keywords={[
                  item.invoice_id,
                  item.external_order_id,
                  item.currency,
                  item.status,
                  item.network ?? "",
                  item.client_id ?? "",
                ]}
                accessories={accessories}
                actions={
                  <ActionPanel>
                    {client && (
                      <Action.Push
                        title="Inspect Invoice"
                        icon={Icon.Eye}
                        target={
                          <InvoiceDetailScreen
                            invoiceId={item.invoice_id}
                            client={client}
                            onMutated={() => void fetchPage()}
                          />
                        }
                      />
                    )}
                    <Action
                      title="Copy Payment URL"
                      icon={Icon.Link}
                      shortcut={Keyboard.Shortcut.Common.Copy}
                      onAction={() => void handleCopyPaymentUrl(item)}
                    />
                    <Action
                      title="Open Checkout Page"
                      icon={Icon.Globe}
                      shortcut={Keyboard.Shortcut.Common.Open}
                      onAction={() => void handleOpenCheckout(item)}
                    />
                    {isCancellableInvoiceStatus(item.status) && (
                      <Action
                        title="Cancel Pending Invoice"
                        icon={Icon.XMarkCircle}
                        style={Action.Style.Destructive}
                        shortcut={Keyboard.Shortcut.Common.Remove}
                        onAction={() => void handleCancelInvoice(item)}
                      />
                    )}
                    <ActionPanel.Section>
                      <Action.CopyToClipboard title="Copy Invoice ID" content={item.invoice_id} />
                      <Action.CopyToClipboard title="Copy External Order ID" content={item.external_order_id} />
                    </ActionPanel.Section>
                    <ActionPanel.Section>
                      {nextCursor && (
                        <Action
                          title="Load More Invoices"
                          icon={Icon.Download}
                          onAction={() => void fetchPage(nextCursor)}
                        />
                      )}
                      <Action
                        title="Refresh"
                        icon={Icon.ArrowClockwise}
                        shortcut={Keyboard.Shortcut.Common.Refresh}
                        onAction={() => void fetchPage()}
                      />
                      <Action title="Open Extension Preferences" icon={Icon.Gear} onAction={openExtensionPreferences} />
                    </ActionPanel.Section>
                  </ActionPanel>
                }
              />
            );
          })}

          {nextCursor && (
            <List.Item
              key="__load_more__"
              icon={Icon.PlusCircle}
              title="Load More Invoices"
              subtitle={`Fetch next ${DEFAULT_PAGE_LIMIT} invoices`}
              actions={
                <ActionPanel>
                  <Action title="Load More Invoices" icon={Icon.Download} onAction={() => void fetchPage(nextCursor)} />
                </ActionPanel>
              }
            />
          )}
        </>
      )}
    </List>
  );
}
