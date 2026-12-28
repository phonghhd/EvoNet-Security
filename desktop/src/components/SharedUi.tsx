import { featureDisplayNameVi } from "../lib/format";
import { openExternalUrl } from "../lib/ipc";
import { UPGRADE_URL, type ParsedIpcError } from "../lib/types";

export type IconName =
  | "shield"
  | "firewall"
  | "mcp"
  | "scanner"
  | "radar"
  | "soc"
  | "lock"
  | "key"
  | "copy"
  | "check"
  | "folder"
  | "file"
  | "refresh"
  | "alert"
  | "globe"
  | "download"
  | "spark"
  | "trash";

const ICON_PATHS: Record<IconName, string> = {
  shield: "M12 2L4 5v6c0 5.25 3.4 10.05 8 11 4.6-.95 8-5.75 8-11V5l-8-3zm-1 13.5l-3.2-3.2 1.4-1.4 1.8 1.8 4.2-4.2 1.4 1.4-5.6 5.6z",
  firewall: "M12 2c2.5 3.2 5 5.4 5 9.2A5 5 0 017 11.2C7 7.4 9.5 5.2 12 2zm0 11a2 2 0 00-2 2c0 1.4 2 3 2 3s2-1.6 2-3a2 2 0 00-2-2z",
  mcp: "M4 6h16v4H4V6zm0 8h16v4H4v-4zm3-6v0m0 8v0",
  scanner: "M4 7V4h3M17 4h3v3M4 17v3h3M17 20h3v-3M6 12h12",
  radar: "M12 3a9 9 0 109 9h-2a7 7 0 11-7-7V3zm0 4a5 5 0 105 5h-2a3 3 0 11-3-3V7zm0 5l5-5",
  soc: "M12 2a10 10 0 100 20 10 10 0 000-20zm-1 14v-4H7l6-7v4h4l-6 7z",
  lock: "M7 10V7a5 5 0 0110 0v3h1a2 2 0 012 2v7a2 2 0 01-2 2H6a2 2 0 01-2-2v-7a2 2 0 012-2h1zm2 0h6V7a3 3 0 00-6 0v3z",
  key: "M14.5 4a5.5 5.5 0 00-4.9 8L3 18.6V21h3v-2h2v-2h2l1.6-1.6A5.5 5.5 0 1014.5 4zm1 4a1.5 1.5 0 110 3 1.5 1.5 0 010-3z",
  copy: "M8 7h11a2 2 0 012 2v11a2 2 0 01-2 2H8a2 2 0 01-2-2V9a2 2 0 012-2zm-3 9H4a2 2 0 01-2-2V4a2 2 0 012-2h10a2 2 0 012 2v1",
  check: "M5 13l4 4L19 7",
  folder: "M3 6a2 2 0 012-2h4l2 2h8a2 2 0 012 2v10a2 2 0 01-2 2H5a2 2 0 01-2-2V6z",
  file: "M6 2h8l5 5v15a1 1 0 01-1 1H6a1 1 0 01-1-1V3a1 1 0 011-1zm7 1v5h5",
  refresh: "M20 11a8 8 0 10-2.1 5.4M20 4v7h-7",
  alert: "M12 3L2 20h20L12 3zm0 6v5m0 3h.01",
  globe: "M12 2a10 10 0 100 20 10 10 0 000-20zM2 12h20M12 2a15 15 0 010 20M12 2a15 15 0 000 20",
  download: "M12 3v12m0 0l-4-4m4 4l4-4M4 19h16",
  spark: "M12 2l2.4 6.6L21 11l-6.6 2.4L12 20l-2.4-6.6L3 11l6.6-2.4L12 2z",
  trash: "M4 7h16M9 7V4h6v3m-8 0l1 13h8l1-13",
};

export function Icon({ name, size = 16 }: { name: IconName; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.9"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d={ICON_PATHS[name]} />
    </svg>
  );
}

export function UpgradeBanner({
  error,
  onDismiss,
  onGoLicense,
}: {
  error: ParsedIpcError;
  onDismiss: () => void;
  onGoLicense?: () => void;
}) {
  const tierLabel = error.requiredTier === "enterprise" ? "Enterprise" : "Pro";
  const targetUrl = error.upgradeUrl || UPGRADE_URL;

  return (
    <div class="banner upgrade" role="alert">
      <div style={{ display: "flex", gap: "10px", alignItems: "flex-start" }}>
        <span style={{ color: "var(--amber)", marginTop: "2px" }}>
          <Icon name="lock" size={18} />
        </span>
        <div>
          <div style={{ fontWeight: 700, color: "#fde68a", marginBottom: "2px" }}>
            Cần bản quyền EvoNet-Security {tierLabel} để mở khóa
          </div>
          <div class="muted" style={{ fontSize: "12.5px" }}>
            {featureDisplayNameVi(error.feature)} — {error.message}
          </div>
        </div>
      </div>
      <div class="view-actions">
        {onGoLicense && (
          <button type="button" class="btn btn-sm" onClick={onGoLicense}>
            <Icon name="key" size={14} />
            Nạp license.key
          </button>
        )}
        <button
          type="button"
          class="btn btn-amber btn-sm"
          onClick={() => {
            void openExternalUrl(targetUrl);
          }}
        >
          <Icon name="spark" size={14} />
          Nâng cấp {tierLabel}
        </button>
        <button type="button" class="btn btn-ghost btn-sm" onClick={onDismiss} aria-label="Đóng">
          ✕
        </button>
      </div>
    </div>
  );
}

export function NoticeBanner({
  tone,
  message,
  onDismiss,
}: {
  tone: "error" | "success" | "info";
  message: string;
  onDismiss?: () => void;
}) {
  return (
    <div class={`banner ${tone}`} role={tone === "error" ? "alert" : "status"}>
      <div style={{ display: "flex", gap: "9px", alignItems: "center" }}>
        <Icon name={tone === "error" ? "alert" : tone === "success" ? "check" : "shield"} size={16} />
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button type="button" class="btn btn-ghost btn-sm" onClick={onDismiss} aria-label="Đóng">
          ✕
        </button>
      )}
    </div>
  );
}
