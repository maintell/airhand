import { useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from "react";
import {
  forgetDevice, openSession, openTerminal, renameDevice, resetDraft, restoreDevice, setAutoHostMute, setAutoPrivacy,
} from "../lib/actions";
import { api, type DevicePresence, type DeviceTree, type DeviceTreeDevice, type SavedDevice } from "../lib/api";
import { bestCodec } from "../lib/codec";
import { devicePlatform, deviceTitle, fmtCode, matchDevice, relativeTime } from "../lib/devices";
import { getLang, useT } from "../lib/i18n";
import { errorText, sessionStateText } from "../lib/messages";
import { matchPreset, presetName, presetSettings } from "../lib/presets";
import type { RemoteSession } from "../lib/session";
import { isDesktop, selectedRelay, store, useSession, useStore, type Draft } from "../lib/store";
import { ToggleRow } from "./SettingsView";
import devicesIllustration from "./devices.svg";
import {
  IconAndroid, IconApple, IconAppWindow, IconExtension, IconEye, IconHistory, IconLayers, IconLinux, IconMonitor,
  IconMore, IconPencil, IconPlus, IconSearch, IconShield, IconTerminal, IconTrash, IconVolumeOff, IconWindows,
} from "./Icons";

const DEVICE_ICONS = {
  mac: IconApple, ios: IconApple, windows: IconWindows, linux: IconLinux, android: IconAndroid, unknown: IconMonitor,
};

/** 网页版的列表只在本次访问中有效；不为显示历史额外存储设备数据。 */
export function DeviceList() {
  const t = useT();
  const relay = useStore(selectedRelay);
  const allDevices = useStore((s) => s.devices);
  const devices = allDevices.filter((d) => d.server === relay.server);
  const savingServers = useStore((s) => s.savingServers);
  const [presence, setPresence] = useState<DevicePresence>(() => new Map());
  useLayoutEffect(() => {
    if (savingServers || !relay.link || !relay.server) {
      setPresence(new Map());
      return;
    }
    return relay.link.watchDevices(relay.server, allDevices, setPresence);
  }, [relay.link, relay.server, allDevices, savingServers]);
  const saved = useStore((s) => s.devicesSaved);
  const saveFailed = useStore((s) => s.devicesSaveFailed);
  const sessions = useStore((s) => s.sessions);
  const busy = useStore((s) => s.draft.busy || s.savingServers);
  const disabled = busy || relay.status.state !== "connected";
  const preset = useStore((s) => s.draft.preset);
  const codec = bestCodec(useStore((s) => s.decoders));
  const [query, setQuery] = useState("");
  const [removed, setRemoved] = useState<SavedDevice | null>(null);
  const search = useRef<HTMLInputElement>(null);
  const web = api.kind === "web";
  const v11 = useStore((s) => s.app?.protocolVersion === 11);
  const deviceStatus = useStore((s) => s.device);
  // 设备行始终对应远程桌面，不跟随控制码表单的连接方式。
  const desktops = new Map(sessions.filter(isDesktop)
    .filter((s) => s.server === relay.server && s.mode === "desktop").map((s) => [s.code, s]));
  const shown = devices.filter((d) => matchDevice(d, query));

  // v11：带租户 token 的角色按控制面两级树（租户 → 客户端）显示；GuestUser/TenantUser 不列其他客户端
  const role = deviceStatus?.role ?? "guest_user";
  const roleLabel = deviceStatus?.roleLabel ?? "GuestUser";
  const controllerRole = ["tenant_manager", "agent_user", "service_user", "system_admin"].includes(role);
  const treeMode = v11 && !!api.device?.tree && controllerRole;
  const restricted = v11 && !controllerRole;
  const [tree, setTree] = useState<DeviceTree | null>(null);
  const [treeLoading, setTreeLoading] = useState(false);
  const [treeError, setTreeError] = useState<string | null>(null);

  useEffect(() => {
    if (!treeMode) {
      setTree(null);
      return;
    }
    const fn = api.device?.tree;
    if (!fn) return;
    let live = true;
    setTreeLoading(true);
    const raw = query.trim();
    const digits = raw.replace(/\s+/g, "");
    const serverQuery = /^\d+$/.test(digits) ? digits : raw;
    const timer = window.setTimeout(() => {
      void fn(serverQuery || undefined).then(
        (next) => {
          if (!live) return;
          setTree(next);
          setTreeError(null);
          setTreeLoading(false);
        },
        (e) => {
          if (!live) return;
          setTreeError(errorText(e));
          setTreeLoading(false);
        },
      );
    }, query.trim() ? 200 : 0);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [treeMode, query, deviceStatus?.role, deviceStatus?.tokenPresent]);

  useEffect(() => {
    if (!removed) return;
    const timer = window.setTimeout(() => setRemoved(null), 6000);
    return () => clearTimeout(timer);
  }, [removed]);

  const groups = (tree?.tenants ?? []).map((g) => ({
    ...g,
    devices: g.devices.filter((d) => !query.trim() || matchTreeDevice(d, query)),
  }));
  const treeCount = (tree?.tenants ?? []).reduce((n, g) => n + g.devices.length, 0);
  const totalCount = treeMode ? treeCount : devices.length;

  return (
    <section className="card devices" aria-labelledby="devices-title">
      <header className="card-head">
        <h2 id="devices-title" className="card-title">
          <IconLayers size={22} />{t(web ? "devices.recent" : "devices.title")}
          {totalCount > 0 && <span className="count">{totalCount}</span>}
        </h2>
        {v11 && (
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {deviceStatus?.shortCode && (
              <span className="badge mono" title={t("device.shortCode")}>{deviceStatus.shortCode}</span>
            )}
            {deviceStatus && <span className="badge">{roleLabel}</span>}
            {(role === "service_user" || role === "system_admin") && (
              <button type="button" className="ghost-btn small" onClick={() => store.setView("assistant")}>
                {t("assistant.title")}
              </button>
            )}
          </div>
        )}
        {!v11 && (
          <button className="icon-btn" title={t("grid.add")} aria-label={t("grid.add")} disabled={busy}
            onClick={() => {
              resetDraft();
              store.goHome();
            }}><IconPlus size={24} /></button>
        )}
      </header>
      {(treeMode || devices.length > 0 || query) && (
        <search className="device-search">
          <IconSearch size={19} />
          <input type="search" name="devices" ref={search} value={query} autoComplete="off" spellCheck={false}
            placeholder={t(treeMode ? "devices.searchId" : "devices.search")}
            aria-label={t(treeMode ? "devices.searchId" : "devices.search")}
            onChange={(e) => setQuery(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && !e.nativeEvent.isComposing) setQuery("");
            }} />
        </search>
      )}
      {removed?.server === relay.server && (
        <div className="undo-bar" role="status">
          <span className="ellipsis">{t("devices.removed", { name: deviceTitle(removed) })}</span>
          <button className="text-btn" onClick={() => {
            restoreDevice(removed);
            setRemoved(null);
          }}>{t("devices.undo")}</button>
        </div>
      )}
      {restricted ? (
        <div className="devices-empty">
          <img src={devicesIllustration} width="252" height="158" alt="" />
          <div>
            <h3>{role === "tenant_user" ? t("devices.tenantUserTitle") : t("devices.guestTitle")}</h3>
            <p>{t(role === "tenant_user" ? "devices.tenantUserBody" : "devices.guestBody")}</p>
            {role === "tenant_user" && (deviceStatus?.identity || deviceStatus?.remark) && (
              <p>{[deviceStatus?.identity, deviceStatus?.remark].filter(Boolean).join(" · ")}</p>
            )}
            <button type="button" className="ghost-btn small" onClick={() => store.openSettings("device")}>
              {t("device.openSettings")}
            </button>
          </div>
        </div>
      ) : treeMode ? (
        treeError ? (
          <p className="field-error" role="alert">{treeError}</p>
        ) : !tree && treeLoading ? (
          <div className="loading"><span className="spinner tiny" /></div>
        ) : groups.some((g) => g.devices.length > 0) ? (
          <div className="device-tenants">
            {groups.filter((g) => g.devices.length > 0 || !query.trim()).map((g) => (
              <section key={g.tenantId} className="device-tenant" aria-label={g.tenantName}>
                <h3 className="device-tenant-title">
                  {g.tenantName || "未分配"} <span className="count">{g.devices.length}</span>
                </h3>
                {g.devices.length === 0 ? (
                  <p className="field-hint">—</p>
                ) : (
                  <ul className="device-grid" role="list">
                    {g.devices.map((d) => {
                      const savedDevice = treeToSaved(d);
                      return (
                        <DeviceItem key={`${d.tenantId}/${d.deviceId}`} device={savedDevice} info={d}
                          online={d.online} session={desktops.get(d.deviceId)} disabled={disabled}
                          controllable={d.controllable} videoReady={!!codec} v11={v11}
                          onOpen={(mode) => {
                            if (mode === "terminal") void openTerminal(d.deviceId);
                            else if (codec) void openSession(d.deviceId, savedDevice.quality ?? presetSettings(preset, codec), { mode });
                          }}
                          onForget={() => {}} />
                      );
                    })}
                  </ul>
                )}
              </section>
            ))}
          </div>
        ) : query ? (
          <div className="devices-empty">
            <p>{t("devices.noMatch")}</p>
            <button className="text-btn" onClick={() => {
              setQuery("");
              search.current?.focus();
            }}>{t("devices.clearSearch")}</button>
          </div>
        ) : (
          <div className="devices-empty">
            <img src={devicesIllustration} width="252" height="158" alt="" />
            <div><h3>{roleLabel}</h3><p>{t("devices.none")}</p></div>
          </div>
        )
      ) : shown.length > 0 ? (
        <ul className="device-grid" role="list">
          {shown.map((d) => (
            <DeviceItem key={`${d.server}/${d.code}`} device={d} online={presence.get(d.code)}
              session={desktops.get(d.code)} disabled={disabled} videoReady={!!codec} v11={v11}
              onOpen={(mode) => {
                if (mode === "terminal") void openTerminal(d.code);
                else if (codec) void openSession(d.code, d.quality ?? presetSettings(preset, codec), { mode });
              }}
              onForget={() => {
                forgetDevice(d);
                setRemoved(d);
              }} />
          ))}
        </ul>
      ) : query ? (
        <div className="devices-empty">
          <p>{t("devices.noMatch")}</p>
          <button className="text-btn" onClick={() => {
            setQuery("");
            search.current?.focus();
          }}>{t("devices.clearSearch")}</button>
        </div>
      ) : (
        <div className="devices-empty">
          <img src={devicesIllustration} width="252" height="158" alt="" />
          <div>
            <h3>{t(v11
              ? deviceStatus && !deviceStatus.enrolled ? "device.notEnrolled"
                : deviceStatus && !deviceStatus.loggedIn ? "device.emptySignIn" : "devices.none"
              : "devices.none")}</h3>
            {v11
              ? deviceStatus && !deviceStatus.enrolled && <p>{t("device.emptyNotEnrolled")}</p>
              : saved && <p>{t("devices.empty")}</p>}
          </div>
        </div>
      )}
      {saveFailed && <p className="field-error" role="alert">{t("devices.saveFailed")}</p>}
      {!v11 && !saved && <p className="card-foot"><IconHistory size={16} />{t("devices.hintWeb")}</p>}
    </section>
  );
}

function treeToSaved(d: DeviceTreeDevice): SavedDevice {
  return {
    server: "v11",
    code: d.deviceId,
    alias: null,
    name: d.displayName || d.hostname || d.shortCode || d.deviceId,
    os: d.os || "",
    resume: null,
    lastUsed: 0,
    quality: null,
    hostKey: null,
  };
}

function matchTreeDevice(d: DeviceTreeDevice, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const digits = q.replace(/\s/g, "");
  const hay = [d.shortCode, d.displayName, d.hostname, d.identity, d.remark, d.tenantName, d.os, d.deviceId]
    .join(" ")
    .toLowerCase();
  return hay.includes(q) || (/^\d+$/.test(digits) && d.shortCode.includes(digits));
}

function DeviceItem({ device, info, online, session, disabled, controllable = true, videoReady, v11, onOpen, onForget }: {
  device: SavedDevice;
  info?: DeviceTreeDevice;
  online?: boolean;
  session?: RemoteSession;
  disabled: boolean;
  controllable?: boolean;
  videoReady: boolean;
  v11: boolean;
  onOpen: (mode: Draft["mode"]) => void;
  onForget: () => void;
}) {
  const t = useT();
  useSession(session);
  const [editing, setEditing] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const more = useRef<HTMLButtonElement>(null);
  const actions = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (expanded) actions.current?.scrollIntoView({ block: "nearest" });
  }, [expanded]);
  const title = deviceTitle(device);
  const code = fmtCode(device.code);
  const moreLabel = t("devices.actions", { name: title });
  const open = (mode: Draft["mode"]) => (e: MouseEvent<HTMLButtonElement>) => {
    e.currentTarget.focus({ preventScroll: true });
    setExpanded(false);
    onOpen(mode);
  };
  const platform = session?.hostPlatform ?? devicePlatform(device.os);
  const windowsOrMac = platform === "windows" || platform === "mac";
  // 有些 Linux 发行版的名称识别不出来。实际请求要等对方报告支持静音。
  const isComputer = platform !== "android" && platform !== "ios";
  const Icon = DEVICE_ICONS[platform];
  const preset = device.quality && matchPreset(device.quality);
  const status = session
    ? session.state === "live" ? t("devices.open") : sessionStateText(session)
    : relativeTime(device.lastUsed, Date.now(), getLang() === "zh" ? "zh-CN" : "en");
  const quality = !session && device.quality && (preset ? presetName(preset) : t("connect.customQuality"));
  const subtitle = [status, quality].filter(Boolean).join(" · ");
  const presenceLabel = !session && online !== undefined ? t(online ? "devices.online" : "devices.offline") : undefined;
  const detail = [
    t("connect.desktop"), title, info?.shortCode && `#${info.shortCode}`, presenceLabel,
    device.name !== title && device.name, info?.identity, info?.remark, info?.tenantName,
    device.os, !v11 && code !== title && code, subtitle,
  ].filter(Boolean).join(" · ");
  const meta = (
    <span className="device-sub">
      {session ? (
        <span className={`dot ${session.state}`} aria-hidden="true" />
      ) : presenceLabel && (
        <span className={`dot ${online ? "online" : "offline"}`} role="img" aria-label={presenceLabel} title={presenceLabel} />
      )}
      {!session && windowsOrMac && device.autoPrivacy && (
        <span className="device-pref-icon" title={t("devices.autoPrivacy")}>
          <IconShield size={14} /><span className="visually-hidden">{t("devices.autoPrivacy")}</span>
        </span>
      )}
      {!session && isComputer && device.autoHostMute && (
        <span className="device-pref-icon" title={t("devices.autoHostMute")}>
          <IconVolumeOff size={14} /><span className="visually-hidden">{t("devices.autoHostMute")}</span>
        </span>
      )}
      {info?.shortCode && <span className="mono">#{info.shortCode}</span>}
      {!v11 && <span>{code}</span>}
      {v11 && info?.identity && <span className="ellipsis">· {info.identity}</span>}
      {subtitle && <span className="ellipsis">· {subtitle}</span>}
    </span>
  );
  const summary = (
    <>
      <span className="avatar"><Icon size={19} /></span>
      <span className="device-meta">
        {editing ? (
          <input className="device-rename" autoFocus defaultValue={title} maxLength={60} aria-label={t("devices.rename")}
            autoComplete="off" spellCheck={false} enterKeyHint="done"
            onFocus={(e) => e.currentTarget.select()}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.nativeEvent.keyCode === 229) return;
              if (e.key === "Escape") e.currentTarget.value = title;
              if (e.key === "Escape" || e.key === "Enter") {
                e.preventDefault();
                e.currentTarget.blur();
              }
            }}
            onBlur={(e) => {
              if (e.currentTarget.value !== title) renameDevice(device, e.currentTarget.value);
              setEditing(false);
            }} />
        ) : (
          <>
            <span className="visually-hidden">{t("connect.desktop")} </span>
            <span className="device-name ellipsis">{title}</span>
            {device.os && <span className="visually-hidden">{device.os}</span>}
          </>
        )}
        {meta}
      </span>
    </>
  );
  return (
    <li className={`device-item ${session ? "open" : ""}`}
      // 按下时先别让上一行失焦收起：列表会移动，松手时可能点不到原来的按钮。
      // 点击标签时也要等浏览器把焦点交给开关。
      onMouseDown={(e) => {
        if (e.target instanceof Element && e.target.closest("button, label")) e.preventDefault();
      }}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) setExpanded(false);
      }}
      onKeyDown={(e) => {
        if (expanded && e.key === "Escape") {
          setExpanded(false);
          more.current?.focus();
        }
      }}>
      {editing ? (
        <div className="device-main">{summary}</div>
      ) : (
        <button type="button" className="device-main device-open" title={detail}
          disabled={!controllable || ((disabled || !videoReady) && (!session || session.state === "closed"))} onClick={open("desktop")}>
          {summary}
        </button>
      )}
      {isComputer && controllable && (
        <button type="button" className="icon-btn" disabled={disabled} title={t("devices.terminal")}
          aria-label={`${t("connect.openTerminal")} · ${title}`} onClick={open("terminal")}>
          <IconTerminal size={17} />
        </button>
      )}
      {controllable && (
        <button type="button" ref={more} className="icon-btn more" aria-label={moreLabel} title={moreLabel}
          aria-expanded={expanded} onClick={(e) => {
            e.currentTarget.focus({ preventScroll: true });
            setExpanded(!expanded);
          }}><IconMore size={21} /></button>
      )}
      {expanded && (
        <div className="device-actions" ref={actions}>
          <div className="device-modes" role="group" aria-label={t("connect.mode")}>
            <button type="button" disabled={disabled || !videoReady} onClick={open("viewOnly")} title={t("connect.viewOnlyTip")}>
              <IconEye size={17} />{t("connect.viewOnly")}
            </button>
            {isComputer && (
              <button type="button" disabled={disabled} onClick={open("terminal")} title={t("devices.terminal")}>
                <IconTerminal size={17} />{t("connect.openTerminal")}
              </button>
            )}
            {windowsOrMac && (
              <button type="button" disabled={disabled || !videoReady} onClick={open("extension")}>
                <IconExtension size={17} />{t("connect.extension")}
              </button>
            )}
            {platform === "windows" && (
              <button type="button" disabled={disabled || !videoReady} onClick={open("application")} title={t("apps.choose")}>
                <IconAppWindow size={17} />{t("connect.application")}
              </button>
            )}
          </div>
          {isComputer && (
            <div className="device-preferences">
              {windowsOrMac && (
                <ToggleRow
                  title={t("devices.autoPrivacy")}
                  desc={t("devices.autoPrivacyHint")}
                  checked={device.autoPrivacy === true}
                  onChange={(on) => setAutoPrivacy(device, on)}
                />
              )}
              <ToggleRow
                title={t("devices.autoHostMute")}
                desc={t("devices.autoHostMuteHint")}
                checked={device.autoHostMute === true}
                onChange={(on) => setAutoHostMute(device, on)}
              />
            </div>
          )}
          {!v11 && (
            <>
              <button type="button" onClick={() => { setExpanded(false); setEditing(true); }}><IconPencil size={16} />{t("devices.rename")}</button>
              <button type="button" onClick={onForget}><IconTrash size={16} />{t("devices.forget")}</button>
            </>
          )}
        </div>
      )}
    </li>
  );
}
