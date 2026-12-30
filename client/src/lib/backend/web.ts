// 网页版：浏览器打开 airhand-web 的端口，控制端服务跑在那台机器上（web/src/console.rs）。
//
// 会话和桌面版一样走 WebSocket（console.ts），连的是同一个端口的 `/ws`。网页版自己的：
// * 剪贴板在浏览器里同步（navigator.clipboard），规则与桌面版相同：只同步连接之后的变化，并抑制回声；
// * 没有被控端、托盘和窗口；"我的设备"不保存。
import type {
  AgentConfig,
  AgentConversation,
  AgentConversationDetail,
  AppInfo,
  Backend,
  Command,
  ConnectionGate,
  ConnectOptions,
  DeviceApi,
  DeviceStatus,
  DeviceTree,
  Problem,
  SavedDevice,
  SessionEvent,
  SessionInfo,
} from "../api";
import { ConsoleLink, type MediaView } from "../console";
import { getLang } from "../i18n";
import { THEME_KEY, type ThemePref } from "../theme";
import { browserWallpaper, type Wallpaper } from "../wallpaper";

interface V11Target {
  deviceId: string
  displayName?: string
  os?: string
  online?: boolean
  scopes?: string[]
  requiresHostConsent?: boolean
  requiresAdminApproval?: boolean
  forceRelay?: boolean
}

/** 一个会话的剪贴板同步 */
interface Clip {
  /** connect 返回之后才知道 */
  sid: number | null;
  /** 是否同步 */
  enabled: boolean;
  /** 双方已经一致的剪贴板文本；null 表示还没读到过本机剪贴板（第一次读到的内容不发送） */
  synced: string | null;
}

/** 与 airhand_proto::session::MAX_CLIPBOARD_TEXT 相同（按字符数粗略限制，服务端还会按字节检查） */
const MAX_CLIPBOARD = 1 << 20;
const CLIPBOARD_POLL_MS = 1000;

/** 同一个地址（也可能在反向代理的子路径下）的 `ws` */
function consoleUrl(): string {
  const url = new URL("ws", location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.search = "";
  url.hash = "";
  return url.href;
}

interface V11Config {
  protocolVersion?: number
  controlPlaneName?: string
  relay?: { endpoint?: string; fingerprint?: string }
  console?: { enabled?: boolean; path?: string }
}

/** 同源相对地址（页面在 /console/ 下时为 /console/api/...） */
function pageUrl(rel: string): string {
  return new URL(rel, location.href).toString()
}

async function jsonOrThrow<T>(res: Response): Promise<T> {
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!res.ok) {
    const err = data && typeof data === "object" ? (data as { error?: { message?: string }; message?: string }) : null
    const msg = err?.error?.message || err?.message || (typeof data === "string" && data.trim()) || `HTTP ${res.status}`
    throw new Error(msg)
  }
  return data as T
}

class WebConsole extends ConsoleLink implements Backend {
  readonly kind = "web" as const;
  /** 在浏览器的标签页里，没有自己的窗口 */
  readonly frame = null;

  private configPromise: Promise<V11Config> | null = null;
  private clips = new Set<Clip>();
  /** 最近一次读到 / 写入的本机剪贴板文本 */
  private clipSeen: string | null = null;
  /** 页面没有焦点时浏览器不让写剪贴板：先记下，回到页面时再写 */
  private clipToWrite: { text: string; revision: number; source: Clip } | null = null;
  private clipRevision = 0;
  private clipWriteTask: Promise<void> | null = null;
  private clipBusy = false;

  constructor() {
    super(async () => consoleUrl());
    setInterval(() => {
      if (document.hasFocus()) void this.syncClipboard(false);
    }, CLIPBOARD_POLL_MS);
    // 在别的程序里复制完切回来：马上同步
    window.addEventListener("focus", () => void this.syncClipboard(false));
  }

  /** v11：控制面下发的公开配置；旧版 airhand-web 没有这个接口，返回 {}。 */
  private v11Config(): Promise<V11Config> {
    if (!this.configPromise) {
      this.configPromise = fetch(pageUrl("api/config"), { credentials: "same-origin" })
        .then((r) => (r.ok ? r.json() : {}))
        .then((v: V11Config) => (v && v.protocolVersion === 11 ? v : {}))
        .catch(() => ({}));
    }
    return this.configPromise;
  }

  readonly device: DeviceApi = {
    status: async () => (await jsonOrThrow<DeviceStatus>(await fetch(pageUrl("api/client/status"), { credentials: "same-origin" }))),
    enroll: async () => {
      throw new Error("The web console enrolls automatically; configure AIRHAND_CONTROL_URL and AIRHAND_CONTROL_CA")
    },
    cancelEnroll: async () => (await this.device.status()),
    login: async () => {
      throw new Error("The web console uses tenant tokens instead of account login")
    },
    logout: async () => (await this.device.status()),
    refresh: async () => (await jsonOrThrow<DeviceStatus>(await fetch(pageUrl("api/client/report"), { method: "POST", credentials: "same-origin" }))),
    onChanged: () => () => {},
    setToken: async (token: string) => {
      const next = await jsonOrThrow<DeviceStatus>(await fetch(pageUrl("api/client/token"), {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      }))
      this.reconnectNow()
      return next
    },
    clearToken: async () => {
      const next = await jsonOrThrow<DeviceStatus>(await fetch(pageUrl("api/client/token"), {
        method: "DELETE",
        credentials: "same-origin",
      }))
      this.reconnectNow()
      return next
    },
    tree: async (query?: string) => {
      const url = new URL("api/client/tree", location.href)
      if (query && query.trim()) url.searchParams.set("q", query.trim())
      return jsonOrThrow<DeviceTree>(await fetch(url, { credentials: "same-origin" }))
    },
    report: async () => (await this.device.refresh()),
    agentConfig: async () => jsonOrThrow<AgentConfig>(
      await fetch(pageUrl("api/agent/config"), { credentials: "same-origin" }),
    ),
    agentConversations: async () => jsonOrThrow<{ items: AgentConversation[] }>(
      await fetch(pageUrl("api/agent/conversations"), { credentials: "same-origin" }),
    ),
    agentCreateConversation: async (title?: string) => jsonOrThrow<AgentConversation>(
      await fetch(pageUrl("api/agent/conversations"), {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: title ?? "" }),
      }),
    ),
    agentConversation: async (id: string) => jsonOrThrow<AgentConversationDetail>(
      await fetch(pageUrl(`api/agent/conversations/${encodeURIComponent(id)}`), { credentials: "same-origin" }),
    ),
    agentDeleteConversation: async (id: string) => {
      const res = await fetch(pageUrl(`api/agent/conversations/${encodeURIComponent(id)}`), {
        method: "DELETE",
        credentials: "same-origin",
      })
      if (!res.ok) await jsonOrThrow<unknown>(res)
    },
    agentAction: async (id: string, kind: "confirm" | "cancel") => {
      await jsonOrThrow<unknown>(await fetch(
        pageUrl(`api/agent/actions/${encodeURIComponent(id)}/${kind}`),
        {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        },
      ))
    },
    agentSend: async (id: string, content: string, onEvent: (ev: { type?: string; text?: string; message?: string }) => void) => {
      const res = await fetch(pageUrl(`api/agent/conversations/${encodeURIComponent(id)}/messages`), {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
        body: JSON.stringify({ content }),
      })
      if (!res.ok) await jsonOrThrow<unknown>(res)
      if (!res.body) throw new Error("streaming response is not supported by this browser")
      const reader = res.body.getReader()
      const dec = new TextDecoder()
      let buf = ""
      let failed = ""
      const handleLine = (line: string) => {
        if (!line.startsWith("data:")) return
        try {
          const ev = JSON.parse(line.slice(5).trim()) as { type?: string; text?: string; message?: string }
          if (ev.type === "error" && ev.message) {
            failed = ev.message
            onEvent(ev)
          } else if (ev.type === "delta" && ev.text) {
            onEvent({ type: "delta", text: ev.text })
          }
        } catch {
          /* ignore malformed line */
        }
      }
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        buf += dec.decode(value, { stream: true })
        const lines = buf.split("\n")
        buf = lines.pop() ?? ""
        for (const line of lines) handleLine(line)
      }
      buf += dec.decode()
      if (buf) handleLine(buf)
      if (failed) throw new Error(failed)
    },
  };

  override async appInfo(): Promise<AppInfo> {
    const cfg = await this.v11Config();
    if (cfg.protocolVersion === 11) {
      // v11：Web 控制台本身也是一个客户端；GuestUser/TenantUser 没有控制端会话，不能等 WebSocket 才给出界面信息。
      const status = await this.device.status().catch(() => null);
      this.protocol = 11;
      return {
        version: "web",
        server: cfg.relay?.endpoint ?? "",
        pinned: !!cfg.relay?.fingerprint,
        hostname: status?.name ?? status?.deviceId ?? "Airhand Web",
        protocolVersion: 11,
        lang: getLang(),
      };
    }
    // 旧版网页控制台：界面语言由浏览器决定
    const info = await super.appInfo();
    return { ...info, lang: getLang() };
  }

  override async connect(
    code: string,
    opts: ConnectOptions,
    view: MediaView | null,
    onEvent: (ev: SessionEvent) => void,
    clipboard: boolean,
    onGate?: (gate: ConnectionGate) => void,
  ): Promise<SessionInfo> {
    const clip: Clip = { sid: null, enabled: clipboard, synced: this.clipSeen };
    this.clips.add(clip);
    const events = (ev: SessionEvent) => {
      if (ev.type === "viewOnly" && (ev.on || ev.locked)) this.pauseClipboard(clip);
      if (ev.type === "clipboard") return this.remoteClipboard(clip, ev.text);
      if (ev.type === "closed") this.clips.delete(clip);
      onEvent(ev);
    };
    try {
      const info = await super.connect(code, opts, view, events, clipboard, onGate);
      clip.sid = info.sid;
      return info;
    } catch (e) {
      this.clips.delete(clip);
      throw e;
    }
  }

  /** 剪贴板同步的开关在浏览器里 */
  override command(c: Command): Promise<void> {
    if (c.cmd === "clipboardSync") return this.clipboardSync(c.sid, c.enabled);
    if (c.cmd === "disconnect") for (const clip of this.clips) if (clip.sid === c.sid) this.clips.delete(clip);
    return super.command(c);
  }

  // ───────────────────────── 剪贴板 ─────────────────────────

  /** `ask`：没有权限时请求权限（只在用户操作时这样做，浏览器会弹出询问） */
  private async readClipboard(ask: boolean): Promise<string | null> {
    if (!navigator.clipboard?.readText) return null;
    if (!ask) {
      try {
        const p = await navigator.permissions.query({ name: "clipboard-read" as PermissionName });
        if (p.state !== "granted") return null;
      } catch {
        // 不支持查询这个权限（例如 Firefox）：只在用户操作时读
        return null;
      }
    }
    try {
      return await navigator.clipboard.readText();
    } catch {
      return null;
    }
  }

  private writeClipboard(text: string, source: Clip): Promise<void> {
    this.clipToWrite = { text, revision: ++this.clipRevision, source };
    return this.flushClipboard();
  }

  /** 串行写入，只保留最新待执行值；旧调用的失败不能恢复已经被替换的重试。 */
  private flushClipboard(): Promise<void> {
    if (this.clipWriteTask) return this.clipWriteTask;
    const drain = async () => {
      while (this.clipToWrite !== null) {
        const update = this.clipToWrite;
        try {
          await navigator.clipboard.writeText(update.text);
        } catch {
          if (this.clipToWrite === update) break; // 等下次获得焦点再试
          continue; // 已有更新的值，继续写最新的
        }
        if (this.clipToWrite === update) {
          this.clipSeen = update.text;
          this.clipToWrite = null;
        }
      }
    };
    this.clipWriteTask = drain().finally(() => {
      this.clipWriteTask = null;
    });
    return this.clipWriteTask;
  }

  /** 被控端复制了文本 */
  private remoteClipboard(clip: Clip, text: string) {
    if (!clip.enabled) return;
    clip.synced = text;
    void this.writeClipboard(text, clip);
  }

  /**
   * 本机剪贴板有变化就发给打开了同步的会话。
   *
   * 读到空的时候不发 clipboardCleared：网页版的文件是粘贴时才公告的（见 Session.offerFiles），
   * 浏览器剪贴板里是文件时 readText 也是空的，发了会把刚粘贴的文件撤回。换成文字时 Rust 那边会撤回
   */
  private async syncClipboard(ask: boolean) {
    if (this.clipBusy) return;
    this.clipBusy = true;
    try {
      if (document.hasFocus()) await this.flushClipboard();
      if (this.clipToWrite !== null || this.clipWriteTask !== null) return;
      if (![...this.clips].some((c) => c.enabled && c.sid !== null)) return;
      const revision = this.clipRevision;
      const text = await this.readClipboard(ask);
      // 读取期间收到远端更新：这个读结果属于更早的状态，不能回传。
      if (revision !== this.clipRevision || text === null || text === "" || text.length > MAX_CLIPBOARD) return;
      this.clipSeen = text;
      for (const c of this.clips) {
        if (c.synced === null) {
          c.synced = text;
        } else if (c.sid !== null && c.synced !== text) {
          // 关闭同步的会话也要记下，否则重新打开时会把旧内容发过去
          c.synced = text;
          if (c.enabled) void super.command({ cmd: "clipboard", sid: c.sid, text }).catch(() => {});
        }
      }
    } finally {
      this.clipBusy = false;
    }
  }

  private pauseClipboard(clip: Clip) {
    clip.enabled = false;
    clip.synced = null;
    if (this.clipToWrite?.source === clip) this.clipToWrite = null;
  }

  private async clipboardSync(sid: number, enabled: boolean) {
    const clip = [...this.clips].find((c) => c.sid === sid);
    if (!clip) return;
    if (!enabled) return this.pauseClipboard(clip);
    clip.enabled = true;
    clip.synced = null;
    // 不补发关闭期间复制的内容，包括恢复控制时暂时没有读取权限的情况。
    const revision = this.clipRevision;
    const text = await this.readClipboard(true);
    if (clip.enabled && revision === this.clipRevision && this.clipToWrite === null && text !== null) {
      clip.synced = text;
      this.clipSeen = text;
    }
  }

  async localClipboardText() {
    const text = await this.readClipboard(true);
    if (text === null) throw { kind: "clipboardBlocked" } satisfies Problem;
    return text;
  }

  // 网页版没有托盘和窗口
  async setLanguage() {}
  /** 未设置时默认深色，用户明确选择的“跟随系统”也必须保存。 */
  async setTheme(theme: ThemePref) {
    localStorage.setItem(THEME_KEY, theme);
  }
  loadWallpaper() {
    return browserWallpaper();
  }
  async saveWallpaper(value: Wallpaper) {
    await browserWallpaper(value);
  }
  onLangChanged() {
    return () => {};
  }
  async setWindowFullscreen() {}
  onWindowFullscreenExit() {
    return () => {};
  }
  // 旧版网页控制台不保存"我的设备"；v11 从控制面 /api/client/targets 读取当前角色可连接的设备。
  async loadDevices() {
    const cfg = await this.v11Config();
    if (cfg.protocolVersion !== 11) return null;
    const res = await fetch(pageUrl("api/client/targets"), { credentials: "same-origin" });
    if (!res.ok) return [];
    const data = (await res.json()) as { items?: V11Target[] };
    return (data.items ?? []).map((t) => ({
      server: "v11",
      code: t.deviceId,
      alias: null,
      name: t.displayName || t.deviceId,
      os: t.os || "",
      resume: null,
      lastUsed: 0,
      quality: null,
      hostKey: null,
    } satisfies SavedDevice));
  }
  async saveDevices() {}
}

export function webBackend(): Backend {
  return new WebConsole();
}
