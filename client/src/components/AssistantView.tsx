// AI 助手（ServiceUser / SystemAdmin）：复用控制面 /api/v1/agent/*，仅查询/分析受控客户端。
// 桌面端经 Tauri 命令 + agent-stream 事件代理；网页端经同源 /api/agent/* 代理。
import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  type AgentAction,
  type AgentConfig,
  type AgentConversation,
  type AgentConversationDetail,
  type AgentMessage,
} from "../lib/api";
import { errorText } from "../lib/messages";
import { store, useStore } from "../lib/store";
import { useT } from "../lib/i18n";
import { IconArrowLeft, IconPlus, IconTrash } from "./Icons";

function messageText(m: AgentMessage): string {
  const c = m.content;
  if (typeof c === "string") return c;
  if (c && typeof c === "object" && typeof c.content === "string") return c.content;
  return "";
}

export function AssistantView() {
  const t = useT();
  const status = useStore((s) => s.device);
  const role = status?.role ?? "guest_user";
  const allowed = role === "service_user" || role === "system_admin";
  const deviceApi = api.device;
  const hasAgent = !!deviceApi?.agentConfig;

  const [config, setConfig] = useState<AgentConfig | null>(null);
  const [configError, setConfigError] = useState<string | null>(null);
  const [conversations, setConversations] = useState<AgentConversation[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [detail, setDetail] = useState<AgentConversationDetail | null>(null);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [streamText, setStreamText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const streamRef = useRef("");
  const endRef = useRef<HTMLDivElement>(null);

  const loadConversations = useCallback(async () => {
    if (!deviceApi?.agentConversations) return;
    try {
      const res = await deviceApi.agentConversations();
      setConversations(res.items ?? []);
    } catch (e) {
      setError(errorText(e));
    }
  }, [deviceApi]);

  const loadDetail = useCallback(async (id: string) => {
    if (!deviceApi?.agentConversation) return;
    try {
      setDetail(await deviceApi.agentConversation(id));
    } catch (e) {
      setError(errorText(e));
    }
  }, [deviceApi]);

  useEffect(() => {
    if (!allowed || !hasAgent) return;
    void deviceApi!.agentConfig!().then(setConfig, (e) => setConfigError(errorText(e)));
    void loadConversations();
  }, [allowed, hasAgent, deviceApi, loadConversations]);

  useEffect(() => {
    setDetail(null);
    if (activeId) void loadDetail(activeId);
  }, [activeId, loadDetail]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: "end" });
  }, [detail?.messages.length, streamText, sending]);

  const createConversation = async (): Promise<string | null> => {
    if (!deviceApi?.agentCreateConversation) return null;
    try {
      const c = await deviceApi.agentCreateConversation();
      await loadConversations();
      setActiveId(c.id);
      return c.id;
    } catch (e) {
      setError(errorText(e));
      return null;
    }
  };

  const send = async (preset?: string) => {
    const content = (preset ?? input).trim();
    if (!content || sending || !deviceApi?.agentSend) return;
    setSending(true);
    setError(null);
    streamRef.current = "";
    setStreamText("");
    try {
      let cid = activeId;
      if (!cid) {
        cid = await createConversation();
        if (!cid) return;
      }
      let evError = "";
      await deviceApi.agentSend(cid, content, (ev) => {
        if (ev.type === "delta" && ev.text) {
          streamRef.current += ev.text;
          setStreamText(streamRef.current);
        } else if (ev.type === "error" && ev.message) {
          evError = ev.message;
        }
      });
      setInput("");
      await loadDetail(cid);
      await loadConversations();
      if (evError) setError(evError);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setSending(false);
      setStreamText("");
    }
  };

  const act = async (id: string, kind: "confirm" | "cancel") => {
    if (!deviceApi?.agentAction || busyAction) return;
    setBusyAction(id + kind);
    try {
      await deviceApi.agentAction(id, kind);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusyAction(null);
      if (activeId) await loadDetail(activeId);
    }
  };

  const removeConversation = async (id: string) => {
    if (!deviceApi?.agentDeleteConversation) return;
    try {
      await deviceApi.agentDeleteConversation(id);
      if (activeId === id) {
        setActiveId(null);
        setDetail(null);
      }
      await loadConversations();
    } catch (e) {
      setError(errorText(e));
    }
  };

  // 离开助手页面时，停止/忽略仍在进行的流（命令完成前页面仍挂载）
  useEffect(() => {
    return () => {
      streamRef.current = "";
    };
  }, []);

  const back = (
    <button type="button" className="ghost-btn small" onClick={() => store.goHome()}>
      <IconArrowLeft size={16} />{t("assistant.back")}
    </button>
  );

  if (!allowed) {
    return (
      <div style={{ padding: 24 }}>
        <h1 className="page-title">{t("assistant.title")}</h1>
        <p className="row-desc">{t("assistant.notAllowed")}</p>
        {back}
      </div>
    );
  }
  if (!hasAgent) {
    return (
      <div style={{ padding: 24 }}>
        <h1 className="page-title">{t("assistant.title")}</h1>
        <p className="row-desc">{t("assistant.notConfigured")}</p>
        {back}
      </div>
    );
  }
  if (configError) {
    return (
      <div style={{ padding: 24 }}>
        <h1 className="page-title">{t("assistant.title")}</h1>
        <p className="field-error" role="alert">{configError}</p>
        {back}
      </div>
    );
  }
  if (!config) {
    return (
      <div style={{ padding: 24 }}>
        <h1 className="page-title">{t("assistant.title")}</h1>
        <div className="loading"><span className="spinner tiny" /></div>
      </div>
    );
  }
  if (!config.enabled || !config.configured) {
    return (
      <div style={{ padding: 24 }}>
        <h1 className="page-title">{t("assistant.title")}</h1>
        <p className="row-desc">{t("assistant.notConfigured")}</p>
        {back}
      </div>
    );
  }

  const messages = detail?.messages ?? [];
  const actions: AgentAction[] = detail?.actions ?? [];
  return (
    <div
      style={{
        padding: 20,
        height: "100%",
        boxSizing: "border-box",
        overflow: "auto",
        display: "flex",
        flexDirection: "column",
        gap: 12,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
        {back}
        <div>
          <h1 className="page-title" style={{ margin: 0 }}>{t("assistant.title")}</h1>
          <div className="row-desc">{t("assistant.subtitle")}</div>
        </div>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "220px minmax(0, 1fr)", gap: 14, alignItems: "start" }}>
        <div className="card" style={{ padding: 10 }}>
          <button type="button" className="ghost-btn small" style={{ width: "100%", marginBottom: 8 }}
            onClick={() => void createConversation()}>
            <IconPlus size={16} />{t("assistant.newConversation")}
          </button>
          {conversations.length === 0 ? (
            <div className="row-desc" style={{ fontSize: 12 }}>{t("assistant.noConversations")}</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {conversations.map((c) => (
                <div
                  key={c.id}
                  role="button"
                  tabIndex={0}
                  style={{
                    display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4,
                    padding: "6px 8px", borderRadius: 6, cursor: "pointer",
                    background: activeId === c.id ? "var(--accent-soft, rgba(127,127,127,.16))" : undefined,
                  }}
                  onClick={() => setActiveId(c.id)}
                  onKeyDown={(e) => e.key === "Enter" && setActiveId(c.id)}
                >
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontSize: 12 }}>
                    {c.title || t("assistant.newConversation")}
                  </span>
                  <button type="button" className="icon-btn" title={t("assistant.delete")} aria-label={t("assistant.delete")}
                    onClick={(e) => {
                      e.stopPropagation();
                      void removeConversation(c.id);
                    }}>
                    <IconTrash size={14} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
        <div className="card" style={{ padding: 14, minHeight: 380, display: "flex", flexDirection: "column" }}>
          {!activeId ? (
            <div>
              <div className="row-desc" style={{ marginBottom: 10 }}>{t("assistant.empty")}</div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {(["assistant.example1", "assistant.example2", "assistant.example3"] as const).map((key) => (
                  <button key={key} type="button" className="ghost-btn small" onClick={() => void send(t(key))}>
                    {t(key)}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <>
              <div style={{ display: "flex", flexDirection: "column", gap: 8, flex: 1, overflowY: "auto", marginBottom: 12, maxHeight: 460 }}>
                {messages.length === 0 && !sending && (
                  <div className="row-desc">{t("assistant.empty")}</div>
                )}
                {messages.map((m) => {
                  const text = messageText(m);
                  if (m.role === "tool") {
                    return (
                      <div key={m.id} style={{ fontSize: 12 }}>
                        <div className="row-desc" style={{ marginBottom: 2 }}>
                          {t("assistant.toolResult")}{m.content && typeof m.content === "object" && m.content.name ? ` · ${m.content.name}` : ""}
                        </div>
                        <pre style={{ margin: 0, maxHeight: 140, overflow: "auto", whiteSpace: "pre-wrap" }}>{text}</pre>
                      </div>
                    );
                  }
                  const isUser = m.role === "user";
                  const calls = m.content && typeof m.content === "object" ? m.content.tool_calls ?? [] : [];
                  return (
                    <div
                      key={m.id}
                      style={{
                        alignSelf: isUser ? "flex-end" : "flex-start",
                        maxWidth: "88%",
                        background: isUser ? "var(--accent-soft, rgba(127,127,127,.16))" : "var(--surface-2, rgba(127,127,127,.08))",
                        border: "1px solid var(--line-2, rgba(127,127,127,.2))",
                        borderRadius: 8,
                        padding: "8px 10px",
                        whiteSpace: "pre-wrap",
                      }}
                    >
                      {text || (calls.length ? t("assistant.callingTools") : "")}
                      {!isUser && calls.length > 0 && (
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 6, fontSize: 11 }}>
                          {calls.map((c, i) => <span key={i} className="badge">{c.function?.name || "tool"}</span>)}
                        </div>
                      )}
                    </div>
                  );
                })}
                {sending && streamText && (
                  <div
                    style={{
                      alignSelf: "flex-start", maxWidth: "88%",
                      background: "var(--surface-2, rgba(127,127,127,.08))",
                      border: "1px solid var(--line-2, rgba(127,127,127,.2))",
                      borderRadius: 8, padding: "8px 10px", whiteSpace: "pre-wrap",
                    }}
                  >
                    {streamText}
                  </div>
                )}
                {sending && !streamText && <div className="row-desc">{t("assistant.sending")}</div>}
                <div ref={endRef} />
              </div>
              {actions.length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <div className="row-desc" style={{ marginBottom: 6 }}>{t("assistant.confirmActions")}</div>
                  {actions.map((a) => (
                    <div key={a.id} style={{ border: "1px solid var(--line-2, rgba(127,127,127,.2))", borderRadius: 8, padding: "8px 10px", marginBottom: 8 }}>
                      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4, fontSize: 12 }}>
                        <span className="mono">{a.tool}</span>
                        <span className="badge">{a.status}</span>
                      </div>
                      <pre style={{ margin: "4px 0", maxHeight: 120, overflow: "auto", whiteSpace: "pre-wrap" }}>
                        {JSON.stringify(a.args ?? {}, null, 2)}
                      </pre>
                      {a.status === "pending" && (
                        <div style={{ display: "flex", gap: 8 }}>
                          <button type="button" className="primary-btn small" disabled={!!busyAction}
                            onClick={() => void act(a.id, "confirm")}>{t("assistant.confirm")}</button>
                          <button type="button" className="ghost-btn small" disabled={!!busyAction}
                            onClick={() => void act(a.id, "cancel")}>{t("assistant.cancel")}</button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {error && <div className="field-error" role="alert" style={{ marginBottom: 8 }}>{error}</div>}
              <div style={{ display: "flex", gap: 8, alignItems: "flex-end" }}>
                <textarea
                  className="text-input"
                  rows={2}
                  style={{ flex: 1, resize: "vertical" }}
                  placeholder={t("assistant.placeholder")}
                  value={input}
                  disabled={sending}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void send();
                    }
                  }}
                />
                <button type="button" className="primary-btn" disabled={sending || !input.trim()} onClick={() => void send()}>
                  {sending ? t("assistant.sending") : t("assistant.send")}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
