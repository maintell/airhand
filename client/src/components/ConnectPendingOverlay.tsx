import { cancelConnect } from "../lib/actions";
import { useT } from "../lib/i18n";
import { useStore } from "../lib/store";

/** v11 主页发起连接：等待管理员审批 / 被控端本机同意的覆盖层（截止时间与取消） */
export function ConnectPendingOverlay() {
  const t = useT();
  const gate = useStore((s) => s.draft.gate);
  if (!gate) return null;
  const approval = gate.kind === "approval" ? gate : null;
  return (
    <div className="stage-overlay">
      <div className="overlay-card">
        <span className="spinner large" />
        <h2 className="overlay-title" role="status">
          {t(approval ? "session.approvalPending" : "session.hostConsentPending")}
        </h2>
        <p className="muted">
          {approval
            ? t("session.approvalPendingHint", {
              time: new Date(approval.expiresAtMs).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
            })
            : t("session.hostConsentPendingHint")}
        </p>
        <div className="overlay-actions">
          <button type="button" className="ghost-btn" onClick={cancelConnect}>{t("connect.cancel")}</button>
        </div>
      </div>
    </div>
  );
}
