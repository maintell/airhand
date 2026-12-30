# syntax=docker/dockerfile:1
# Airhand 控制面（airhand-control）：独立 Cargo 工作区，构建上下文是仓库根目录。
# ── 构建 ──────────────────────────────────────────────
FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY crates ./crates
COPY control/Cargo.toml control/Cargo.lock ./control/
COPY control/src ./control/src
COPY control/migrations ./control/migrations
WORKDIR /src/control
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/control/target \
    cargo build --release --locked \
 && cp target/release/airhand-control /airhand-control

# ── 运行（distroless，以 root 运行，挂载进来的 /data 可直接写入） ──
FROM gcr.io/distroless/cc-debian12
COPY --from=builder /airhand-control /usr/local/bin/airhand-control
# 管理后台前端构建产物（先执行 cd control/admin && pnpm install && pnpm build）
COPY control/admin/dist /usr/share/airhand/admin
ENV AIRHAND_CONTROL_LISTEN=0.0.0.0:38443 \
    AIRHAND_CONTROL_INTERNAL_LISTEN=0.0.0.0:38444 \
    AIRHAND_CONTROL_DB=/data/control.db \
    AIRHAND_CONTROL_DATA=/data \
    AIRHAND_CONTROL_ADMIN_DIR=/usr/share/airhand/admin \
    RUST_LOG=info
VOLUME ["/data"]
EXPOSE 38443/tcp
EXPOSE 38444/tcp
ENTRYPOINT ["/usr/local/bin/airhand-control"]
