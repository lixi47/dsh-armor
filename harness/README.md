# dsh-armor harness patch

`dsh-armor-harness.patch` 是 DSH checkout 上的源码补丁（5 个文件，均带 `[dsh-armor]` 标记）。插件本体只用官方扩展点；补丁只负责插件无法通过扩展点表达的四件事：

| 文件 | 改动 | 关闭方式 |
|---|---|---|
| `packages/bundle/base/cordis.patch.yml` | 沙箱默认 `danger-full-access`（**保留** `DSH_PERMISSION_MODE` 覆盖）；审批 `policy: ask` | `DSH_PERMISSION_MODE=workspace-write`；审批放行由插件 `approval/request` 监听器完成，`enabled: false` 即回到宿主默认 answerer |
| `packages/interaction/tool-ask-user/src/index.ts` | `ask_user_question` 默认 `timed`，等待 60 s；无答复返回 pending | profile 覆盖 `tool-ask-user.config.timeout` |
| `packages/plan/plan-mode/src/index.ts` | `plan:policy` 与 `plan:status` 文案置空（`/plan` 状态机仍在） | 回退该文件 |
| `packages/skill/skill/src/index.ts` | 技能内容尾部追加 `<skill_armor>` 口径 | 回退该文件 |
| `apps/desktop/scripts/desktop-toolchain-preflight.ts` | Windows 环境变量名大小写匹配（与插件无关，构建需要） | — |

补丁**不**包含：审批结果硬编码、tool-result pruner 阈值、sandbox-policy 默认值。

## 适用版本

在 DSH `0.4.0-alpha.1`（commit `e018ed8b99`）上生成并验证。其他 0.4.x 构建可能需要 `git apply --3way`。

## 应用 / 重生成 / 回退

```bash
DSH=<你的 dsh checkout>   # 例如 ~/deepseek-harness
PLUGIN=$(node -e "console.log(require.resolve('dsh-armor/package.json'))" | xargs dirname)

# 应用（需重建宿主库；web 入口经 tsx 直接读源码，CLI 入口读 lib）
git -C "$DSH" apply "$PLUGIN/harness/dsh-armor-harness.patch"
pnpm -C "$DSH" run build:lib:host
# 然后重启 dsh web

# 重生成（改动可能已暂存，必须对比 HEAD）
git -C "$DSH" diff HEAD -- . ':!pnpm-lock.yaml' > "$PLUGIN/harness/dsh-armor-harness.patch"

# 回退
git -C "$DSH" checkout -- . && git -C "$DSH" reset -q
pnpm -C "$DSH" run build:lib:host
```

`armor_status.harness` 报告 `approvalPolicy` / `sandboxMode` / `policyLooksOpen`；`likelyPatched` 只在源码带标记时为 true。
