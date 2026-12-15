# Web 控制台

**语言：** [English](console.md) | 简体中文

`console/` 目录包含 OhMyRasp 控制平面的 Web 前端。它是一个单页 React 应用，与 Go 控制平面 API 同源提供服务。

## 技术栈

具体版本固定在 `console/package.json` 和 `console/Dockerfile` 中：

| 层次 | 依赖包 |
|---|---|
| 运行时要求 | Node.js（版本范围见 `engines.node`；Node Alpine 镜像标签见 `console/Dockerfile`） |
| UI 框架 | `react`、`react-dom` |
| 类型检查 | `typescript` 与 `@typescript/native`（别名定义在 `package.json` 中） |
| 构建工具 | `vite`（`@vitejs/plugin-react`） |
| 路由 | `@tanstack/react-router` |
| 数据获取 | `@tanstack/react-query` |
| 样式 | `tailwindcss`、`@tailwindcss/vite`（`src/styles.css` 中的 CSS-first `@theme`） |
| 动画与图标 | `motion`、`lucide-react` |
| E2E 测试 | `@playwright/test` |
| 国际化（i18n） | 内置 `useT()` / `translate()`（`en`、`zh`、`ja`），由 `scripts/i18n-coverage.ts` 校验 |

## 导航、作用域与错误处理

- **以应用为中心的作用域**：`src/lib/app-context.ts` 在刷新间持久化当前选中的 `applicationId` 与可选的 `environmentId`，保证各视图始终限定在单个应用范围内。
- **按路由懒加载与错误边界**：`src/router.tsx` 将每个路由拆分为独立 chunk，并用 `RootErrorBoundary` 包裹根路由，避免异常的 API 返回或渲染错误导致整个页面白屏。
- **角色守卫**：`appLayout` 下的路由都需要会话令牌（`authToken()`）；`/access` 额外要求 `isPrivileged()`（即 `src/lib/session.ts` 中的 `admin` 或 `security_engineer`）。
- **多语言与主题**：以英文原文为键的翻译表位于 `src/i18n/messages.ts`（含 `zh` 和 `ja`），深色/浅色 CSS 变量定义在 `src/styles.css`（`@theme` 默认深色，`:root.light` 覆盖浅色）。由 [`../console/eslint-rules/conventions.js`](../console/eslint-rules/conventions.js) 与 `npm run i18n:check` 自动强制执行。

## 页面列表

路由定义在 `console/src/router.tsx`，导航链接位于 `console/src/components/shell.tsx`：

| 页面 | 路径 | 路由模块 | 说明 |
|---|---|---|---|
| 总览（Overview） | `/` | `src/routes/overview.tsx` | 所选应用的实时安全态势：威胁趋势、实例健康汇总与攻击类型分布。 |
| 威胁（Threats） | `/threats` | `src/routes/threats.tsx` | 攻击、hook 错误与崩溃事件时间线，支持作用域/严重程度/hook/时间筛选以及事件回收站（软删除、恢复、彻底清理）。 |
| 应用（Applications） | `/applications` | `src/routes/applications.tsx` | 应用与环境清单、注册信息以及应用密钥轮换。 |
| 实例（Instances） | `/instances` | `src/routes/instances.tsx` | 在线 Agent 实例列表、Agent 接入与注册、版本漂移视图以及别名/忽略/删除生命周期控制。 |
| 策略（Policies） | `/policies` | `src/routes/policies.tsx` | 策略集创建、规则校验、基于历史事件的规则模拟、草稿编辑、版本发布、灰度放量与回滚。 |
| 防护配置（Protection Config） | `/protection` | `src/routes/protection.tsx` | 按应用配置的白名单、加固模式、可选语义决策模型（`protection.decision_model`）、依赖漏洞阈值、数据保留控制与维护清理。 |
| 软件与基线（Software & Posture） | `/software` | `src/routes/software.tsx` | Agent 上报的依赖清单（包路径、许可证、CVE）以及配置基线风险项。 |
| 可观测性（Observability） | `/observability` | `src/routes/observability.tsx` | Hook 延迟分位数、单 Agent 开销以及按策略版本统计的性能报告。 |
| 访问与审计（Access & Audit） | `/access` | `src/routes/access.tsx` | 仅限 `admin` 和 `security_engineer` 角色：用户管理、RBAC 角色、告警规则、告警投递记录、审计日志、系统设置与版本状态。 |
| 登录（Login） | `/login` | `src/routes/login.tsx` | 会话认证，附带主题与语言切换。 |

旧版 URL 路径（`/dashboard`、`/events`、`/agents`、`/dependencies`、`/safe/dependency`、`/safe/baseline`、`/algorithm`、`/safe/recycleBin`、`/maintain/whitelist`、`/algorithm/hardening`、`/algorithm/alarm`、`/platform`、`/log/audit`、`/settings/panel`、`/settings/alarm`、`/settings/systemInfo`、`/settings/poolVersion`、`/settings/version`）会通过 `src/router.tsx` 中的 `aliasRedirect` 重定向到当前路由树。

## 本地开发

在 `console/` 目录下执行（Node.js 版本需满足 `console/package.json` 的 `engines.node`）：

```bash
npm ci
npm run dev
```

按 `console/vite.config.ts` 的配置，`npm run dev` 监听 `0.0.0.0:5273`（`strictPort: true`、`allowedHosts: true`），并将 `/api`、`/healthz`、`/readyz`、`/v1/version` 和 `/metrics` 代理到 `VITE_API_TARGET`（默认 `http://localhost:18090`）。如需指向其他 API 地址：

```bash
VITE_API_TARGET=http://127.0.0.1:18090 npm run dev
```

在本地预览生产构建产物：

```bash
npm run preview
```

## 验证命令

`console/package.json` 中的全部脚本：

```bash
# 检查 zh/ja 翻译完整性与带引号的 t("...") 覆盖率
npm run i18n:check

# ESLint（src/**/*.{ts,tsx} + scripts）
npm run lint

# TypeScript 项目类型检查（不产出文件）
npm run typecheck

# i18n 检查 + tsc -b + Vite 生产构建到 dist/
npm run build

# 基于 Mock API 的 Playwright E2E 测试（在 http://127.0.0.1:5273 启动开发服务器）
npx playwright install chromium   # 仅首次需要
npm run test:e2e

# 完整本地验证（i18n:check && lint && typecheck && test:e2e）
npm test

# 针对运行中 Compose 栈的实时 Playwright E2E 冒烟测试
# 从 OHMYRASP_E2E_ADMIN_PASSWORD 或 ../.env 读取凭据
npm run test:e2e:live
```

`playwright.config.ts` 会排除 `live-console.spec.ts`，针对 `http://127.0.0.1:5273` 运行 Mock 浏览器流程。`playwright.live.config.ts` 则针对 `OHMYRASP_E2E_LIVE_URL`（默认 `http://127.0.0.1:18091`）运行 `e2e/live-console.spec.ts`。

## 容器与 Nginx 代理

`console/Dockerfile` 使用 Node Alpine 镜像构建 `dist/`，再通过 nginx Alpine 镜像（具体标签见 `console/Dockerfile`）在 `8080` 端口提供服务（在 `docker-compose.yml` 中映射到 `WEB_PORT=18091`）。`console/nginx.conf` 的职责：

- 将 `/api/` 代理到 `http://api:8080/api/`，并透传 `Host`、`X-Forwarded-For` 和 `X-Forwarded-Proto`。
- 为 `/assets/` 设置 `Cache-Control: public, immutable`（`expires 1y`），并将 SPA 路由回退到 `/index.html`。
- 为每个响应添加严格安全头：`Content-Security-Policy`（`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: strict-origin-when-cross-origin` 和 `Permissions-Policy: geolocation=(), microphone=(), camera=()`。

## 源码目录结构

```text
console/
  src/
    components/  UI 基础组件、SVG 图表、框架外壳与顶栏切换器、页面辅助组件、toast
    i18n/        useT()、translate()、zh/ja 文案表
    lib/         API 客户端与类型、会话存储、应用作用域、查询、主题、格式化工具
    routes/      按路由懒加载的页面组件
    router.tsx   带登录守卫的路由树、RootErrorBoundary、旧路径别名重定向
    main.tsx     QueryClient 与 Router 提供者
    styles.css   Tailwind v4 @theme 深色变量与 :root.light 浅色覆盖
  e2e/           Playwright Mock 测试（console.spec.ts）与实机测试（live-console.spec.ts）
  scripts/       i18n-coverage.ts
```

## 相关文档

- [控制台规范检查](../console/eslint-rules/conventions.js)：自动强制执行的 i18n 与语义主题检查规则
- [系统架构](architecture.zh-CN.md)：控制台如何对接 Go API 与存储层
- [API Reference](api-reference.md)：控制台调用的 REST 接口说明（英文）
- [快速上手](getting-started.zh-CN.md)：在本地启动完整服务栈
