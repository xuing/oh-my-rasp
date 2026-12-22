# 控制台

**语言：** [English](console.md) | 简体中文

`console/` 目录是 OhMyRASP 控制平面的 Web 控制台：一个与 Go 控制平面 API 同源部署的 React 单页应用。它只通过由 [api/api/openapi.yaml](../api/api/openapi.yaml) 生成的客户端访问 API，因此控制台与服务端共用同一份契约。

## 技术栈

版本固定在 `console/package.json` 和 `console/Dockerfile` 中：

| 层次 | 依赖包 |
|---|---|
| 运行环境要求 | Node.js（范围见 `engines.node`；Node Alpine 镜像标签见 `console/Dockerfile`） |
| UI 框架 | `react`、`react-dom` |
| 类型检查 | `typescript` 和 `@typescript/native`（别名定义在 `package.json` 中） |
| 构建工具 | `vite`（`@vitejs/plugin-react`） |
| 路由 | `@tanstack/react-router`，文件路由位于 `src/routes/` |
| 数据获取 | `@tanstack/react-query` |
| API 客户端 | `@hey-api/openapi-ts`：类型化 SDK、查询辅助函数和 zod 响应校验，生成在 `src/api/gen/` |
| 表单与校验 | `react-hook-form`、`zod` |
| 组件 | Radix 基础组件、`cmdk`、`sonner`、`lucide-react` |
| 样式 | `tailwindcss`、`@tailwindcss/vite`（主题 token 在 `src/styles.css`） |
| 测试 | `node --test` 单元测试；`@playwright/test` 实况测试 |

## 导航、作用域与访问控制

- **应用页面**位于 `/apps/<应用 ID>/` 下。顶栏切换应用，在支持的页面上还能限定到某个环境。`/` 会打开你上次使用的应用。
- **面向所有应用的页面**（策略、告警、应用）和**管理页面**（用户、审计日志、系统）与之并列。侧边栏和命令菜单（Ctrl+K 或 ⌘K）只列出你的权限允许的页面；打开无权使用的页面会显示“未找到”，与 API 的回应一致。
- **URL 保存视图**：筛选条件、标签页和打开的详情面板都是查询参数，刷新或分享链接看到的内容相同。
- **错误提示**根据 API 返回的 `code` 用读者的语言表述，字段错误显示在对应输入框旁。若他人先修改了同一对象（`expected_revision` 返回 HTTP 409），页面会说明情况并加载最新状态。
- **语言与主题**：English、简体中文和日本語；浅色、深色或跟随系统。两者都在用户菜单和命令菜单中。

## 页面

| 页面 | 路径 | 说明 |
|---|---|---|
| 概览 | `/apps/<id>/overview` | 应用遭受的攻击及其实例的健康状况，可查看整个应用或单个环境。 |
| 威胁 | `/apps/<id>/threats` | 按时间倒序的安全事件，支持分面筛选，包括来源地址。详情面板说明发生了什么、由哪条规则或设置决定、当时生效的策略，并可跳到同一地址发起的其他攻击。支持案例导出，以及通过回收站删除、恢复和彻底清除。 |
| 实例 | `/apps/<id>/instances` | 运行探针的主机及其状态、是拦截还是只上报、版本和正在运行的策略；别名、忽略和删除；如何接入新实例。 |
| 防护 | `/apps/<id>/protection` | 应用或单个环境运行的策略，支持分配、灰度发布、取消分配和从历史恢复，每次操作前都会预览将改变多少个实例。加固、白名单、钩子和决策模型设置，并显示各项继承自哪里。 |
| 软件成分 | `/apps/<id>/software` | 实例加载的依赖，含漏洞和已知被利用的汇总以及 CSV 导出。基线结果按检查项列出，点开可看修复方法和涉及的主机。 |
| 可观测性 | `/apps/<id>/observability` | 来自探针遥测的钩子延迟、单实例开销和策略版本性能。 |
| 设置 | `/apps/<id>/settings` | 名称和描述、环境、应用密钥、删除应用。 |
| 策略 | `/policies`、`/policies/<id>` | 策略、每个版本运行在哪里，以及如何把某处换到另一个版本。草稿编辑器可修改一条或多条规则，用已记录的事件测试规则并说明匹配或不匹配的原因，保存前显示新版本改了什么。 |
| 告警 | `/alerts` | 面向所有应用或单个应用的 Webhook 规则，含条件和测试发送；投递记录会写明每次投递对应的事件。 |
| 应用 | `/applications` | 你可见的应用，以及新建应用。 |
| 用户 | `/admin/users` | 账号、角色和应用访问范围；重置密码、停用和删除。需要 `users:read`。 |
| 审计日志 | `/admin/audit` | 用文字说明谁修改了什么，可按人员、操作和对象筛选，并导出为 CSV。需要 `audit_logs:read`。 |
| 系统 | `/admin/system` | API 公开地址、探针最低版本、当前运行版本，以及预览后删除旧数据。需要 `system:manage`。 |
| 登录 | `/login` | 邮箱和密码，可切换语言和主题。 |

旧版控制台的路径（`/threats`、`/instances`、`/software`、`/protection`、`/observability`、`/access`）会一次性重定向到新位置，作用于你上次使用的应用。

## 本地开发

在 `console/` 目录下运行（Node.js 版本范围见 `console/package.json` 的 `engines.node`）：

```bash
npm ci
npm run dev
```

`npm run dev` 在 `http://127.0.0.1:5273` 提供服务，并将 `/api` 代理到 `VITE_API_TARGET`（默认 `http://127.0.0.1:18090`）。它只监听回环地址；如需对外暴露，请显式设置 `VITE_HOST=0.0.0.0`。指向其他 API 地址：

```bash
VITE_API_TARGET=http://127.0.0.1:18090 npm run dev
```

修改 `api/api/openapi.yaml` 或新增路由文件后，重新生成客户端和路由树：

```bash
npm run gen
```

## 验证

```bash
npm test            # 生成代码是否最新、Prettier、ESLint 与主题类名检查、类型检查、单元测试
npm run build       # 类型检查并生产构建到 dist/
npm run test:live   # 针对运行中的部署运行 Playwright（见下文）
```

`npm run test:live` 使用 Chromium 驱动运行中部署的控制台（首次运行前执行 `npx playwright install chromium`）。目标地址为 `http://127.0.0.1:18091` 或 `OHMYRASP_E2E_LIVE_URL`，以 `OHMYRASP_E2E_ADMIN_EMAIL` / `OHMYRASP_E2E_ADMIN_PASSWORD` 登录，未设置时使用环境变量或根目录 `.env` 中的引导管理员。测试开始前，它通过生成的客户端创建一个名称带有本次运行标记的应用。本次运行创建的每个对象，无论经由该客户端还是在浏览器中创建，都会在创建应答时按 id 记录（`e2e/owned.ts`），结束时只删除这些对象，且先删依赖方；预置的事件先移入回收站再彻底清除。只有应答才能确认删除（成功，或对象已不存在时的 404）；未确认的对象保留在记录中，本次运行判为失败，由下一次运行的准备阶段重试。记录、保存的会话和预置数据位于 `e2e/.state/<host>/`，每个部署一个目录；其中的锁文件阻止针对同一部署的第二次运行启动。预置实例上报的组件清单没有按 id 删除的接口，会随已删除的应用一直保留，直到执行维护清理。`mobile` 项目在 390×844 的触屏尺寸上运行 `mobile.spec.ts`，`accessibility.spec.ts` 用 axe 在浅色和深色主题下扫描每个页面。任一标签页中的控制台报错、页面未捕获异常或 5xx 响应都会使测试失败，除非该 5xx 是测试自己路由并声明的（`expectServerError`）；违反契约的响应也会，因为控制台会将其记录为错误。路由返回的应答在送出前会先按该操作生成的 schema 校验（`contract`）。CI 在 [control.yml](../.github/workflows/control.yml) 的 `compose-smoke` 任务中运行该套件。

检查无法覆盖的贡献规则见 [console/CONVENTIONS.md](../console/CONVENTIONS.md)（英文）。

## 容器与 Nginx 代理

`console/Dockerfile` 使用 Node Alpine 镜像构建 `dist/`，再通过 nginx Alpine 镜像（具体标签见 `console/Dockerfile`）在 `8080` 端口提供服务（在 `docker-compose.yml` 中映射到 `WEB_PORT=18091`）。镜像启动时用 `NGINX_PORT` 和 `API_UPSTREAM` 渲染 [console/nginx/default.conf.template](../console/nginx/default.conf.template)；Dockerfile 为 Compose 设置默认值，Helm chart 在 Kubernetes 中设置这两个变量。渲染后的配置：

- 将 `/api/` 代理到 `API_UPSTREAM`，并透传 `Host`、`X-Forwarded-For` 和 `X-Forwarded-Proto`。
- 仅对成功响应为 `/assets/` 设置 `Cache-Control: public, max-age=31536000, immutable`，滚动升级期间旧 Pod 返回的 404 不会被缓存。
- 为 `index.html` 设置 `Cache-Control: no-cache`，并将 SPA 路由回退到它，浏览器下次加载即可拿到新版本。
- 为每个响应添加 [console/nginx/security-headers.conf](../console/nginx/security-headers.conf) 中的安全头。

## 源码目录结构

```text
console/
  src/
    api/         生成的客户端（gen/）、错误文案、查询失效、调用者权限
    features/    每个页面一个目录：组件、纯逻辑模块及其单元测试
    routes/      文件路由：查询参数 schema、权限守卫、各路径渲染的页面
    shell/       侧边栏、顶栏、应用切换器、命令菜单、用户菜单
    ui/          不依赖 API 的基础组件：表格、面板、对话框、表单字段、图表
    i18n/        文案目录（en 为源，zh 和 ja 必须符合其类型）与格式化函数
    lib/         会话、存储、主题、表单辅助、时间范围
    styles.css   浅色与深色的 Tailwind 主题 token
  nginx/         容器配置模板与安全头
  scripts/       路由生成、生成代码检查、主题类名检查、单元测试解析器
```

## 相关文档

- [Console Conventions](../console/CONVENTIONS.md)：`console/` 中数据、表单、文案和样式的做法（英文）
- [系统架构](architecture.zh-CN.md)：控制台如何对接 Go API 与存储层
- [API Reference](api-reference.md)：控制台调用的 REST 接口说明（英文）
- [快速上手](getting-started.zh-CN.md)：在本地启动完整服务栈
