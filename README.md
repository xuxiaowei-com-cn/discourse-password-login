# Discourse 账号密码 App 登录插件

这个插件给 **iOS App 内原生用户名密码登录**提供接口：App 自己画用户名 / 密码表单，把凭据和
hCaptcha / reCAPTCHA token 交给插件；插件校验账号密码、账号状态与两步验证后，签发与
`/user-api-key/new` 完全一致的用户 API Key。App 最终只保存 `User-Api-Key`，不保存密码，也不创建
浏览器登录会话。

插件**只提供 App 原生接口**，不增加网页登录入口，也不自动注册账号。已有账号、密码和 2FA 仍由
Discourse 本身管理；网页登录、注册和找回密码继续走 Discourse 原有页面。

## 前置条件

- Discourse 3.2 或更新版本；
- 官方 [`discourse-captcha`](https://meta.discourse.org/t/discourse-captcha/291383) 插件已启用并配置好
  hCaptcha、reCAPTCHA v2 或 reCAPTCHA v3（`password_login_require_captcha` 默认开启）；
- 论坛允许本地登录：`enable_local_logins` 为 true，且没有启用 `enable_discourse_connect`（SSO 接管时
  原生密码登录不可用，App 会回落到浏览器登录）。

## 安装

```sh
cd /var/www/discourse/plugins
git clone https://cnb.cool/xuxiaowei.com.cn/discourse-password-login.git
cd /var/www/discourse
bin/rails db:migrate
```

本插件没有数据库迁移，也没有前端资源；重启 Discourse 后在后台
**插件 → 账号密码 App 登录** 打开设置。

## 设置

| 设置 | 默认 | 说明 |
|--|--|--|
| `password_login_enabled` | false | 总开关；关闭时 `status.enabled=false`，`challenge` / `user-api-key` 返回 404 |
| `password_login_ios_enabled` | false | 允许 iOS App 使用原生账号密码登录；关闭时 App 不显示该入口 |
| `password_login_require_captcha` | true | 登录前要求完成人机验证。开启时必须启用并配置 `discourse-captcha`，否则原生入口不可用 |

`status` 中的 `native` 只有在总开关、iOS 开关、本地登录许可、验证码配置（要求时）都就绪时才为
`true`。App 用 `plugin` / `enabled` / `native` 决定是否显示入口；任何一项不满足都会回落到原来的
浏览器登录。

## 接口

所有接口都按 App 调用设计：不需要登录、不需要 CSRF、不设置 cookie，也不返回浏览器会话。

### `GET /password-login/status`

始终返回 200（即使插件没装或没开，App 也能据此区分）：

```json
{
  "plugin": "discourse-password-login",
  "version": "0.1.0",
  "enabled": true,
  "native": true,
  "ios": true,
  "require_captcha": true,
  "captcha_available": true,
  "captcha_provider": "hcaptcha",
  "captcha_site_key": "公开的 site key",
  "captcha_path": "/password-login/captcha"
}
```

- `captcha_provider` / `captcha_site_key` 来自 `discourse-captcha` 的站点设置，不含 secret；
- `captcha_path` 是论坛域名下的验证码页面，App 必须从这个地址加载（不能从 `file://`）；
- 不返回密码、secret、会话或登录凭证。

### `POST /password-login/challenge`

返回一次性 nonce，5 分钟有效，服务端只消费一次：

```json
{"nonce":"<64 位小写十六进制>","expires_in":300}
```

每个 IP 每分钟最多 30 次。

### `POST /password-login/user-api-key`

`application/x-www-form-urlencoded`，字段：

| 字段 | 必填 | 说明 |
|--|--|--|
| `login` | 是 | 论坛用户名或邮箱（可带前导 `@`） |
| `password` | 是 | 论坛密码；超长或非字符串按凭据错误处理 |
| `captcha_token` | 要求验证码时必填 | 验证码页返回的 token |
| `nonce` | 是 | `challenge` 返回的一次性 nonce |
| `public_key` | 是 | App 生成的 RSA 公钥 PEM（至少 2048 位） |
| `padding` | 否 | `oaep` 或空（空表示 PKCS#1 v1.5） |
| `client_id` | 是 | App 安装级标识，最长 64 字符 |
| `application_name` | 否 | 显示在论坛「已授权的应用」中的名称，留空默认「论坛坞」 |
| `scopes` | 是 | 逗号分隔，必须在站点 `allow_user_api_key_scopes` 白名单内 |
| `push_url` | 否 | 推送地址；不传则 payload 中 `push=false` |

成功返回与核心 `/user-api-key/new` 相同的加密 payload：

```json
{"payload":"<Base64(RSA 加密的 {key,nonce,push,api})>"}
```

失败统一返回 `{"error":"password_login.<reason>"}`。

处理顺序：

1. 校验 nonce 并立即消费；
2. 若开启验证码，直接向 hCaptcha / reCAPTCHA 校验 token（与 `discourse-captcha` 使用同一组站点设置），
   验证码失败不继续校验密码；
3. 用 `User.find_by_username_or_email` + `confirm_password?` 校验凭据，并遵守 Discourse 的登录频率限制
   （与网页登录共用 `login-hr` / `login-min` 两个 Redis key）；
4. 检查密码过期、停用、待审核、IP 封禁 / 管理员 IP 白名单、2FA、账号激活与邮箱确认；
5. 签发用户 API Key 并用请求中的公钥加密。

### 错误码

| HTTP | error | 含义 |
|--|--|--|
| 404 | `password_login.disabled` | 总开关 / iOS 开关 / 本地登录 / 验证码配置任一不满足 |
| 422 | `password_login.nonce_mismatch` | nonce 格式错误、过期或已使用 |
| 422 | `password_login.captcha_failed` | 验证码缺失或校验失败 |
| 503 | `password_login.captcha_not_configured` | 开启验证码但站点未配置 `discourse-captcha` |
| 503 | `password_login.captcha_unavailable` | 验证码服务网络失败 / 5xx / 返回非法 JSON |
| 401 | `password_login.invalid_credentials` | 用户名、邮箱或密码错误 |
| 403 | `password_login.password_expired` | 密码已过期，需要先重置 |
| 403 | `password_login.suspended` | 账号已停用 |
| 403 | `password_login.pending_approval` | 站点需要管理员审核且账号尚未通过 |
| 403 | `password_login.ip_blocked` | 当前 IP 被 `screened_ip_addresses` 拦截 |
| 403 | `password_login.admin_ip_not_allowed` | 管理员账号从不在 IP 白名单的地址登录 |
| 403 | `password_login.second_factor_required` | 账号启用了两步验证；本插件不绕过，请改用浏览器登录 |
| 403 | `password_login.not_activated` | 账号未激活或邮箱未确认 |
| 429 | `password_login.rate_limited` | 登录 / challenge 触发频率限制 |
| 422 | `password_login.scopes_missing` / `scopes_not_allowed` / `public_key_invalid` / `client_id_invalid` / `encrypt_failed` | 签发 API Key 的参数不合法 |
| 500 | `password_login.internal` | 未预期的服务端错误 |

## 验证码页

`GET /password-login/captcha` 返回论坛域名下的验证码 HTML，App 用 WebView 加载后调用
`initCaptcha(provider, siteKey)`，页面通过 `window.arkTsBridge.onToken` / `onError` 把结果交回。
支持 hCaptcha、reCAPTCHA v2 与 reCAPTCHA v3（v3 的 action 固定为 `login`）。

验证码 token 由服务端直接调用服务商 `siteverify` 校验，不使用、也不需要浏览器会话。验证码
token 和 nonce 都是一次性的：登录失败后 App 要重新取 challenge、重新完成验证码。

## 安全口径

- 密码只用于本次校验，不写数据库、不写日志；`password` / `captcha_token` 已加入
  `filter_parameters`；
- 不创建论坛登录 cookie（控制器显式 `no_cookies`），App 只保存 `User-Api-Key`；
- 2FA 账号直接拒绝（`second_factor_required`），不签发 API Key；用户改用浏览器登录；
- 验证码失败时不继续校验密码，减少用接口探测账号的机会；
- 与 Discourse 核心登录共用 IP 频率限制，并额外限制 challenge 频率；
- API Key 按现有微信 / QQ / Apple 原生登录插件相同的 RSA + nonce 协议加密返回，不返回明文密钥。

## 与 App 的配合

App 侧只读取 `status`，拿 `captcha_provider` / `captcha_site_key` / `captcha_path` 渲染验证码，
然后走：

```text
status → challenge → prepareNative（本地 RSA 密钥对）→ 验证码 token
       → POST /password-login/user-api-key
       → 私钥解密 payload、校验 nonce
       → GET /session/current.json 确认身份
       → 写账号表、设为默认账号
```

App 只在 iOS 显示「账号密码登录」；微信 / QQ / Apple / 华为等其它原生登录入口不受影响。

## 验证

插件安装并启用后，可以先用 `curl` 验证 status / challenge：

```sh
curl -sS https://你的论坛/password-login/status
curl -sS -X POST https://你的论坛/password-login/challenge
```

完整登录测试需要真实账号与验证码 token；私密凭据不要写进仓库或日志。当前插件没有 2FA 第二步，
开启了两步验证的账号会返回 `second_factor_required`，应在 App 设置里改用浏览器登录。

### 本地 / 测试环境的 hCaptcha

测试环境可以临时使用 hCaptcha 官方测试密钥（**仅用于测试，始终通过，不要用于生产**）：

- site key：`10000000-ffff-ffff-ffff-000000000001`
- secret：`0x0000000000000000000000000000000000000000`
- 测试 token：`10000000-aaaa-bbbb-cccc-000000000001`

把 `discourse-captcha` 的服务商设为 `hcaptcha`，填上这两个密钥并把
`password_login_require_captcha` 保持为 true，就能在测试环境完整走通验证码流程。
