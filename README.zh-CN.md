<div align="center">
  <img src="icons/128.png" width="112" height="112" alt="PassDav 图标">
  <h1>PassDav</h1>
  <p><strong>在浏览器中直接使用你的 KeePass 密码库，并通过自己的 WebDAV 同步。</strong></p>
  <p>开源 · 自托管 · 无需注册账号</p>

  <p>
    <a href="README.md">English</a>
    ·
    <a href="https://github.com/pengzhendong/passdav/releases">下载版本</a>
    ·
    <a href="docs/privacy.zh-CN.md">隐私政策</a>
    ·
    <a href="#安全模型">安全模型</a>
    ·
    <a href="#参与开发">参与开发</a>
  </p>

  <p>
    <a href="https://github.com/pengzhendong/passdav/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/pengzhendong/passdav/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/pengzhendong/passdav/releases"><img alt="版本 0.1.0" src="https://img.shields.io/badge/version-0.1.0-2da44e"></a>
    <img alt="Manifest V3" src="https://img.shields.io/badge/Chrome-Manifest_V3-4285F4?logo=googlechrome&logoColor=white">
    <img alt="KDBX 4" src="https://img.shields.io/badge/KDBX-4-6f42c1">
    <a href="LICENSE"><img alt="GPL-3.0-only" src="https://img.shields.io/badge/license-GPL--3.0--only-24292f"></a>
  </p>
</div>

PassDav 是一个 Chromium 浏览器扩展。它从 WebDAV 读取兼容 KeePass 的 `.kdbx` 数据库，在本地完成解密，并按需填入网站登录信息。数据库始终保持通用格式，也可以继续交给 KeePassXC、Strongbox 等兼容客户端使用。

> [!IMPORTANT]
> PassDav 目前是早期版本，尚未经过独立安全审计。请保留加密备份，并先用非关键数据充分测试，不要立即把它作为唯一的密码管理方案。

## 为什么选择 PassDav？

| 能力 | 说明 |
| --- | --- |
| **数据属于你** | 一个标准 KDBX 文件，放在你控制的 WebDAV 上；无需 PassDav 账号，也不绑定专有云服务。 |
| **按需填充** | 检测登录框和验证码框，支持多个账号选择，也能兼容 React、Vue 等现代网页。 |
| **浏览器内完成管理** | 新建、修改、移动、删除和恢复条目，并可查看与恢复历史版本。 |
| **谨慎处理同步** | 条件写入、加密备份、串行修改，以及保守的三方冲突合并。 |
| **充分利用本地能力** | 复用加密缓存、离线只读解锁，并在本地生成和检查密码。 |
| **保持 KeePass 兼容** | 支持 KDBX 4、Argon2d/Argon2id、本地或 WebDAV 密钥文件、TOTP、附件和多个 URL。 |
| **连接可迁移** | 可选的 Chrome 同步会把加密的 WebDAV 连接配置带到新的 Chrome 配置中。 |

## 主要功能

- 针对当前站点显示账号、输入框内图标、多账号选择、分段式 TOTP 和自定义字段检测
- 完整条目编辑：分组、备注、受保护属性、TOTP、附件、只读信息、历史记录和回收站
- 高级密码生成器：字符集、强度评估、不重复字符和七天本地复制历史
- 离线密码健康报告：检查弱密码、重复密码、空密码和过期密码
- 创建数据库、修改主密码、生成 KeePass v2 密钥文件和更改数据库密钥凭据
- 写入前保留五份加密备份，支持 ETag 保护的恢复和 WebDAV 冲突检测
- 中文和英文界面，可即时切换，无需保存设置

## 安装

### 从发布版本安装

1. 从 [Releases](https://github.com/pengzhendong/passdav/releases) 下载 `PassDav-v*.zip` 并解压。
2. 在 Chrome 或其他 Chromium 浏览器中打开 `chrome://extensions`。
3. 开启右上角的**开发者模式**。
4. 点击**加载已解压的扩展程序**，选择包含 `manifest.json` 的解压目录。
5. 固定 PassDav 图标，打开**设置 → 云端连接**，填写 WebDAV 地址、密码库路径和访问凭据。

开发者模式安装的扩展不会自动更新。每次发布新版本后，需要替换解压文件，并在 `chrome://extensions` 中点击**重新加载**。普通 Chrome 用户若需要无感自动更新，必须通过 Chrome Web Store 分发。

### 从源码构建

```bash
git clone https://github.com/pengzhendong/passdav.git
cd passdav
npm ci
npm run build
```

然后在扩展管理页加载生成的 `dist/` 目录。

## 开始使用

1. 将现有 KDBX 数据库放到任何兼容标准协议并支持 HTTPS 的 WebDAV 服务器上。
2. 在**云端连接**中填写 WebDAV 地址、密码库路径、用户名和访问凭据。
3. 如果数据库需要本地 `.key` 或 `.keyx` 文件，在**解锁与安全**页选择一次。
4. 打开插件弹窗，输入 KDBX 主密码并解锁。
5. 访问登录页，点击输入框中的 PassDav 图标，或者在插件弹窗中选择账号。

你也可以在设置的**创建数据库**页面新建一个仅使用主密码的 KDBX 4 数据库。如果希望使用“主密码 + 密钥文件”，创建后再到**解锁与安全 → 修改数据库保护**添加本地密钥文件。

### 用 Chrome 同步迁移到新电脑

1. 在已配置的电脑上解锁密码库，打开**设置 → 云端连接**。
2. 在 **Chrome 同步** 下点击**开启 Chrome 同步**。密码库已解锁时会立即上传加密配置，否则会在下一次使用完整主密码解锁时上传。
3. 在新电脑上登录同一个 Chrome 账号并保持扩展同步开启。打开 PassDav 弹窗，输入密码库主密码。PassDav 会解密同步下来的连接配置、恢复 WebDAV 连接并解锁密码库。

只同步 WebDAV 地址、密码库路径、WebDAV 用户名和密码、远端密钥文件路径；主密码、本地密钥文件、语言和空闲锁定时间不会同步。配置会在本机使用 Argon2id 和 AES-GCM 加密后，再写入 `chrome.storage.sync`。点击**关闭同步**会删除同步副本。在新电脑上恢复的 WebDAV 凭据会在解锁后加密保存到该浏览器的配置中。新电脑仍需要单独选择本地密钥文件。

Chrome 同步以扩展 ID 区分数据，因此两台电脑应使用 Chrome Web Store 版本（或扩展 ID 相同的构建）。快速解锁无法派生同步密钥；首次上传和新电脑恢复都需要输入完整主密码。

## 安全模型

PassDav 尽量限制敏感信息在扩展内部的流动范围：

- 永不持久化保存 KDBX 主密码。
- 解密后的密码库和 TOTP Seed 只保留在扩展 Service Worker 的内存中。
- 网页不会收到完整密码库；每次填充使用与标签页、框架、页面和条目绑定的短期授权。
- 快速解锁只把成功解锁后的 Argon2 结果放在 Chrome 内存型 `storage.session` 中；锁定、超时、扩展重载或浏览器重启都会清除。
- 持久保存的 WebDAV 凭据使用由主密码派生的密钥加密保存；Chrome 重启后输入一次主密码，即可解密连接配置并解锁密码库。
- 本地缓存和备份保存的仍是加密 KDBX 字节，不包含明文条目。
- WebDAV 写入要求 HTTPS 和 ETag；写入失败时丢弃未保存的内存状态，不会伪报成功。
- 记住本地密钥文件时，只保存 Chrome 可撤销的文件句柄，不会把文件内容复制到扩展存储。
- 可选的 Chrome 同步只在 `chrome.storage.sync` 中保存经过 Argon2id + AES-GCM 加密的连接配置；主密码和密钥文件永远不会上传。
- 诊断信息会脱敏，不包含 WebDAV 地址、用户名、密码、条目、UUID 或密钥文件数据。

但它依然是在浏览器进程中运行的密码库客户端。如果浏览器或扩展环境已经被攻破，密码库解锁期间的秘密仍可能泄露。对于高风险环境，KeePassXC 桌面端配合 KeePassXC-Browser 的原生消息机制具有更强的进程隔离。

## WebDAV 同步方式

- 密码库未变化时发送 `If-None-Match`，服务器返回 `304` 后直接复用本地加密缓存。
- 所有修改串行执行，并通过 `If-Match` 避免静默覆盖远端版本。
- 从确认过的共同加密版本出发，可以自动合并互不重叠的修改；同一条目、同一分组或数据库设置冲突会停止并要求人工处理。
- 本地保留最近五份写入前的加密快照，可下载或在 ETag 保护下恢复。
- 安全创建数据库依赖 `If-None-Match: *`，WebDAV 服务端必须正确执行条件请求。

## 参与开发

需要 Node.js 22 或更高版本。

```bash
npm ci
npm run dev       # CRXJS 热更新；在 chrome://extensions 加载 dist/
npm run check     # 单元测试、翻译检查、生产构建和真实 Chromium E2E
npm run package   # 生成安装包、对应源码包和 SHA-256 校验值
```

主要目录：

| 路径 | 职责 |
| --- | --- |
| `src/background/` | 受信任消息路由、解锁流程、会话状态和串行密码库写入 |
| `src/content/` | 输入框检测、页面内界面、受限填充和保存提示 |
| `src/popup/` | 解锁、站点账号、搜索、复制和密码生成器 |
| `src/editor/` | 条目、TOTP、自定义属性、附件、历史记录和元数据编辑 |
| `src/options/` | 使用 React + Mantine 的 WebDAV、安全、备份、回收站、创建数据库和健康报告设置页 |
| `src/lib/` | KDBX、WebDAV、缓存、匹配、密码学适配和共享策略 |

## 发布版本

保持 `package.json` 和 `manifest.config.js` 中的版本一致，提交后推送相同版本的标签：

```bash
git tag v0.1.0
git push origin v0.1.0
```

GitHub Actions 会核对版本、运行完整测试，并发布插件 ZIP、对应的 GPL 源码 ZIP 和 `SHA256SUMS.txt`。本地校验方式：

```bash
cd release
shasum -a 256 -c SHA256SUMS.txt
```

## 致谢

浏览器字段检测与填充行为包含从 [KeePassXC-Browser](https://github.com/keepassxreboot/keepassxc-browser) 改编的代码。弹窗操作图标使用 Fork Awesome 字形。完整归属说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 许可证

PassDav 是自由软件，采用 [GNU GPL v3.0 only](LICENSE) 许可证。
