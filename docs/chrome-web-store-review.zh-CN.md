# PassDav Chrome Web Store 送审预审清单

更新时间：2026-12-29

这是一份技术和送审准备清单，不构成法律意见。官方依据：

- [Chrome Web Store Program Policies](https://developer.chrome.com/docs/webstore/program-policies/policies)
- [Fill out the privacy fields](https://developer.chrome.com/docs/webstore/cws-dashboard-privacy)
- [User Data FAQ](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq)
- [Provide test instructions](https://developer.chrome.com/docs/webstore/cws-dashboard-test-instructions)
- [Supplying images](https://developer.chrome.com/docs/webstore/images)

## 一、提交前必须补齐的材料

以下事项不在代码里，但会直接影响审核或后续合规。

### 1. 公开可访问的隐私政策 URL

- [privacy.md](./privacy.md) 和 [privacy.zh-CN.md](./privacy.zh-CN.md) 已经准备好。
- 当前仓库是私有的，**不能把私有仓库里的文件地址填进 Chrome Web Store 控制台**。审核员需要在不登录你的账号的情况下也能打开。
- 可将隐私政策发布到公开的 GitHub Pages、个人网站或其他公开页面，并在无痕窗口确认可以访问。
- 控制台中的隐私政策 URL 必须和扩展实际行为一致。

### 2. 审核员可用的 WebDAV 测试环境

PassDav 没有账号系统，但核心功能需要 WebDAV 和 KDBX 密码库。审核员如果无法解锁 Vault，就无法验证填充等核心功能。

- 准备一个专用的 HTTPS WebDAV 地址，以及一份只包含虚构数据的测试 KDBX 密码库。
- 使用专用、可长期使用的测试 WebDAV 凭据和测试主密码，**不要使用真实密码库或真实账号**。
- 把 URL、Vault 路径、WebDAV 用户名/密码、KDBX 主密码和测试步骤填在控制台的 **Test instructions** 字段，不要写进公开的商店描述。
- 如果 Vault 使用密钥文件，也提供一份虚构的测试密钥文件及获取方式。
- 测试步骤模板：

```text
PassDav has no account system. Use this demo WebDAV server:
URL: https://... 
Vault path: ...
WebDAV user / password: ... / ...
KDBX master password: ...

1. Open PassDav Settings -> Cloud connection, enter the values above, click Save connection.
2. Click the PassDav toolbar icon, enter the KDBX master password, and unlock.
3. Open https://.../login, click the PassDav icon in the login field, and choose the test entry.
4. Optional: in Settings -> Cloud connection, click Enable Chrome Sync and confirm. In another Chrome profile with the same extension, open PassDav and enter the master password to test restore.
```

### 3. 公开源码 / GPL-3.0 合规

- PassDav 使用 GPL-3.0-only。只要商店版本交付给其他人，就需要让接收者能取得对应源码。
- 当前 GitHub 仓库是私有的。现有 Release 的 source ZIP 也只有有仓库权限的人能下载，**不能作为面向商店用户的源码获取方式**。
- 建议把仓库公开，或准备一个公开的源码镜像/对应源码 ZIP 页面，并在商店描述或开发者资料中提供链接。
- 在仓库公开之前，`manifest.config.js` 里不要填私有 GitHub 地址作为 `homepage_url`；发布前再补一个公开可访问的首页/源码链接。

### 4. 版本号和新的构建产物

- 当前代码已经比 GitHub 上的 `v0.1.0` 更新。第一次提交商店前，应把 `package.json` 和 `manifest.config.js` 的版本号一起提升，运行全部检查，再重新生成 ZIP / source ZIP / SHA256SUMS。
- 不要上传旧的 `PassDav-v0.1.0.zip`；先运行 `npm run check` 和 `npm run package`，使用新生成的商店 ZIP。
- 商店 ZIP 的根目录必须有 `manifest.json`；当前 `scripts/package-release.mjs` 生成的扩展 ZIP 已满足。

### 5. 商店素材和资料

- 商店截图必须至少 1 张，推荐 5 张；格式要求为 **1280×800 或 640×400**、全出血、无圆角、无 padding 的 PNG/JPEG。
- 当前 `passdav-chrome-sync-settings.png` 和 `passdav-chrome-sync-restore.png` 适合给你看效果/做文档，但不是商店尺寸，不能直接上传为商店截图。
- 已额外生成一张 1280×800、全出血的候选图 `passdav-store-1280x800.png`（位于工作区 `passdav-sync-preview/`）。提交前确认它对应最终 UI，最好再补 1–2 张解锁后的条目/填充界面截图。
- 商店中文/英文描述必须准确、完整，不要声称已通过独立安全审计；建议保留 “early release / not independently security audited” 的说明。
- 发布者显示名目前是 `zhendongpeng@gmail.com`，建议改成真实姓名或品牌名。联系邮箱和交易者声明已经完成。

## 二、Privacy practices 标签页

### Single purpose

可直接使用：

```text
PassDav is a KeePass-compatible password manager. It opens a user-selected KDBX vault from the user's WebDAV server, fills and saves logins on websites at the user's request, and optionally syncs an encrypted WebDAV connection profile through Chrome Sync.
```

### 权限理由

以下权限已经在 manifest 中声明。`activeTab` 已经移除，因为它没有被实际使用。

| 权限 | 建议填写理由 |
| --- | --- |
| `storage` | Store extension settings, encrypted Vault cache and backups, WebDAV credentials, and the optional encrypted Chrome Sync connection profile. |
| `alarms` | Lock the Vault automatically after the configured idle timeout. |
| `scripting` | Inject the bundled field-detection and fill UI into tabs that were already open when the extension was installed or reloaded. No remote scripts are loaded. |
| `favicon` | Display site icons for saved entries using Chrome's local Favicon API. |
| `https://*/*`, `http://*/*` | Detect and fill login/TOTP fields on the websites the user visits, and access only WebDAV servers configured by the user. Page data is processed locally and is not sent to the developer. |
| `wasm-unsafe-eval` (CSP) | Run the bundled Argon2 WebAssembly module used for KDBX key derivation. No `eval` or remote code is used. |

如果控制台还给 `content_scripts` 或 web-accessible resources 提供说明字段，可以填写：“Field detection and fill UI for login forms on HTTP(S) pages; only bundled extension assets are exposed, with dynamic URLs.”

### Data usage / 数据类别

Chrome Web Store 的 User Data FAQ 明确说明：**即使用户数据只在本地处理，或只使用 `chrome.storage.sync`，也必须如实披露并发布隐私政策**。不要选择“不收集任何用户数据”。

根据当前实现，至少需要如实考虑以下类别（实际勾选项以控制台当时显示的定义为准）：

- **Authentication information**：Vault 条目中的密码、WebDAV 凭据、解锁时在内存中使用的 Vault 主密码。
- **Website content / 网站内容**：内容脚本读取登录和 TOTP 字段，用于识别和填充。
- **Personally identifiable information / 个人身份信息**：Vault 条目可能包含姓名、邮箱、地址等用户保存的数据。
- **Web browsing activity / 网站浏览活动**：扩展会读取当前标签页地址和页面内容来匹配条目、识别表单；不会发给开发者或出售。按照 CWS FAQ 对 “handles” 的定义，应按控制台定义如实披露。

隐私政策已经覆盖这些数据类别；控制台选项、隐私政策和实际行为三者必须一致。如果不确定某个类别是否覆盖“只在本地读取”，按更保守、如实的方式披露，而不是漏报。

对于三个 Limited Use 声明，应选择符合事实的选项：不出售给第三方（除非法律允许的例外）、不用于与单一用途无关的目的、不用于信用/放贷判断。隐私政策里已经包含 CWS 要求的 Limited Use 句子。

### Chrome Sync 数据的额外说明

Chrome Sync 默认关闭，开启时界面会明确说明：

- 会通过 Chrome Sync 保存 WebDAV URL、Vault 路径、用户名、WebDAV 密码和远端密钥文件路径；
- 在发送给 Chrome Sync 之前，在本机用由 Vault 主密码派生的 Argon2id 密钥加密；
- Vault 主密码和本地密钥文件不会被上传；
- 关闭 Chrome Sync 会删除同步副本。

不要在审核备注中声称“Chrome Sync 不会上传密码”，因为 WebDAV 密码确实会作为加密配置的一部分进入 Chrome Sync；准确说法是“WebDAV 密码在客户端加密后才写入 Chrome Sync”。

## 三、代码层已经在这次改动中处理的风险

- 移除未使用的 `activeTab` 权限。
- Chrome Sync 开关前增加显式确认对话框，明确列出会同步的内容，并明确主密码和本地密钥文件不会上传。
- Chrome Sync 只使用已有的 `storage` 权限，不新增权限；新代码只写 `chrome.storage.sync`，不加载远程脚本。
- WebAssembly 仅使用随扩展打包的 Argon2 模块；CSP 禁止普通 `eval`。
- 没有新增分析、遥测、广告 SDK；未发现向开发者服务器发送数据的代码。

## 四、仍需你决定或承担的产品风险

1. **本地 WebDAV 凭据默认持久保存**：当前默认把 WebDAV 密码写入 `chrome.storage.local`，这是浏览器扩展存储，不是应用层加密。Chrome Web Store 的 Handling Requirements 要求妥善保护用户数据（包括静态存储）；审核员可能把这视为风险。选项是：
   - 把默认改为 `session`（更安全，但 Chrome 重启后需要重新输入 WebDAV 凭据）；或
   - 保留持久保存，但在 UI 中明确说明并让用户主动选择“持久保存”；或
   - 将凭据也做成主密码派生的密文存储（改动更大）。
   本次没有擅自改变该产品行为。
2. **所有 HTTP(S) 页面的 host permission**：密码管理器通常需要全站权限来检测表单，但这会触发最宽的安装警告，也可能被要求解释为什么包含 `http://*/*`。如果只支持 HTTPS（以及 localhost），可以减少风险，但会失去 HTTP 页面填充能力。当前保留全站权限，理由是核心功能需要；审核时应在权限理由中明确说明。
3. **私有仓库与上架材料**：公开隐私政策 URL、公开源码/对应源码、公开测试 WebDAV 环境都需要你决定并准备；代码无法替你发布这些外部内容。
4. **密钥文件的同步边界**：本地密钥文件不会同步，新电脑需要手动选择；当前 Chrome Sync 配置只用主密码加密连接配置，不使用密钥文件作为额外加密因子。UI 和隐私政策已披露主密码/密钥文件不上传。

## 五、建议的提交顺序

1. 完成测试 WebDAV 环境、公开隐私政策 URL、公开源码/源码获取页面。
2. 提升版本号，`npm run check`、`npm run package`，检查 ZIP 与截图尺寸。
3. 在 CWS 控制台上传 ZIP，填写 Single purpose、权限理由、Data usage、隐私政策 URL 和 Test instructions。
4. 选择 **Unlisted**（如果只给自己或通过链接分发）或 **Private**（指定测试账号），提交审核。
5. 审核通过后，在新电脑/新 Chrome 配置里验证商店安装、Chrome 同步恢复和自动更新。
