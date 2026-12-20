<h1 align="center">noCensorSpeak</h1>

<p align="center"><strong>加密 P2P 语音聊天与跨互联网局域网联机</strong></p>

<p align="center">
  <img src="./docs/images/hero-banner.png" alt="noCensorSpeak — 3D Synthwave Banner" width="100%" />
</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp; <a href="./README.ru.md">Русский</a> &nbsp;·&nbsp; <strong>简体中文</strong>
</p>

<p align="center">
  <img src="./docs/images/icon.png" alt="noCensorSpeak icon" width="76" />
</p>

<p align="center">用同一个邀请码就能和好友语音聊天，加入好友的游戏服务器。对于支持通过单个端口直连的游戏，noCensorSpeak 可以替代 Hamachi 或 Radmin VPN。每位玩家在游戏中输入自己的本地连接地址即可，无需安装虚拟网卡。</p>

<p align="center">
  <a href="https://github.com/azaitsevs/noCensorSpeak/releases/latest">
    <img src="https://img.shields.io/badge/%E4%B8%8B%E8%BD%BD-noCensorSpeak.exe-db2777?style=for-the-badge&logo=windows&logoColor=ffffff&labelColor=281748" alt="Download noCensorSpeak.exe" />
  </a>
  <img src="https://img.shields.io/badge/Windows-x64%20%C2%B7%20Single%20EXE-0284c7?style=for-the-badge&labelColor=281748" alt="Windows x64 · Single EXE" />
  <img src="https://img.shields.io/badge/Version-0.3.2-7c3aed?style=for-the-badge&labelColor=281748" alt="Version 0.3.2" />
  <img src="https://img.shields.io/badge/Room-Up%20to%208%20People-db2777?style=for-the-badge&labelColor=281748" alt="Room Up to 8 People" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%C2%B7%20QUIC%20%C2%B7%20Opus-9333ea?style=for-the-badge&logo=rust&logoColor=ffffff&labelColor=281748" alt="Stack Rust · QUIC · Opus" />
  <img src="https://img.shields.io/badge/License-Source--Available-10b981?style=for-the-badge&labelColor=281748" alt="License Source-Available" />
</p>

<p align="center">
  <a href="https://github.com/azaitsevs/noCensorSpeak/actions/workflows/windows-build.yml">Windows 构建和公开日志</a> &nbsp;·&nbsp; <a href="#verify-windows">验证下载的 EXE</a>
</p>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/zh/section-about.svg" alt="项目简介" width="100%" />
</p>

<p align="center">
  <img src="./docs/images/social-preview.png" alt="noCensorSpeak for Windows with a two-person voice room open." width="100%" />
</p>

noCensorSpeak 0.3.2 是专为 Windows x64 小团队打造的轻量语音房客户端，单文件 noCensorSpeak.exe 即可运行且无需注册账号。一人创建房间并发送邀请密钥，最多 7 位好友（共 8 人）即可通过 QUIC/TLS 1.3 与 Opus 语音连麦；房主还可以在同一房间内将本机游戏服务器共享给队友，无需安装虚拟网卡。

Windows 版会在启动时向 GitHub 公开的发布接口查询最新稳定版。GitHub 可见连接 IP，查询不发送昵称、邀请密钥或聊天内容。新版本可用时，点击顶部的**安装更新**，也可在**设置 → 个人资料**重新检查。下载在后台进行，离开房间后应用会核对 GitHub 发布信息中的 SHA-256，备份旧文件至 UpdateBackup 并重启。0.3.0 及更早版本需要手动下载一次。

在 **0.3.2** 中，自动模式下的本地语音服务就绪后即可进入房间。等待邀请密钥生成时，您可以聊天或调整音频。请等到显示复制密钥按钮后再邀请朋友。仅使用中继的房间仍需等待注册成功。网络模块文件在每次启动时只准备一次，更新会保留本地配置的名称和图标。

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>适用人群</h4>
      <ul>
        <li>Windows 小型开黑小队（最多 8 人）— 无需注册账号，只需昵称与邀请密钥即可立即语聊。</li>
        <li>想直接连接房主本机游戏服务器的好友 — 无需安装虚拟网卡或额外邀请。</li>
        <li>在严格 NAT 或受限网络环境下，希望接入自托管中继服务器（支持 UDP 与 TCP/TLS 443 备用通道）的房主。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>核心优势</h4>
      <ul>
        <li>基于 Rust + egui/eframe 的单文件 noCensorSpeak.exe（Windows x64）— 零账号门槛，自动准备内置 HyperDHT 网络模块。</li>
        <li>Opus（16–32 kbps）语音与游戏流量在每位访客与房主之间均经 QUIC/TLS 1.3 加密，并校验邀请中的证书指纹。</li>
        <li>内置 Share a game… 游戏端口共享：为每位访客分配专属本地 IPv4 地址，直连游戏无需安装虚拟网卡。</li>
        <li>内置 11 种界面语言、一键 Set up automatically 自动音频配置、麦克风自测、单人 0–400% 独立音量与系统托盘常驻。</li>
      </ul>
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/zh/section-features.svg" alt="核心功能与界面" width="100%" />
</p>

### `01` &nbsp; 快速发起或加入通话

运行 noCensorSpeak.exe 并输入房间内显示的昵称；点击 Set up automatically 即可自动选择麦克风与耳机并配置连接。

- 房主 — 点击 Create room 创建房间，随后点击 Copy key 并将邀请密钥私发给好友。
- 访客 — 将密钥粘贴到 Invite key 并点击 Join，界面实时显示房间发现与连接阶段，支持取消或断线自动重连。
- 程序会根据可用路由自动选择合适的密钥格式；路由变更时会提示房主重新复制邀请密钥。

<p align="center">
  <a href="./docs/images/home-en.png"><img src="./docs/images/home-en.png" alt="启动界面：昵称、Create room 按钮、邀请密钥输入框与 Join 按钮" width="400" /></a>
  <br />
  <sub><em>创建语音房间，或粘贴好友发来的邀请密钥立即加入通话。</em></sub>
</p>

---

### `02` &nbsp; 语音房间内管理（最多 8 人）

每个房间最多容纳 8 人（含房主）。成员列表清晰显示房主标识、正在说话指示、静音状态以及访客延迟；点击任意成员即可单独调节音量（0–400%）或本地静音。

- 支持为每位成员单独调节 0–400% 音量或仅对自己静音，不影响其他成员的收听效果。
- 打开**聊天**，按 Enter 或点击**发送**可发送最多 256 个字符。房主可阅读并通过加密连接转发消息。房主和新成员均使用 0.3.1 或更高版本时，新成员可收到支持历史功能的客户端发出的最近 100 条消息，包含已离开成员的消息。记录只保存在内存中，离开时清除本机记录。关闭房间时房主清空历史，访客在收到通知或检测到断线时清空本地记录。成员仍可自行复制消息。
- 成员加入、离开、切换麦克风和耳机以及收到新消息时均有提示音。加载历史消息时静音。
- 在 Windows 上点击窗口关闭按钮会最小化到系统托盘并保持通话不断线。
- 点击 Close room 将向所有成员发送关闭提示并彻底结束房间，旧密钥随即失效。

<p align="center">
  <a href="./docs/images/room-en.png"><img src="./docs/images/room-en.png" alt="语音房间界面：已加入 2/8 人，Alex 标为房主，Riley 显示静音图标" width="400" /></a>
  <br />
  <sub><em>Alex 正在主持房间，Riley 的麦克风已静音。关闭窗口会将通话保留在 Windows 托盘；点击 Close room 将结束全员通话并使旧邀请密钥失效。</em></sub>
</p>

---

### `03` &nbsp; 在同一房间共享游戏服务器（Share a game…）

在房主电脑上启动游戏或专用服务器并记下端口，在语音房中点击 Share a game… → 输入端口 → Share game。无需安装虚拟网卡，也无需再次发送邀请。

- 每位访客都会获得专属本地 IPv4 地址，点击 Copy address 粘贴到游戏直连输入框即可加入。
- 点击 Stop sharing game 可随时关闭游戏访问，同时语音房间保持正常通话。
- 适用于支持单一 TCP/UDP 端口直连的 IPv4 游戏；局域网广播发现、多必填端口或官方匹配联机不在此模式范围内。

---

### `04` &nbsp; 专业音频设备与语音传输设置（Settings → Audio）

在 Settings → Audio 中可独立选择麦克风与耳机（含系统默认设备）、分别调节 0–200% 音量、开启自动麦克风增益，并在通话前进行麦克风监听自测。

- 麦克风测试可在选定耳机中实时回听人声并查看电平（测试期间自动暂停向房间发送语音）。
- 高级设置支持语音激活阈值或按键通话（Windows 支持 A–Z 与空格键）、背景降噪以及 16–32 kbps Opus 码率选择。
- 拔插耳机时自动提示设备断开并在音频流恢复后消除提示，随时可点击 Refresh devices 刷新设备列表。

<p align="center">
  <a href="./docs/images/settings-audio-en.png"><img src="./docs/images/settings-audio-en.png" alt="音频设置：系统默认设备、自动麦克风增益与独立音量滑块" width="400" /></a>
  <br />
  <sub><em>自由选择输入与输出音频设备，并分别调节麦克风与耳机音量（0–200%）。</em></sub>
</p>

---

### `05` &nbsp; 11 种界面语言、个人配置与多窗口支持

首次启动默认使用 English，打开 Settings → Profile → Language 即可实时切换 11 种界面语言。主窗口会将配置保存至 %APPDATA%\noCensorSpeak\config.toml。

- 内置 11 种语言：English、简体中文、印地语、西班牙语、阿拉伯语、法语、孟加拉语、巴西葡萄牙语、印尼语、乌尔都语与俄语（统一从左至右布局）。
- 再次启动程序时可选择开启带有独立昵称与音频设备的临时窗口（退出即失效），方便同一台电脑上多人切换使用。
- Profile 页面提供版本号（0.3.2）、组件许可查看（Licenses）以及保留当前语言的恢复默认设置（Restore defaults）。

<p align="center">
  <a href="./docs/images/settings-en.png"><img src="./docs/images/settings-en.png" alt="个人资料与语言设置（已选 English，临时配置提示，版本 0.2.9）" width="400" /></a>
  <br />
  <sub><em>独立窗口中的语言选择菜单，当前已选 English（临时配置文件在退出前有效）。</em></sub>
</p>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/zh/section-quickstart.svg" alt="快速开始" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <h4><code>01</code> &nbsp; 双方 · 打开客户端</h4>
      <p>运行 noCensorSpeak.exe（Windows x64）并输入显示昵称；点击 Set up automatically 即可自动匹配麦克风与耳机。</p>
    </td>
    <td width="33%" valign="top">
      <h4><code>02</code> &nbsp; 房主 · 创建并复制密钥</h4>
      <p>点击 Create room 创建房间，再点击 Copy key 将邀请密钥私发给好友（最多支持 7 位访客）。</p>
    </td>
    <td width="33%" valign="top">
      <h4><code>03</code> &nbsp; 访客 · 粘贴密钥加入</h4>
      <p>将密钥粘贴至 Invite key 并点击 Join；若房主共享了游戏服务器，点击 Copy address 粘贴到游戏直连界面即可开玩。</p>
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/zh/section-setup.svg" alt="多语言、网络与源码编译" width="100%" />
</p>

- **11 种界面语言：** English · 简体中文 (Simplified Chinese) · हिन्दी (Hindi) · Español · العربية (Arabic) · Français · বাংলা (Bengali) · Português (Brasil) · Bahasa Indonesia · اردو (Urdu) · Русский.
- **快捷键：** 按键通话：Windows 支持 A–Z 或空格键（Settings → Audio）· 默认手动 UDP 端口：47000（Network 标签页）· 路由器自动端口映射：NAT-PMP / PCP · 配置文件：%APPDATA%\noCensorSpeak\config.toml

<details>
  <summary><strong><a id="verify-windows"></a>下载并验证 Windows 构建</strong></summary>

打开一次成功的 [Windows build](https://github.com/azaitsevs/noCensorSpeak/actions/workflows/windows-build.yml)，在 **Artifacts** 中下载并解压 ZIP。下载构建产物需要登录 GitHub。压缩包中包含 EXE 和 `SHA256SUMS.txt`。**attest** 任务摘要也会列出 SHA-256 和源代码提交。

在解压后的 EXE 所在目录中打开 PowerShell 并运行以下命令。第二条命令使用 GitHub CLI 对照该工作流的签名构建证明验证文件。

```powershell
Get-FileHash .\noCensorSpeak.exe -Algorithm SHA256
gh attestation verify .\noCensorSpeak.exe --repo azaitsevs/noCensorSpeak --signer-workflow azaitsevs/noCensorSpeak/.github/workflows/windows-build.yml --deny-self-hosted-runners
```

要验证特定构建，请在第二条命令后添加 `--source-digest` 和此次运行对应的完整提交 SHA。v0.2.9 发布时尚无此工作流。后续发布应直接使用对应标签构建生成的 EXE 和校验文件。构建证明可以确认文件来源，安全性仍需单独评估。

</details>

<details>
  <summary><strong>经权利人授权的 Windows 构建</strong></summary>
  <br />

~~~powershell
.\tools\prepare-build.ps1
.\build.ps1
.\build.ps1 -Action test
~~~

  <p>技术栈： <code>Rust (Windows x64 MSVC)</code> · <code>egui / eframe</code> · <code>Opus (16–32 kbps)</code> · <code>QUIC / TLS 1.3</code> · <code>Node.js + HyperDHT</code> · <code>NAT-PMP / PCP</code> · <code>Optional Self-Hosted Relay (UDP / TCP-TLS 443)</code></p>
</details>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/zh/section-license.svg" alt="许可协议" width="100%" />
</p>

> **Copyright (c) 2026 azaitsevs. All Rights Reserved.**
>
> 官方发行版可免费用于个人非商业用途。你可以查看源代码以进行安全审查，也可以分享官方下载链接。 重新分发、转售、发布衍生克隆版本及商业使用须事先获得书面许可，许可协议列明的例外情形除外。
>
> [完整许可条款](LICENSE) · [第三方许可声明](assets/ThirdPartyNotices.txt) · [Relay modules (Apache-2.0)](relay/LICENSE)

<details>
  <summary><strong>第三方组件与许可声明</strong></summary>
  <br />
  <ul>
    <li>Rust + egui / eframe — 桌面界面与客户端核心。</li>
    <li>Opus（16–32 kbps）— 低延迟语音编解码器。</li>
    <li>QUIC / TLS 1.3 — 访客与房主之间的加密传输通道。</li>
    <li>内置 Node.js 网络模块 + HyperDHT — 房间发现与备用路由（完整清单见 assets/ThirdPartyNotices.txt）。</li>
  </ul>
</details>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/zh/section-faq.svg" alt="网络连接、隐私与中继" width="100%" />
</p>

<details>
  <summary><strong>谁能看到我的 IP 地址？</strong></summary>
  <br />
  <p>语音与游戏流量在每位访客和房主之间均经过加密（访客会校验邀请中的房主证书指纹）。直连模式下，房主与已连接的访客彼此可见 IP 地址；公共发现节点（HyperDHT）可见发起请求的设备地址。请仅私下分享房间密钥。</p>
</details>

<details>
  <summary><strong>如果好友无法连接怎么办？</strong></summary>
  <br />
  <p>程序会尝试邀请中的地址、HyperDHT 公共节点发现以及路由器 NAT-PMP/PCP 端口映射。但严格的 CGNAT 或 UDP 过滤仍可能阻断直连：如果密钥仅在局域网内可用，请尝试换另一位好友做房主，或在 Network 标签页中手动配置 UDP 端口（默认 47000）。</p>
</details>

<details>
  <summary><strong>我可以自行搭建中继服务器（Relay）吗？</strong></summary>
  <br />
  <p>可以。房主可在网络配置中接入兼容的外部中继服务器（支持 UDP 及通常走 443 端口的 TCP/TLS 备用通道），路由信息会自动写入 PV5 邀请密钥，访客只需粘贴密钥即可连接。中继仅转发加密数据包，只能看到端点地址与流量大小。中继为完全可选项，软件不自带公共托管中继，详见 relay/relay-server/README.md。</p>
</details>

> 自托管中继部署指南：relay/relay-server/README.md（中继服务器完全可选，发行版不包含公共托管中继服务）。

<p align="center">
  <br />
  <a href="https://github.com/azaitsevs/noCensorSpeak">
    <img src="./docs/images/footer-horizon.png" alt="noCensorSpeak 3D synthwave footer" width="100%" />
  </a>
</p>

<p align="center">
  <sub>Source-Available · Built by <a href="https://github.com/azaitsevs">@azaitsevs</a></sub>
</p>
