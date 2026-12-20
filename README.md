<h1 align="center">noCensorSpeak</h1>

<p align="center"><strong>Encrypted P2P voice chat and LAN gaming over the internet. Part of the noCensorPlay (nCP) utilities. </strong></p>

<p align="center">
  <img src="./docs/images/hero-banner.png" alt="noCensorSpeak — 3D Synthwave Banner" width="100%" />
</p>

<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="./README.ru.md">Русский</a> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="./docs/images/icon.png" alt="noCensorSpeak icon" width="76" />
</p>

<p align="center">Invite friends to talk and join your game server with one key. For games that support direct connections on one port, noCensorSpeak is an alternative to Hamachi or Radmin VPN: each friend connects to a local address, without installing a virtual network adapter.</p>

<p align="center">
  <a href="https://github.com/azaitsevs/noCensorSpeak/releases/latest">
    <img src="https://img.shields.io/badge/Download-noCensorSpeak.exe-db2777?style=for-the-badge&logo=windows&logoColor=ffffff&labelColor=281748" alt="Download noCensorSpeak.exe" />
  </a>
  <img src="https://img.shields.io/badge/Windows-x64%20%C2%B7%20Single%20EXE-0284c7?style=for-the-badge&labelColor=281748" alt="Windows x64 · Single EXE" />
  <img src="https://img.shields.io/badge/Version-0.3.2-7c3aed?style=for-the-badge&labelColor=281748" alt="Version 0.3.2" />
  <img src="https://img.shields.io/badge/Room-Up%20to%208%20People-db2777?style=for-the-badge&labelColor=281748" alt="Room Up to 8 People" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%C2%B7%20QUIC%20%C2%B7%20Opus-9333ea?style=for-the-badge&logo=rust&logoColor=ffffff&labelColor=281748" alt="Stack Rust · QUIC · Opus" />
  <img src="https://img.shields.io/badge/License-Source--Available-10b981?style=for-the-badge&labelColor=281748" alt="License Source-Available" />
</p>

<p align="center">
  <a href="https://github.com/azaitsevs/noCensorSpeak/actions/workflows/windows-build.yml">Windows builds and public logs</a> &nbsp;·&nbsp; <a href="#verify-windows">Verify a download</a>
</p>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/section-about.svg" alt="Overview" width="100%" />
</p>

<p align="center">
  <img src="./docs/images/social-preview.png" alt="noCensorSpeak for Windows with a two-person voice room open." width="100%" />
</p>

noCensorSpeak 0.3.2 provides voice rooms for small groups on Windows x64 in a single executable (noCensorSpeak.exe). No account is required: one person creates a room and shares an invite key so up to 7 guests (8 people total) can talk over QUIC/TLS 1.3 with Opus audio. If the host runs a compatible game server on their PC, the same room can share access to it without installing a virtual network adapter.

On Windows the app checks the public GitHub Releases API at startup. GitHub receives the connection IP and a generic update request. The check sends no name, invite or chat content. If there is a newer stable version, choose **Install update** at the top or check again from **Settings → Profile**. The download runs in the background. After you leave the room the app checks its SHA-256 against GitHub’s release metadata and restarts. A local backup is kept in UpdateBackup. Version 0.3.0 and earlier require a one-time manual download.

In **0.3.2**, automatic rooms open as soon as the local voice endpoint is ready. You can use chat and controls while the invite key is being prepared. Wait for **Copy key** before inviting friends. Relay-only rooms still wait for successful registration. The app prepares its network files once per process and keeps local profile artwork separate from updates.

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>Who It Is For</h4>
      <ul>
        <li>Small gaming groups on Windows (up to 8 people) who want instant voice rooms using just a display name and an invite key.</li>
        <li>Friends joining a game server hosted on one player’s PC via direct IPv4 without installing virtual network adapters.</li>
        <li>Hosts who want the option to plug in their own compatible self-hosted relay (UDP or TCP/TLS 443 fallback) when direct connections are blocked.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>Why It Stands Out</h4>
      <ul>
        <li>Single Windows x64 executable (noCensorSpeak.exe) built with Rust + egui/eframe — zero accounts, with automatic embedded HyperDHT module setup.</li>
        <li>Opus voice (16–32 kbps) and game traffic encrypted via QUIC/TLS 1.3 between each guest and host with certificate fingerprint verification.</li>
        <li>Built-in Share a game… tunnel gives each guest their own local IPv4 address for direct connect — no virtual adapter required.</li>
        <li>11 UI languages, one-click Set up automatically, microphone self-test, per-participant volume (0–400%), and Windows tray support.</li>
      </ul>
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/section-features.svg" alt="Features &amp; Interface" width="100%" />
</p>

### `01` &nbsp; Start a call

Open noCensorSpeak.exe and enter the name you want people in the room to see. Choose Set up automatically if you want the app to pick your microphone and headphones.

- Host — Select Create room, then Copy key, and send the invite key privately to your friend.
- Guest — Paste the key into Invite key and select Join; the app shows live discovery and connection progress, lets you cancel, and can retry on temporary drops.
- The invite format is chosen automatically for available routes, and hosts are prompted to copy an updated key if the route changes.

<p align="center">
  <a href="./docs/images/home-en.png"><img src="./docs/images/home-en.png" alt="Start screen with a display name field, Create room button, invite key field, and Join button." width="400" /></a>
  <br />
  <sub><em>Create a room or join a friend with an invite key.</em></sub>
</p>

---

### `02` &nbsp; Inside a room

A room holds eight people, including the host. The participant list shows who created the room, who is speaking, and whose mic or audio is muted. Select someone’s name to adjust how loudly you hear them.

- Click any participant to set their volume from 0 to 400% or mute them locally without affecting anyone else.
- Open **Chat** and press Enter or **Send** to post up to 256 characters. The host can read and forward messages over encrypted connections. With 0.3.1 or later on both sides, a new arrival receives up to 100 recent messages from history-enabled senders, including those who have left. The app keeps this history in memory only. Leaving clears your local view. Closing the room clears the host’s history and connected clients’ copies once they receive the closure or detect disconnection. Participants can still copy messages.
- Short sounds distinguish joins, departures, microphone and headphone changes, and incoming chat. Catching up on history is silent.
- Closing the window keeps the call running in the Windows tray (click the tray icon to restore or quit completely).
- Choosing Close room ends the call for everyone with a notice and short chime, and immediately invalidates the old invite key.

<p align="center">
  <a href="./docs/images/room-en.png"><img src="./docs/images/room-en.png" alt="Voice room with two of eight places occupied, Alex marked as host, and a muted mic beside Riley." width="400" /></a>
  <br />
  <sub><em>Alex is hosting. Riley’s microphone is muted. Closing the window keeps the call running in the Windows tray; Close room ends the call for everyone and invalidates the invite.</em></sub>
</p>

---

### `03` &nbsp; Share a game

Start a game server on your PC and find its port. In the voice room, choose Share a game…, enter the port, and select Share game. Each guest chooses Copy address and pastes their own local address into the game’s direct-connect screen.

- Each guest receives their own local IPv4 address via Copy address for the game’s direct-connect menu — no virtual network adapter required.
- Choose Stop sharing game whenever you want to close game access while keeping the voice room running.
- Works with games accepting a direct IPv4 connection on one TCP/UDP port (LAN broadcast discovery, multiple required ports, and publisher matchmaking are outside this mode).

---

### `04` &nbsp; Set up your audio

Use Settings → Audio to choose your microphone and headphones, adjust their volume (0–200%), or turn on automatic mic gain. Use the microphone test to hear yourself before a call.

- Microphone test lets you hear yourself in your selected headphones and inspect signal level while pausing mic transmission to the room.
- Under advanced settings: switch between voice activation (with threshold) and push-to-talk (A–Z or Space on Windows), toggle background noise suppression, and pick Opus bitrate from 16 to 32 kbps.
- Reports headset disconnection and automatically clears the warning when the audio stream recovers; Refresh devices updates the list on demand.

<p align="center">
  <a href="./docs/images/settings-audio-en.png"><img src="./docs/images/settings-audio-en.png" alt="Audio settings with system-default devices, automatic mic gain, and separate volume sliders." width="400" /></a>
  <br />
  <sub><em>Choose your input and output devices and adjust each volume separately.</em></sub>
</p>

---

### `05` &nbsp; Choose your language & multi-window profile

The first launch uses English. Open Settings → Profile → Language to switch immediately. The main window remembers your choice in %APPDATA%\noCensorSpeak\config.toml, while a separate window uses a temporary profile.

- 11 languages included: English, Simplified Chinese, Hindi, Spanish, Arabic, French, Bengali, Brazilian Portuguese, Indonesian, Urdu, and Russian (left-to-right layout).
- Launching a second instance lets you open a separate window with a temporary name and audio devices (valid until quit), replace the previous window, or cancel.
- Profile tab displays version 0.3.2, third-party Licenses viewer, and Restore defaults (preserving your selected language).

<p align="center">
  <a href="./docs/images/settings-en.png"><img src="./docs/images/settings-en.png" alt="Profile settings with English selected, a temporary profile notice, and app version 0.2.9." width="400" /></a>
  <br />
  <sub><em>The Language menu in a separate window, with English selected.</em></sub>
</p>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/section-quickstart.svg" alt="Quick Start" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <h4><code>01</code> &nbsp; Both friends · Open the app</h4>
      <p>Open noCensorSpeak.exe (Windows x64) and enter your display name. Choose Set up automatically to pick your microphone and headphones.</p>
    </td>
    <td width="33%" valign="top">
      <h4><code>02</code> &nbsp; Host · Create room & Copy key</h4>
      <p>Select Create room, then Copy key. Send the invite key privately to up to 7 friends.</p>
    </td>
    <td width="33%" valign="top">
      <h4><code>03</code> &nbsp; Guest · Paste Invite key & Join</h4>
      <p>Paste the key into Invite key and select Join. If the host shares a game server, click Copy address and paste it into your game’s direct-connect menu.</p>
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/section-setup.svg" alt="Languages, Network &amp; Build from Source" width="100%" />
</p>

- **11 UI Languages:** English · 简体中文 (Simplified Chinese) · हिन्दी (Hindi) · Español · العربية (Arabic) · Français · বাংলা (Bengali) · Português (Brasil) · Bahasa Indonesia · اردو (Urdu) · Русский.
- **Hotkeys:** Push-to-Talk: A–Z or Space on Windows (Settings → Audio) · Default manual UDP port: 47000 (Network tab) · Router auto-mapping: NAT-PMP / PCP · Config: %APPDATA%\noCensorSpeak\config.toml

<details>
  <summary><strong><a id="verify-windows"></a>Download & verify the Windows build</strong></summary>

Open a successful [Windows build](https://github.com/azaitsevs/noCensorSpeak/actions/workflows/windows-build.yml), select the artifact under **Artifacts** and extract the ZIP. GitHub requires sign-in for artifact downloads. The archive contains the EXE and `SHA256SUMS.txt`. The **attest** job summary also shows the SHA-256 and source commit.

In PowerShell, run these commands next to the extracted EXE. The second command uses GitHub CLI to check the file against the signed build record for this workflow.

```powershell
Get-FileHash .\noCensorSpeak.exe -Algorithm SHA256
gh attestation verify .\noCensorSpeak.exe --repo azaitsevs/noCensorSpeak --signer-workflow azaitsevs/noCensorSpeak/.github/workflows/windows-build.yml --deny-self-hosted-runners
```

For a particular build, append `--source-digest` followed by the full commit SHA shown in the run. Release v0.2.9 predates this workflow. For future releases, publish the exact EXE and checksum from the successful tag build. Provenance identifies what produced the file. Antivirus scanning and source review assess different risks.

</details>

<details>
  <summary><strong>Authorized builds on Windows</strong></summary>
  <br />

~~~powershell
.\tools\prepare-build.ps1
.\build.ps1
.\build.ps1 -Action test
~~~

  <p>Stack: <code>Rust (Windows x64 MSVC)</code> · <code>egui / eframe</code> · <code>Opus (16–32 kbps)</code> · <code>QUIC / TLS 1.3</code> · <code>Node.js + HyperDHT</code> · <code>NAT-PMP / PCP</code> · <code>Optional Self-Hosted Relay (UDP / TCP-TLS 443)</code></p>
</details>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/section-license.svg" alt="License" width="100%" />
</p>

> **Copyright (c) 2026 azaitsevs. All Rights Reserved.**
>
> Official releases are free for personal, non-commercial use. You may inspect the source for security review and share the official download link. Redistribution, resale, publishing derivative clones and commercial use require prior written permission, subject to the exceptions in the license.
>
> [Full license](LICENSE) · [Third-party notices](assets/ThirdPartyNotices.txt) · [Relay modules (Apache-2.0)](relay/LICENSE)

<details>
  <summary><strong>Third-Party Components</strong></summary>
  <br />
  <ul>
    <li>Rust + egui / eframe — desktop UI and client runtime.</li>
    <li>Opus (16–32 kbps) — low-latency voice codec.</li>
    <li>QUIC / TLS 1.3 — encrypted transport between each guest and the room host.</li>
    <li>Embedded Node.js networking module + HyperDHT — room discovery and fallback routes (full list in assets/ThirdPartyNotices.txt).</li>
  </ul>
</details>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/section-faq.svg" alt="Connectivity &amp; Privacy" width="100%" />
</p>

<details>
  <summary><strong>Who can see my IP address?</strong></summary>
  <br />
  <p>Voice and game traffic are encrypted between each guest and the host (with host certificate fingerprint verification from the invite). On a direct connection, the host and a connected guest can see each other’s IP address. Public discovery nodes can see the addresses of devices that contact them. Share the room key privately.</p>
</details>

<details>
  <summary><strong>What if a friend can’t connect?</strong></summary>
  <br />
  <p>The app tries available addresses and can use public discovery nodes (HyperDHT) plus optional NAT-PMP/PCP port mapping. Strict CGNAT or UDP filtering can still prevent a direct connection. If the key only works on your local network, try having the other person host or configure a manual UDP port (default 47000) under Network.</p>
</details>

<details>
  <summary><strong>Can I run a relay?</strong></summary>
  <br />
  <p>A host can configure a compatible external relay and share the route in the PV5 invitation so guests only need the key. TCP/TLS (typically port 443) offers a fallback when UDP is blocked. The relay forwards encrypted traffic and can see endpoint addresses and traffic volume. Running a relay is optional; a hosted relay service is not included (see relay/relay-server/README.md).</p>
</details>

> Self-hosted relay setup: relay/relay-server/README.md (running a relay is optional; a hosted relay service is not included).

<p align="center">
  <br />
  <a href="https://github.com/azaitsevs/noCensorSpeak">
    <img src="./docs/images/footer-horizon.png" alt="noCensorSpeak 3D synthwave footer" width="100%" />
  </a>
</p>

<p align="center">
  <sub>Source-Available · Built by <a href="https://github.com/azaitsevs">@azaitsevs</a></sub>
</p>
