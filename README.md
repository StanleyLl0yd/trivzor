<div align="center">

<img src="assets/brand/readme-banner-en.svg" alt="trivzor — Personal Security &amp; Privacy Monitor — See. Know. Control." width="960">

A personal security and privacy monitor for Windows 10/11 x64.

**English** · [Русский](README.ru.md)

`Rust-native` · `Local First` · `Early development (M0)`

[Official project page](https://stanleyll0yd.github.io/en/apps/trivzor/)

</div>

## Your PC. Who else is interested?

Ever wondered what happens on your computer while you're getting on with your day? A remote sign-in, a management tool checking a system setting, an app using screen capture: most of it may be perfectly legitimate. That doesn't mean you wouldn't like to know about it.

**Trivzor** is being built to make that activity visible, understandable and, where possible, manageable.

It's not an antivirus or a replacement for enterprise EDR. And it won't hand out reassuring green checkmarks just because nothing showed up. Silence is not a security guarantee.

## Three things worth keeping an eye on

| | What Trivzor aims to reveal |
| :--- | :--- |
| **Access** | Network sign-ins, Remote Desktop, file shares and remote administration, including access to the registry and event logs. |
| **Privacy** | Applications using screen capture, keyboard interception, cameras or microphones, where Windows provides reliable evidence. |
| **Security** | Unusual system activity, sensitive operations, configuration changes and gaps in monitoring itself. |

That's the idea behind our three-part symbol: three directions of observation, with you and your computer at the center.

## Security without the noise

Here's what we're working toward:

- **A clear picture.** A useful activity feed, application history, notifications and evidence you can inspect instead of mysterious warning codes.
- **Context over panic.** A remote connection isn't necessarily an attack. Familiar activity isn't automatically trustworthy, either. Your rules and the available evidence matter.
- **Honest answers.** An attempt is not a successful action, and a suspicion is not proof. Unsupported methods, missing permissions and degraded monitoring should be visible.
- **You're in charge.** Decide what deserves attention, what you trust and which supported response actions to authorize. Monitoring comes first; disruptive actions require appropriate safeguards and consent.
- **A native Windows experience.** Built in Rust with Windows APIs, a lightweight desktop interface, light and dark themes that follow the system, Standard and Expert modes, and English and Russian localization. No browser engine required.

### Privacy is part of the job

A privacy monitor shouldn't become another surveillance tool. Trivzor is designed to work with security metadata, not record your keystrokes, collect screenshots, read passwords or send your activity history to its developer.

Local processing and storage, no required account or cloud service, and optional integrations you explicitly enable. The project is designed to respect Windows security controls and coexist with legitimate security software.

## Where things stand

**M0 · Technical Discovery.** Trivzor is an early prototype, not a finished security product.

A native diagnostic window already displays selected Windows Security observations and audit-policy status. Controlled Windows Server tests have demonstrated local event delivery and identified promising metadata for certain Event Log RPC operations and the DXGI desktop-duplication object lifecycle.

Those experiments do not establish remote origin, screen recording detection, comprehensive coverage or Windows 10/11 client compatibility. There is no downloadable release or installer yet.

The next destination is **v0.1.0 Technical Preview**: a useful portable monitor with camera/microphone usage records, remote-access inventory, a unified overview and explicit coverage limits. Later milestones will expand privacy monitoring, contextual analysis and user-authorized response, leading toward **v1.0.0**.

[Roadmap](ROADMAP.md) · [Detection coverage and evidence](DETECTION_MATRIX.md) · [Releases](https://github.com/StanleyLl0yd/trivzor/releases)

## Under the hood

[Product vision](PRODUCT.md) · [Architecture](ARCHITECTURE.md) · [Interface](DESIGN.md) · [Brand](BRAND.md)

[Security](SECURITY.md) · [Privacy](PRIVACY.md) · [Threat model](THREAT_MODEL.md)

[Building and contributing](CONTRIBUTING.md) · [Testing](TESTING.md) · [Dependencies](DEPENDENCIES.md) · [Release process](RELEASING.md) · [Changelog](CHANGELOG.md)

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). Source is available for permitted noncommercial purposes; commercial use requires separate authorization unless permitted by the license.

---

<div align="center">

**trivzor** · See. Know. Control.

Your computer should still feel like yours.

</div>
