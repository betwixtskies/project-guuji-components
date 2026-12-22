# project-guuji-components

> [!WARNING]
> Users are advised to use fully-established dedicated applications/software for file hosting outside LAN/home use instead.

Official download hub for optional **Project Guuji** (the Yae Miko-inspired foobar2000 terminal skin) components, PowerShell helpers, and packages.

> [!NOTE]
> This repository does not host **Project Guuji** itself; only its optional add-on components, files, extras, and the `index.json` package manifest.


## Included Components

| Component | Description | Used By |
| :--- | :--- | :--- |
| **`yemk-api/`** | Local JSON API & bridge (`api.ps1`, `common.ps1`) for remote controls, integration, and more utilities | `yemk-api` |
| **`yemk-ps-helpers/`** | ps helpers (`art-scrape`, `art1-gif`, `bio-fetch`, `lrc-fetch`, `upnp`, `api-call`) | `artscrape`, `f2k-art1`, `lrc`, `upnp` |
| **`index.json`** | Package, theme, and ASCII profile manifest | `yemk-pkg` |

## Installation

### Via Project Guuji (`yemk-pkg`):
Inside the Grand Narukami Shrine's terminal:
```sh
yemk-pkg list
yemk-pkg install <name>
