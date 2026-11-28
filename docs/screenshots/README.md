# UI screenshots

Captured from a real server seeded with 400 simulated CPEs and a staged firmware job
(`scripts/screenshots/seed.sh`), at phone (390 px), tablet (820 px) and desktop (1440 px)
widths, in light and dark themes (`scripts/screenshots/shoot.py`, headless Chromium over the
DevTools protocol).

| | |
|---|---|
| ![Dashboard](dashboard-desktop-light.png) | ![Dashboard dark](dashboard-desktop-dark.png) |
| ![Job rollout](job-desktop-light.png) | ![Device](device-desktop-light.png) |
| ![Profile and rules](profile-desktop-light.png) | ![Reports](reports-desktop-dark.png) |
| ![Devices](devices-desktop-light.png) | ![Unit type](unit-type-desktop-light.png) |
| ![Jobs](jobs-desktop-light.png) | ![Users](users-desktop-light.png) |

| ![Collapsed sidebar](sidebar-collapsed-desktop-light.png) | ![Group condition builder](groups-builder-desktop-light.png) |
| ![Configuration job values](new-job-config-desktop-light.png) | ![Collapsed sidebar dark](sidebar-collapsed-desktop-dark.png) |

Phone and tablet:

| | | | |
|---|---|---|---|
| ![Login](login-phone-light.png) | ![Dashboard phone](dashboard-phone-light.png) | ![Devices as cards](devices-phone-light.png) | ![Device dark](device-phone-dark.png) |
| ![Job phone](job-phone-light.png) | ![Dashboard tablet](dashboard-tablet-light.png) | ![New job wizard](new-job-tablet-light.png) | ![Cluster dark](cluster-tablet-dark.png) |

Regenerate: `cargo leptos build && ./scripts/screenshots/seed.sh && python3 scripts/screenshots/shoot.py "<name>|<path>|<phone|tablet|desktop>|<light|dark>" …`
