# Fonts

VERA uses the IBM Plex family (SIL OFL 1.1):

| Role | Typeface | Used for |
| --- | --- | --- |
| Text and headings | IBM Plex Sans | The whole interface |
| Figures | IBM Plex Sans Condensed SemiBold | Large numbers on the dashboard and in reports |
| Data | IBM Plex Mono | Paths, permissions, SIDs, hashes, commands |

Run `build/fetch-fonts.sh` (or `build/fetch-fonts.ps1`) to download them into this folder before building the app.
Without them the app falls back to Segoe UI / Cantarell / system monospace with the same roles.
