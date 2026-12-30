# Fonts

VERA uses the IBM Plex family, © IBM Corp., under the SIL Open Font License 1.1 (`OFL.txt` in this folder).

| Role | Typeface | Files |
| --- | --- | --- |
| Text and headings | IBM Plex Sans | `IBMPlexSans-Regular/Medium/SemiBold/Bold.ttf` |
| Figures | IBM Plex Sans Condensed SemiBold | `IBMPlexSansCondensed-SemiBold.ttf` |
| Data | IBM Plex Mono | `IBMPlexMono-Regular/Medium.ttf` |

The files are kept in the repository so the app builds offline and the same everywhere. They are converted, unchanged
in design, from IBM's own npm packages (`@ibm/plex-sans` 2.0.0, `@ibm/plex-sans-condensed` 3.0.0, `@ibm/plex-mono` 2.5.0)
by `build/update-fonts.py`. Run that only to move to a newer Plex release.
